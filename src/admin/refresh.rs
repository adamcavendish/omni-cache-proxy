use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex, watch};

use crate::cache::clock::Clock;

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct RefreshRequest {
    pub ecosystem: String,
    pub route_id: String,
    /// Protocol-approved resource scope (for crates_io: list of crate names).
    pub resources: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResourceRefreshOutcome {
    Unchanged,
    Updated,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResourceRefreshResult {
    pub resource: String,
    pub outcome: ResourceRefreshOutcome,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RefreshJobStatus {
    Running,
    Completed,
    PartialFailed,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RefreshJobRecord {
    pub refresh_id: String,
    pub ecosystem: String,
    pub route_id: String,
    pub status: RefreshJobStatus,
    pub created_at_secs: i64,
    pub completed_at_secs: Option<i64>,
    pub results: Vec<ResourceRefreshResult>,
}

// Retain keys and results together. An active worker is never evicted to admit new work.
const MAX_JOBS: usize = 128;
const MAX_RUNNING: usize = 16;

struct StoredJob {
    key: Option<(usize, String)>,
    request: RefreshRequest,
    status: watch::Sender<RefreshJobRecord>,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum AdmissionError {
    Conflict,
    Busy,
}

pub(super) struct Admission {
    pub worker: Option<watch::Sender<RefreshJobRecord>>,
    pub status: watch::Receiver<RefreshJobRecord>,
}

impl Admission {
    pub async fn observe(mut self, wait: Option<Duration>) -> RefreshJobRecord {
        if let Some(timeout) = wait {
            let _ = tokio::time::timeout(
                timeout,
                self.status
                    .wait_for(|job| job.status != RefreshJobStatus::Running),
            )
            .await;
        }
        self.status.borrow().clone()
    }
}

/// Jobs and idempotency keys are local to a replica. The principal is the index in its
/// immutable token list, never a credential or a potentially duplicated display name.
pub struct RefreshManager {
    clock: Arc<dyn Clock>,
    next_id: AtomicU64,
    jobs: Mutex<VecDeque<StoredJob>>,
}

impl RefreshManager {
    pub fn new(clock: Arc<dyn Clock>) -> Arc<Self> {
        Arc::new(Self {
            clock,
            next_id: AtomicU64::new(1),
            jobs: Mutex::default(),
        })
    }

    pub async fn get_job(&self, id: &str) -> Option<RefreshJobRecord> {
        self.jobs.lock().await.iter().find_map(|job| {
            let record = job.status.borrow();
            (record.refresh_id == id).then(|| record.clone())
        })
    }

    pub async fn recent_jobs(&self, limit: usize) -> Vec<RefreshJobRecord> {
        self.jobs
            .lock()
            .await
            .iter()
            .rev()
            .take(limit)
            .map(|job| job.status.borrow().clone())
            .collect()
    }

    /// Exactly one caller receives the worker handle. A replay observes the original job,
    /// even if the first HTTP caller has disconnected or completed before it subscribes.
    pub(super) async fn admit(
        &self,
        request: &RefreshRequest,
        key: Option<(usize, String)>,
    ) -> Result<Admission, AdmissionError> {
        let mut jobs = self.jobs.lock().await;
        if key.is_some()
            && let Some(job) = jobs.iter().find(|j| j.key == key)
        {
            if job.request != *request {
                return Err(AdmissionError::Conflict);
            }
            return Ok(Admission {
                worker: None,
                status: job.status.subscribe(),
            });
        }
        if jobs
            .iter()
            .filter(|j| j.status.borrow().status == RefreshJobStatus::Running)
            .count()
            >= MAX_RUNNING
        {
            return Err(AdmissionError::Busy);
        }
        if jobs.len() == MAX_JOBS {
            let completed = jobs
                .iter()
                .position(|j| j.status.borrow().status != RefreshJobStatus::Running)
                .ok_or(AdmissionError::Busy)?;
            jobs.remove(completed);
        }

        let seq = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (sender, status) = watch::channel(RefreshJobRecord {
            refresh_id: format!("ref-{seq}"),
            ecosystem: request.ecosystem.clone(),
            route_id: request.route_id.clone(),
            status: RefreshJobStatus::Running,
            created_at_secs: self.clock.now_secs(),
            completed_at_secs: None,
            results: Vec::new(),
        });
        jobs.push_back(StoredJob {
            key,
            request: request.clone(),
            status: sender.clone(),
        });
        Ok(Admission {
            worker: Some(sender),
            status,
        })
    }

    pub(super) fn finish(
        &self,
        worker: watch::Sender<RefreshJobRecord>,
        results: Vec<ResourceRefreshResult>,
    ) {
        let failed = results
            .iter()
            .filter(|r| r.outcome == ResourceRefreshOutcome::Failed)
            .count();
        worker.send_modify(|record| {
            record.status = if failed == 0 {
                RefreshJobStatus::Completed
            } else if failed == results.len() {
                RefreshJobStatus::Failed
            } else {
                RefreshJobStatus::PartialFailed
            };
            record.completed_at_secs = Some(self.clock.now_secs());
            record.results = results;
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cache::clock::MockClock;

    fn request() -> RefreshRequest {
        RefreshRequest {
            ecosystem: "npm".into(),
            route_id: "default".into(),
            resources: vec!["react".into()],
        }
    }

    #[tokio::test]
    async fn simultaneous_replays_share_one_worker_and_keep_completion() {
        let manager = RefreshManager::new(Arc::new(MockClock::new(9)));
        let mut calls = tokio::task::JoinSet::new();
        for _ in 0..32 {
            let m = manager.clone();
            calls.spawn(async move { m.admit(&request(), Some((0, "k".into()))).await.unwrap() });
        }
        let mut workers = 0;
        while let Some(call) = calls.join_next().await {
            let admission = call.unwrap();
            assert_eq!(admission.status.borrow().refresh_id, "ref-1");
            if let Some(worker) = admission.worker {
                workers += 1;
                manager.finish(worker, Vec::new());
            }
        }
        assert_eq!(workers, 1);
        let replay = manager
            .admit(&request(), Some((0, "k".into())))
            .await
            .unwrap();
        assert_eq!(
            replay.observe(Some(Duration::ZERO)).await.status,
            RefreshJobStatus::Completed
        );
        let mut other = request();
        other.resources[0] = "express".into();
        assert!(matches!(
            manager.admit(&other, Some((0, "k".into()))).await,
            Err(AdmissionError::Conflict)
        ));
        assert!(
            manager
                .admit(&other, Some((1, "k".into())))
                .await
                .unwrap()
                .worker
                .is_some()
        );
    }

    #[tokio::test]
    async fn evicts_only_finished_jobs_and_limits_active_workers() {
        let m = RefreshManager::new(Arc::new(MockClock::new(1)));
        let first = m.admit(&request(), None).await.unwrap();
        for _ in 0..MAX_JOBS {
            let worker = m.admit(&request(), None).await.unwrap().worker.unwrap();
            m.finish(worker, vec![]);
        }
        assert_eq!(m.recent_jobs(usize::MAX).await.len(), MAX_JOBS);
        assert!(m.get_job("ref-1").await.is_some());
        assert!(m.get_job("ref-2").await.is_none());
        assert_eq!(
            first.observe(Some(Duration::ZERO)).await.status,
            RefreshJobStatus::Running
        );
        for _ in 1..MAX_RUNNING {
            m.admit(&request(), None).await.unwrap();
        }
        assert!(matches!(
            m.admit(&request(), None).await,
            Err(AdmissionError::Busy)
        ));
    }
}
