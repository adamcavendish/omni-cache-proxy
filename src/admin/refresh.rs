use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex, watch};

use crate::OmniCacheProxyError;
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
    resources: Vec<String>,
    status: watch::Sender<RefreshJobRecord>,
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
    next_id: AtomicU64,
    jobs: Mutex<VecDeque<StoredJob>>,
}

impl Default for RefreshManager {
    fn default() -> Self {
        Self::new()
    }
}

impl RefreshManager {
    /// Create an empty job queue for a single replica.
    pub fn new() -> Self {
        Self {
            next_id: AtomicU64::new(1),
            jobs: Mutex::default(),
        }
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
        clock: &dyn Clock,
        request: &RefreshRequest,
        key: Option<(usize, String)>,
    ) -> Result<Admission, OmniCacheProxyError> {
        let mut jobs = self.jobs.lock().await;
        if key.is_some()
            && let Some(job) = jobs.iter().find(|j| j.key == key)
        {
            let record = job.status.borrow();
            if record.ecosystem != request.ecosystem
                || record.route_id != request.route_id
                || job.resources != request.resources
            {
                return Err(OmniCacheProxyError::RefreshConflict);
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
            return Err(OmniCacheProxyError::RefreshBusy);
        }
        if jobs.len() == MAX_JOBS {
            let completed = jobs
                .iter()
                .position(|j| j.status.borrow().status != RefreshJobStatus::Running)
                .ok_or(OmniCacheProxyError::RefreshBusy)?;
            jobs.remove(completed);
        }

        let seq = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (sender, status) = watch::channel(RefreshJobRecord {
            refresh_id: format!("ref-{seq}"),
            ecosystem: request.ecosystem.clone(),
            route_id: request.route_id.clone(),
            status: RefreshJobStatus::Running,
            created_at_secs: clock.now_secs(),
            completed_at_secs: None,
            results: Vec::new(),
        });
        jobs.push_back(StoredJob {
            // Only a keyed replay needs to compare the submitted resource list.
            resources: if key.is_some() {
                request.resources.clone()
            } else {
                Vec::new()
            },
            key,
            status: sender.clone(),
        });
        Ok(Admission {
            worker: Some(sender),
            status,
        })
    }

    pub(super) fn finish(
        &self,
        clock: &dyn Clock,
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
            record.completed_at_secs = Some(clock.now_secs());
            record.results = results;
        });
    }
}

#[cfg(test)]
mod tests {
    use futures_util::future::join_all;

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
        let manager = RefreshManager::new();
        let clock = MockClock::new(9);
        let req = request();
        let calls = (0..32).map(|_| manager.admit(&clock, &req, Some((0, "k".into()))));
        let admissions = join_all(calls).await;
        clock.set(10);
        let mut workers = 0;
        for call in admissions {
            let admission = call.unwrap();
            assert_eq!(admission.status.borrow().refresh_id, "ref-1");
            if let Some(worker) = admission.worker {
                workers += 1;
                manager.finish(&clock, worker, Vec::new());
            }
        }
        assert_eq!(workers, 1);
        let replay = manager
            .admit(&clock, &request(), Some((0, "k".into())))
            .await
            .unwrap();
        let record = replay.observe(Some(Duration::ZERO)).await;
        assert_eq!(record.status, RefreshJobStatus::Completed);
        assert_eq!(record.created_at_secs, 9);
        assert_eq!(record.completed_at_secs, Some(10));
        let mut other = request();
        other.resources[0] = "express".into();
        assert!(matches!(
            manager.admit(&clock, &other, Some((0, "k".into()))).await,
            Err(OmniCacheProxyError::RefreshConflict)
        ));
        assert!(
            manager
                .admit(&clock, &other, Some((1, "k".into())))
                .await
                .unwrap()
                .worker
                .is_some()
        );
    }

    #[tokio::test]
    async fn evicts_only_finished_jobs_and_limits_active_workers() {
        let m = RefreshManager::new();
        let clock = MockClock::new(9);
        let first = m.admit(&clock, &request(), None).await.unwrap();
        for _ in 0..MAX_JOBS {
            let worker = m
                .admit(&clock, &request(), None)
                .await
                .unwrap()
                .worker
                .unwrap();
            m.finish(&clock, worker, vec![]);
        }
        assert_eq!(m.recent_jobs(usize::MAX).await.len(), MAX_JOBS);
        assert!(m.get_job("ref-1").await.is_some());
        assert!(m.get_job("ref-2").await.is_none());
        assert_eq!(
            first.observe(Some(Duration::ZERO)).await.status,
            RefreshJobStatus::Running
        );
        for _ in 1..MAX_RUNNING {
            m.admit(&clock, &request(), None).await.unwrap();
        }
        assert!(matches!(
            m.admit(&clock, &request(), None).await,
            Err(OmniCacheProxyError::RefreshBusy)
        ));
    }
}
