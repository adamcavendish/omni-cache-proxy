//! Coalesce overlapping reads. The request doing the work owns registration
//! and removes it synchronously, including when its future is cancelled.
use std::collections::HashMap;
use std::hash::Hash;
use std::sync::{Mutex, PoisonError};

use tokio::sync::watch;

type Waiters<T> = watch::Sender<Option<T>>;

pub(crate) struct Flights<K, T> {
    entries: Mutex<HashMap<K, Option<Waiters<T>>>>,
}

pub(crate) enum Flight<'a, K: Eq + Hash, T> {
    Leader(Leader<'a, K, T>),
    // None means the leader was dropped. The caller chooses whether to retry.
    Follower(Option<T>),
}

#[must_use = "dropping the leader cancels this flight"]
pub(crate) struct Leader<'a, K: Eq + Hash, T> {
    flights: &'a Flights<K, T>,
    key: Option<K>,
}

impl<K, T> Default for Flights<K, T> {
    fn default() -> Self {
        Self {
            entries: Mutex::default(),
        }
    }
}

impl<K: Eq + Hash + Clone, T: Clone> Flights<K, T> {
    pub(crate) async fn join(&self, key: K) -> Flight<'_, K, T> {
        let mut receiver = {
            let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
            match entries.get_mut(&key) {
                None => {
                    entries.insert(key.clone(), None);
                    return Flight::Leader(Leader {
                        flights: self,
                        key: Some(key),
                    });
                }
                Some(Some(tx)) => tx.subscribe(),
                Some(slot) => {
                    let (tx, rx) = watch::channel(None);
                    *slot = Some(tx);
                    rx
                }
            }
        };
        drop(key);
        let _ = receiver.changed().await;
        Flight::Follower(receiver.borrow().clone())
    }
}

impl<K: Eq + Hash, T> Leader<'_, K, T> {
    fn remove(&mut self) -> Option<Waiters<T>> {
        let key = self.key.take()?;
        self.flights
            .entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&key)?
    }

    pub(crate) fn finish(mut self, value: T) -> T
    where
        T: Clone,
    {
        // Close admission before checking for subscribers. Uncontended reads
        // allocate no channel and move their result straight to the caller.
        if let Some(tx) = self.remove()
            && tx.receiver_count() != 0
        {
            let _ = tx.send(Some(value.clone()));
        }
        value
    }
}

impl<K: Eq + Hash, T> Drop for Leader<'_, K, T> {
    fn drop(&mut self) {
        self.remove();
    }
}

#[cfg(test)]
mod tests {
    use std::pin::pin;
    use std::task::{Context, Waker};

    use super::*;

    #[tokio::test]
    async fn no_result_copy_without_an_attached_reader() {
        struct Value;
        impl Clone for Value {
            fn clone(&self) -> Self {
                panic!("result was cloned without a reader")
            }
        }
        let flights = Flights::default();
        let Flight::Leader(leader) = flights.join(1).await else {
            panic!()
        };
        assert!(flights.entries.lock().unwrap()[&1].is_none());
        leader.finish(Value);
        let Flight::Leader(next) = flights.join(1).await else {
            panic!()
        };
        {
            let mut cancelled = pin!(flights.join(1));
            assert!(
                cancelled
                    .as_mut()
                    .poll(&mut Context::from_waker(Waker::noop()))
                    .is_pending()
            );
        }
        next.finish(Value);
    }

    #[tokio::test]
    async fn completion_and_cancellation_release_the_key_before_retry() {
        let flights = Flights::default();
        let Flight::Leader(leader) = flights.join(1).await else {
            panic!()
        };
        let mut pending = pin!(flights.join(1));
        assert!(
            pending
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        drop(leader);
        let Flight::Leader(next) = flights.join(1).await else {
            panic!()
        };
        assert!(matches!(pending.await, Flight::Follower(None)));
        let mut first = pin!(flights.join(1));
        let mut second = pin!(flights.join(1));
        assert!(
            first
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        assert!(
            second
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        assert_eq!(next.finish(7), 7);
        assert!(matches!(flights.join(1).await, Flight::Leader(_)));
        assert!(matches!(first.await, Flight::Follower(Some(7))));
        assert!(matches!(second.await, Flight::Follower(Some(7))));
    }
}
