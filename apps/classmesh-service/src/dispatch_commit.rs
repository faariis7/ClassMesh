use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Pending,
    Committed,
    Cancelled,
}

/// The queue consumer owns the admission check even if the sender has not
/// yet polled its timer. The critical section never performs I/O.
#[derive(Debug, Clone)]
pub(crate) struct DispatchCommit {
    state: Arc<Mutex<State>>,
    deadline: Instant,
}

impl DispatchCommit {
    pub(crate) fn pending(timeout: Duration) -> Self {
        Self::pending_until(Instant::now() + timeout)
    }

    pub(crate) fn pending_until(deadline: Instant) -> Self {
        Self {
            state: Arc::new(Mutex::new(State::Pending)),
            deadline,
        }
    }

    pub(crate) fn deadline(&self) -> Instant {
        self.deadline
    }

    pub(crate) fn try_commit(&self) -> bool {
        let Ok(mut state) = self.state.lock() else {
            return false;
        };
        if *state != State::Pending || Instant::now() >= self.deadline {
            return false;
        }
        *state = State::Committed;
        true
    }

    #[cfg(windows)]
    pub(crate) fn dispatch<T>(&self, send: impl FnOnce() -> T) -> Option<T> {
        self.try_commit().then(send)
    }

    pub(crate) fn cancel(&self) -> bool {
        let Ok(mut state) = self.state.lock() else {
            return false;
        };
        if *state != State::Pending {
            return false;
        }
        *state = State::Cancelled;
        true
    }

    pub(crate) fn is_committed(&self) -> bool {
        self.state
            .lock()
            .is_ok_and(|state| *state == State::Committed)
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use super::DispatchCommit;

    #[test]
    fn consumer_cannot_commit_past_deadline_without_producer_polling() {
        let permit = DispatchCommit::pending_until(Instant::now());
        assert!(!permit.try_commit());
        assert!(!permit.is_committed());
        assert!(permit.cancel());
    }

    #[test]
    fn confirmed_commit_survives_an_admission_cancellation() {
        let start = Instant::now();
        let permit = DispatchCommit::pending(Duration::from_secs(1));
        assert!(permit.deadline() > start);
        assert!(permit.try_commit());
        assert!(!permit.try_commit());
        assert!(!permit.cancel());
        assert!(permit.is_committed());
    }

    #[cfg(windows)]
    #[test]
    fn expired_admission_never_runs_the_worker_send() {
        let permit = DispatchCommit::pending_until(Instant::now());
        assert_eq!(permit.dispatch::<()>(|| panic!("expired")), None);
    }
}
