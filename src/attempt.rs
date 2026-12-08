//! One try at connecting ([`Attempt`]): its cancellation, and the remote
//! termination report it receives ([`CleanupWatch`]).
use crate::{Cleanup, Error, ErrorKind, lock, process};
use std::{
    future::Future,
    pin::Pin,
    process::Command,
    sync::{
        Arc, Condvar, Mutex, PoisonError, Weak,
        atomic::{AtomicU8, Ordering},
    },
    task::{Context, Poll, Waker},
    time::{Duration, Instant},
};

/// One try at connecting: it can be cancelled until it is finished, and it
/// receives the remote termination report of the tunnel it opened. It opens
/// at most one tunnel, so that report is never replaced by another's.
///
/// Clones share state. An attempt is runtime-only and never serialized.
#[derive(Clone, Debug, Default)]
pub struct Attempt(pub(crate) Arc<AttemptState>);
#[derive(Debug, Default)]
pub(crate) struct AttemptState {
    state: AtomicU8,
    pub(crate) cleanup: Arc<ReportSlot>,
    /// The process of the tunnel being opened, for `cancel` to stop. Weak, so
    /// an attempt never keeps a dropped tunnel's process alive.
    pub(crate) tunnel: Mutex<Option<Weak<Mutex<process::Process>>>>,
    used: std::sync::atomic::AtomicBool,
}
impl AttemptState {
    /// No tunnel can report any more: an observer still waiting gets `None`.
    pub(crate) fn no_report(&self) {
        self.cleanup.update(|slot| slot.closed = true);
    }
}
impl Drop for AttemptState {
    fn drop(&mut self) {
        self.no_report();
    }
}
impl PartialEq for Attempt {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}
impl Eq for Attempt {}
impl Attempt {
    // Cancellation and completion can only win while the attempt is opening.
    const OPENING: u8 = 0;
    const CANCELLED: u8 = 1;
    const FINISHED: u8 = 2;

    /// A fresh attempt: not cancelled, not finished, with no tunnel yet.
    pub fn new() -> Self {
        Self::default()
    }
    /// Stops startup, or closes a tunnel that is ready but not yet finished:
    /// its processes are told to stop before this returns, waiting for one
    /// that is being started at that moment. Does nothing once
    /// [`Attempt::finish`] has succeeded.
    pub fn cancel(&self) {
        let registered = {
            // The lock `spawn` holds while it starts a process.
            let mut tunnel = lock(&self.0.tunnel);
            if self
                .0
                .state
                .compare_exchange(
                    Self::OPENING,
                    Self::CANCELLED,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_err()
            {
                return;
            }
            tunnel.take()
        };
        if let Some(process) = registered.and_then(|weak| weak.upgrade()) {
            lock(&process).stop();
        }
    }
    pub(crate) fn claim(&self) -> Result<(), Error> {
        if self.0.used.swap(true, Ordering::AcqRel) {
            Err(Error::new(
                ErrorKind::AttemptInUse,
                "This connection attempt already opened an SSM tunnel; start a new attempt.",
            ))
        } else {
            Ok(())
        }
    }
    /// Starts the tunnel's process and records it for `cancel`, under the
    /// lock `cancel` takes: a cancel that comes first leaves nothing started,
    /// and one that comes later finds the process to stop.
    pub(crate) fn spawn(&self, command: Command) -> Result<Arc<Mutex<process::Process>>, Error> {
        let mut tunnel = lock(&self.0.tunnel);
        self.ensure_not_cancelled()?;
        let process = process::Process::spawn(command).map_err(|e| {
            Error::new(ErrorKind::Spawn, format!("Could not start SSM tunnel: {e}"))
        })?;
        let process = Arc::new(Mutex::new(process));
        *tunnel = Some(Arc::downgrade(&process));
        Ok(process)
    }
    /// Whether [`Attempt::cancel`] won before the attempt finished.
    pub fn is_cancelled(&self) -> bool {
        self.0.state.load(Ordering::Acquire) == Self::CANCELLED
    }
    /// Marks the attempt complete, so a later [`Attempt::cancel`] or a
    /// dropped [`AttemptGuard`] leaves its tunnel open. Fails if it was
    /// cancelled first.
    pub fn finish(&self) -> Result<(), Error> {
        self.0
            .state
            .compare_exchange(
                Self::OPENING,
                Self::FINISHED,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .map(|_| {
                lock(&self.0.tunnel).take();
            })
            .map_err(|_| Error::new(ErrorKind::Cancelled, "Connection cancelled."))
    }
    pub(crate) fn ensure_not_cancelled(&self) -> Result<(), Error> {
        if self.is_cancelled() {
            Err(Error::new(
                ErrorKind::Cancelled,
                "SSM connection cancelled.",
            ))
        } else {
            Ok(())
        }
    }
    /// A guard that cancels the attempt when dropped.
    pub fn guard(&self) -> AttemptGuard {
        AttemptGuard(self.clone())
    }
    /// The remote termination report of this attempt's tunnel, delivered
    /// once, to whichever watch takes it first, whether the tunnel was
    /// dropped after use, after a failed or cancelled startup, or before its
    /// session ID arrived. Resolves to `None` once no report can come:
    /// [`Tunnel::open`](crate::Tunnel::open) failed before starting anything,
    /// the CLI ended on its own without a session ID and said AWS refused to
    /// start one, or every clone of this attempt was dropped with no report
    /// waiting.
    pub fn observe_cleanup(&self) -> CleanupWatch {
        CleanupWatch(self.0.cleanup.clone())
    }
    pub(crate) fn report(&self, result: Cleanup) {
        // Kept until observed, even when cleanup beats the observer.
        self.0.cleanup.update(|slot| slot.result = Some(result));
    }
    /// Hands the attempt a report as a tunnel would, for consumers' tests.
    /// Needs the `test-support` feature.
    #[cfg(feature = "test-support")]
    pub fn report_cleanup(&self, result: Cleanup) {
        self.report(result);
    }
}
/// Cancels its [`Attempt`] when dropped, unless it was finished first.
pub struct AttemptGuard(Attempt);
impl Drop for AttemptGuard {
    fn drop(&mut self) {
        self.0.cancel();
    }
}

#[derive(Debug, Default)]
pub(crate) struct ReportSlot {
    pub(crate) state: Mutex<ReportState>,
    pub(crate) ready: Condvar,
}
#[derive(Debug, Default)]
pub(crate) struct ReportState {
    pub(crate) result: Option<Cleanup>,
    closed: bool,
    // Every pending watch of the attempt; the first to look takes the report.
    wakers: Vec<Waker>,
}
impl ReportSlot {
    fn update(&self, change: impl FnOnce(&mut ReportState)) {
        let mut state = lock(&self.state);
        change(&mut state);
        let wakers = std::mem::take(&mut state.wakers);
        drop(state);
        self.ready.notify_all();
        for waker in wakers {
            waker.wake();
        }
    }
}

/// Waits for an [`Attempt`]'s remote termination report: block on it, poll
/// it, or `.await` it on any executor (it needs no runtime or reactor).
#[derive(Debug)]
pub struct CleanupWatch(Arc<ReportSlot>);
impl CleanupWatch {
    /// The report, if it has arrived.
    pub fn try_take(&self) -> Option<Cleanup> {
        lock(&self.0.state).result.take()
    }
    /// The report, or `None` once none can come (see
    /// [`Attempt::observe_cleanup`]).
    pub fn wait(&self) -> Option<Cleanup> {
        self.wait_until(None)
    }
    /// As [`CleanupWatch::wait`], giving up after `timeout`.
    pub fn wait_timeout(&self, timeout: Duration) -> Option<Cleanup> {
        // A timeout too large to add to now never ends, as with `wait`.
        self.wait_until(Instant::now().checked_add(timeout))
    }
    fn wait_until(&self, deadline: Option<Instant>) -> Option<Cleanup> {
        let mut state = lock(&self.0.state);
        loop {
            if let Some(result) = state.result.take() {
                return Some(result);
            }
            if state.closed {
                return None;
            }
            state = match deadline {
                None => self
                    .0
                    .ready
                    .wait(state)
                    .unwrap_or_else(PoisonError::into_inner),
                Some(deadline) => {
                    let left = deadline.saturating_duration_since(Instant::now());
                    if left.is_zero() {
                        return None;
                    }
                    self.0
                        .ready
                        .wait_timeout(state, left)
                        .unwrap_or_else(PoisonError::into_inner)
                        .0
                }
            };
        }
    }
}
impl Future for CleanupWatch {
    type Output = Option<Cleanup>;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut state = lock(&self.0.state);
        if let Some(result) = state.result.take() {
            Poll::Ready(Some(result))
        } else if state.closed {
            Poll::Ready(None)
        } else {
            if !state.wakers.iter().any(|w| w.will_wake(cx.waker())) {
                state.wakers.push(cx.waker().clone());
            }
            Poll::Pending
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Outcome, config};
    use std::thread;
    #[test]
    fn cleanup_completed_before_subscription_is_delivered() {
        for outcome in [Outcome::Unconfirmed, Outcome::Confirmed] {
            let attempt = Attempt::new();
            let mut config = config();
            config.profile = Some("test-profile".into());
            config.region = Some("test-region".into());
            let result = Cleanup::new(&config, Some("test-session".into()), outcome);
            attempt.report(result.clone());
            assert_eq!(attempt.observe_cleanup().try_take().unwrap(), result);
        }
    }

    #[test]
    fn cleanup_watch_resolves_none_once_no_report_can_come() {
        let attempt = Attempt::new();
        let watch = attempt.observe_cleanup();
        assert_eq!(watch.wait_timeout(Duration::from_millis(10)), None);
        let waiter = thread::spawn(move || watch.wait());
        thread::sleep(Duration::from_millis(20));
        drop(attempt);
        assert_eq!(waiter.join().unwrap(), None);
    }

    #[test]
    fn cleanup_watch_wakes_an_awaiting_task() {
        use std::task::Wake;
        struct Flag(std::sync::atomic::AtomicBool);
        impl Wake for Flag {
            fn wake(self: Arc<Self>) {
                self.0.store(true, Ordering::SeqCst);
            }
        }
        let attempt = Attempt::new();
        let mut watch = attempt.observe_cleanup();
        let flag = Arc::new(Flag(false.into()));
        let waker = Waker::from(flag.clone());
        let mut cx = Context::from_waker(&waker);
        assert!(Pin::new(&mut watch).poll(&mut cx).is_pending());
        let result = Cleanup::new(&config(), None, Outcome::MissingId);
        attempt.report(result.clone());
        assert!(flag.0.load(Ordering::SeqCst));
        assert_eq!(
            Pin::new(&mut watch).poll(&mut cx),
            Poll::Ready(Some(result))
        );
    }

    #[test]
    fn dropping_attempt_owner_cancels_its_worker() {
        let attempt = Attempt::new();
        let owner = attempt.guard();
        assert!(!attempt.is_cancelled());
        drop(owner);
        assert!(attempt.is_cancelled());
    }
}
