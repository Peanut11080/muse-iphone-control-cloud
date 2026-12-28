//! Single-flight session recovery: one rebuild per device per fault.
//!
//! A dropped CoreDevice tunnel / HID session is one fault (an *epoch*).
//! Whichever consumer notices first — a HID tap, the screenshot latest-frame
//! restart, or the PNG fallback — is the only one that may rebuild the
//! session for that epoch:
//!
//! - [`SessionRecovery::mark_fault`] opens an epoch when a live session
//!   fails (e.g. a HID command whose delivery is unknown; the command is
//!   never replayed). Marking the same device again joins the same epoch.
//! - [`SessionRecovery::claim`] elects exactly one leader to rebuild.
//!   Concurrent claimants wait for the leader's outcome instead of starting
//!   a second rebuild; this is what the PNG fallback does when it arrives
//!   while a recovery is already running.
//! - A failed rebuild stays recorded for the epoch: the next consumer of
//!   the same fault (typically the PNG fallback right after a failed
//!   latest-frame restart) gets that failure explicitly and must not
//!   rebuild again. Delivering the recorded failure closes the epoch, so a
//!   later, independent request may start a fresh recovery.
//! - A successful rebuild closes the epoch at once; consumers then use the
//!   rebuilt session and capture a genuinely new frame / PNG from it.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::watch;

/// Outcome of the one rebuild allowed for an epoch, shared with waiters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RecoveryOutcome {
    Succeeded,
    Failed(String),
}

/// What a consumer that needs a (re)built session should do.
pub(crate) enum RecoveryClaim {
    /// This caller is the only one allowed to rebuild for `epoch`; it must
    /// report the result through [`SessionRecovery::finish`].
    Leader(u64),
    /// Another caller is already rebuilding for this epoch: wait for the
    /// shared outcome, do not rebuild.
    Wait(u64, watch::Receiver<Option<RecoveryOutcome>>),
    /// The rebuild for this epoch already failed. The recorded failure is
    /// delivered (and the epoch closed) instead of rebuilding a second time.
    AlreadyFailed { epoch: u64, error: String },
}

enum State {
    Idle,
    /// A live session failed and was dropped; no rebuild attempted yet.
    Faulted { epoch: u64, udid: String, cause: String },
    Recovering { epoch: u64, udid: String, tx: watch::Sender<Option<RecoveryOutcome>>, started: Instant },
    /// The epoch's one rebuild failed; kept until delivered to one more
    /// consumer of the same fault, then the epoch closes.
    Failed { epoch: u64, udid: String, error: String },
}

impl State {
    fn epoch_udid(&self) -> Option<(u64, &str)> {
        match self {
            State::Idle => None,
            State::Faulted { epoch, udid, .. }
            | State::Recovering { epoch, udid, .. }
            | State::Failed { epoch, udid, .. } => Some((*epoch, udid)),
        }
    }
}

pub(crate) struct SessionRecovery {
    state: Mutex<State>,
    next_epoch: AtomicU64,
    /// Total rebuilds led since start (one per leader claim); logged so an
    /// isolation run can count rebuilds per fault.
    rebuilds: AtomicU64,
}

impl Default for SessionRecovery {
    fn default() -> Self {
        Self { state: Mutex::new(State::Idle), next_epoch: AtomicU64::new(1), rebuilds: AtomicU64::new(0) }
    }
}

fn same_device(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b)
}

impl SessionRecovery {
    /// Whether a fault epoch is open for `udid` (faulted, recovering
    /// or failed-undelivered): a direction cached before it must not
    /// be reused across the rebuild it leads to.
    pub(crate) fn fault_open(&self, udid: &str) -> bool {
        let state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        state.epoch_udid().is_some_and(|(_, open)| same_device(open, udid))
    }

    pub(crate) fn rebuild_count(&self) -> u64 {
        self.rebuilds.load(Ordering::Relaxed)
    }

    /// Records that the live session for `udid` failed (`cause`) and is being
    /// dropped. Returns the fault epoch: repeated faults of the same device
    /// while an epoch is open join that epoch rather than opening a new one,
    /// so a HID failure and the screenshot right after it are one fault.
    pub(crate) fn mark_fault(&self, udid: &str, cause: &str) -> u64 {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if let Some((epoch, open)) = state.epoch_udid() {
            if same_device(open, udid) {
                tracing::info!("align event=session_invalid_judged epoch={epoch} device={udid} joins_existing=true cause={cause}");
                return epoch;
            }
        }
        let epoch = self.next_epoch.fetch_add(1, Ordering::Relaxed);
        tracing::info!("align event=session_invalid_judged epoch={epoch} device={udid} joins_existing=false cause={cause}");
        *state = State::Faulted { epoch, udid: udid.to_string(), cause: cause.to_string() };
        epoch
    }

    /// Claims the right to rebuild the session for `udid`, or joins the
    /// rebuild / recorded failure of the current fault epoch. `who` names
    /// the consumer for the log (`hid_open`, `png_screenshot`, ...).
    pub(crate) fn claim(&self, udid: &str, who: &str) -> RecoveryClaim {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        match &*state {
            State::Recovering { epoch, udid: open, tx, .. } if same_device(open, udid) => {
                tracing::info!("align event=recovery_waiter epoch={epoch} who={who} device={udid} (joining in-flight rebuild)");
                return RecoveryClaim::Wait(*epoch, tx.subscribe());
            }
            State::Failed { epoch, udid: open, error } if same_device(open, udid) => {
                let (epoch, error) = (*epoch, error.clone());
                // Delivering the recorded failure closes the epoch: the next
                // independent request is a new fault boundary and may retry.
                *state = State::Idle;
                tracing::info!(
                    "align event=recovery_already_failed epoch={epoch} who={who} device={udid}: not rebuilding again for the same fault"
                );
                return RecoveryClaim::AlreadyFailed { epoch, error };
            }
            _ => {}
        }
        // Idle, a faulted session of this device awaiting its one rebuild, or
        // a stale epoch of another device (only one device is controlled at a
        // time; its fault must not block this one).
        let (epoch, cause) = match &*state {
            State::Faulted { epoch, udid: open, cause } if same_device(open, udid) => (*epoch, cause.clone()),
            _ => (self.next_epoch.fetch_add(1, Ordering::Relaxed), "no live session".to_string()),
        };
        let (tx, _rx) = watch::channel(None);
        *state = State::Recovering { epoch, udid: udid.to_string(), tx, started: Instant::now() };
        let rebuilds = self.rebuilds.fetch_add(1, Ordering::Relaxed) + 1;
        tracing::info!("align event=recovery_start epoch={epoch} who={who} device={udid} rebuilds={rebuilds} cause={cause}");
        RecoveryClaim::Leader(epoch)
    }

    /// The leader reports its rebuild result. Success closes the epoch;
    /// failure is recorded for the epoch (and shared with waiters) so the
    /// next consumer of the same fault errors instead of rebuilding again.
    pub(crate) fn finish(&self, epoch: u64, outcome: RecoveryOutcome) {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let State::Recovering { epoch: open, udid, tx, started } = &*state else {
            tracing::warn!("session recovery epoch={epoch} finish ignored: no rebuild in flight");
            return;
        };
        if *open != epoch {
            tracing::warn!("session recovery epoch={epoch} finish ignored: epoch {open} is in flight");
            return;
        }
        let udid = udid.clone(); let elapsed_ms = started.elapsed().as_millis();
        let _ = tx.send(Some(outcome.clone()));
        match outcome {
            RecoveryOutcome::Succeeded => {
                tracing::info!("align event=recovery_end epoch={epoch} outcome=succeeded elapsed_ms={elapsed_ms} device={udid}");
                *state = State::Idle;
            }
            RecoveryOutcome::Failed(error) => {
                tracing::info!("align event=recovery_end epoch={epoch} outcome=failed elapsed_ms={elapsed_ms} device={udid} error={error}");
                *state = State::Failed { epoch, udid, error };
            }
        }
    }

    /// Closes a recorded-failure epoch at a request boundary. The
    /// request that led (or joined) the failed rebuild has already
    /// reported that failure to its own caller; leaving `Failed`
    /// parked would make the *next, independent* request (typically
    /// the next tap after a PNG screenshot that never returned)
    /// consume `AlreadyFailed` instead of leading a fresh recovery
    /// on a healthy session — the old screenshot would still be
    /// occupying the tap's recovery slot after it ended. Only a
    /// recorded failure is closed: an in-flight rebuild
    /// (`Recovering`) or an unclaimed fault (`Faulted`) is untouched,
    /// so this never cancels shared recovery or a half-cleaned
    /// connection's isolation. Returns whether an epoch was closed.
    /// The recorded-failure epoch currently parked for `udid`, if any.
    /// A request boundary snapshots this and closes only that epoch,
    /// so a late-exiting old request cannot clear a newer session's
    /// fault recorded after its own failure was already delivered.
    pub(crate) fn failed_epoch(&self, udid: &str) -> Option<u64> {
        let state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        match &*state {
            State::Failed { epoch, udid: open, .. } if same_device(open, udid) => Some(*epoch),
            _ => None,
        }
    }

    pub(crate) fn close_failed_epoch(&self, udid: &str, epoch: u64, who: &str) -> bool {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        match &*state {
            State::Failed { epoch: open_epoch, udid: open, .. }
                if same_device(open, udid) && *open_epoch == epoch =>
            {
                let epoch = *open_epoch;
                *state = State::Idle;
                tracing::info!(
                    "align event=recovery_failed_epoch_closed epoch={epoch} who={who} device={udid} (request boundary; next request may lead fresh recovery)"
                );
                true
            }
            _ => false,
        }
    }

    /// RAII leader handle: dropping it without [`RecoveryGuard::finish`]
    /// (panic, cancellation) records the rebuild as failed, so waiters and
    /// the next consumer get an explicit failure instead of hanging on an
    /// epoch nobody will ever finish.
    pub(crate) fn guard(self: &Arc<Self>, epoch: u64) -> RecoveryGuard {
        RecoveryGuard { recovery: Arc::clone(self), epoch, done: false }
    }

    /// Waits (bounded) for the in-flight rebuild a [`RecoveryClaim::Wait`]
    /// joined. `None` on timeout: the caller must error explicitly rather
    /// than start a second rebuild.
    pub(crate) async fn wait_outcome(
        mut rx: watch::Receiver<Option<RecoveryOutcome>>,
        budget: Duration,
    ) -> Option<RecoveryOutcome> {
        let deadline = tokio::time::Instant::now() + budget;
        // A ready watch value at the exact cutoff must not outrank
        // the caller's cutoff (Timeout polls its inner future first).
        if budget.is_zero() { return None; }
        let outcome = tokio::time::timeout_at(deadline, async {
            loop {
                if let Some(outcome) = rx.borrow_and_update().clone() {
                    return Some(outcome);
                }
                if rx.changed().await.is_err() {
                    return rx.borrow().clone();
                }
            }
        })
        .await
        .ok()
        .flatten();
        if tokio::time::Instant::now() >= deadline { None } else { outcome }
    }
}

/// Leader handle from [`SessionRecovery::guard`].
pub(crate) struct RecoveryGuard {
    recovery: Arc<SessionRecovery>,
    epoch: u64,
    done: bool,
}

impl RecoveryGuard {
    pub(crate) fn epoch(&self) -> u64 {
        self.epoch
    }

    pub(crate) fn finish(mut self, outcome: RecoveryOutcome) {
        self.done = true;
        self.recovery.finish(self.epoch, outcome);
    }
}

impl Drop for RecoveryGuard {
    fn drop(&mut self) {
        if !self.done {
            self.recovery.finish(self.epoch, RecoveryOutcome::Failed("session rebuild abandoned".into()));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::AtomicUsize;

    /// Runs `rebuild` under the single-flight rule the way a consumer does:
    /// leader runs it, waiter shares the outcome, already-failed errors
    /// without running it.
    async fn consume(
        recovery: &Arc<SessionRecovery>,
        udid: &str,
        who: &str,
        rebuild: impl std::future::Future<Output = Result<(), String>>,
    ) -> Result<(), String> {
        match recovery.claim(udid, who) {
            RecoveryClaim::Leader(epoch) => {
                let result = rebuild.await;
                recovery.finish(
                    epoch,
                    match &result {
                        Ok(()) => RecoveryOutcome::Succeeded,
                        Err(e) => RecoveryOutcome::Failed(e.clone()),
                    },
                );
                result
            }
            RecoveryClaim::Wait(_epoch, rx) => {
                match SessionRecovery::wait_outcome(rx, Duration::from_secs(5)).await {
                    Some(RecoveryOutcome::Succeeded) => Ok(()),
                    Some(RecoveryOutcome::Failed(e)) => Err(e),
                    None => Err("recovery wait timed out".into()),
                }
            }
            RecoveryClaim::AlreadyFailed { epoch, error } => {
                Err(format!("session recovery already failed (epoch {epoch}): {error}"))
            }
        }
    }

    /// Screenshot + HID faulting at the same time: exactly one rebuild runs,
    /// the other consumer waits for and shares its result.
    #[tokio::test]
    async fn concurrent_screenshot_and_hid_fault_rebuild_once() {
        let recovery = Arc::new(SessionRecovery::default());
        let rebuild_runs = Arc::new(AtomicUsize::new(0));
        let spawn_consumer = |who: &'static str| {
            let recovery = Arc::clone(&recovery);
            let rebuild_runs = Arc::clone(&rebuild_runs);
            tokio::spawn(async move {
                consume(&recovery, "UDID-1", who, async move {
                    rebuild_runs.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    Ok(())
                })
                .await
            })
        };
        let hid = spawn_consumer("hid_open");
        let shot = spawn_consumer("png_screenshot");
        assert_eq!(hid.await.unwrap(), Ok(()));
        assert_eq!(shot.await.unwrap(), Ok(()));
        assert_eq!(rebuild_runs.load(Ordering::SeqCst), 1, "same device, same fault: only one rebuild");
        assert_eq!(recovery.rebuild_count(), 1);
    }

    /// A failed rebuild is not retried by the next consumer of the same
    /// fault (the PNG fallback after a failed latest-frame restart): it gets
    /// the recorded failure explicitly, and only a later independent request
    /// may lead a fresh recovery.
    #[tokio::test]
    async fn recovery_failure_is_not_rebuilt_again_for_same_fault() {
        let recovery = Arc::new(SessionRecovery::default());
        let rebuild_runs = Arc::new(AtomicUsize::new(0));
        let failing = {
            let rebuild_runs = Arc::clone(&rebuild_runs);
            async move {
                rebuild_runs.fetch_add(1, Ordering::SeqCst);
                Err::<(), String>("tunnel handshake failed".into())
            }
        };
        // Leader: the screenshot latest-frame restart rebuilds and fails.
        let leader = consume(&recovery, "UDID-1", "hid_open", failing).await;
        assert_eq!(leader, Err("tunnel handshake failed".to_string()));
        // PNG fallback of the same screenshot: no second rebuild, explicit error.
        let png_runs = Arc::clone(&rebuild_runs);
        let png = consume(&recovery, "UDID-1", "png_screenshot", async move {
            png_runs.fetch_add(1, Ordering::SeqCst);
            Ok(())
        })
        .await;
        let png_err = png.expect_err("PNG fallback must error, not rebuild again");
        assert!(png_err.contains("already failed"), "{png_err}");
        assert!(png_err.contains("tunnel handshake failed"), "{png_err}");
        assert_eq!(rebuild_runs.load(Ordering::SeqCst), 1, "recovery failure must not be rebuilt a second time");
        assert_eq!(recovery.rebuild_count(), 1);
        // The recorded failure was delivered and the epoch closed: a later
        // independent request may lead a fresh recovery.
        let next = consume(&recovery, "UDID-1", "hid_open", async { Ok(()) }).await;
        assert_eq!(next, Ok(()));
        assert_eq!(recovery.rebuild_count(), 2);
    }

    /// HID command failure opens the epoch; the screenshot that follows leads
    /// the one rebuild for that same epoch, and a second fault mark during
    /// the rebuild joins it instead of opening another epoch.
    #[tokio::test]
    async fn hid_fault_and_screenshot_share_one_epoch() {
        let recovery = Arc::new(SessionRecovery::default());
        let epoch = recovery.mark_fault("UDID-1", "hid command failed");
        // Same fault noticed again (e.g. PNG path) joins the epoch.
        assert_eq!(recovery.mark_fault("udid-1", "png failed"), epoch);
        match recovery.claim("UDID-1", "hid_open") {
            RecoveryClaim::Leader(leader_epoch) => assert_eq!(leader_epoch, epoch),
            _ => panic!("screenshot must lead the rebuild for the HID fault epoch"),
        }
        assert_eq!(recovery.mark_fault("UDID-1", "hid command failed again"), epoch);
        recovery.finish(epoch, RecoveryOutcome::Failed("still down".into()));
        match recovery.claim("UDID-1", "png_screenshot") {
            RecoveryClaim::AlreadyFailed { epoch: failed_epoch, error } => {
                assert_eq!(failed_epoch, epoch);
                assert_eq!(error, "still down");
            }
            _ => panic!("PNG fallback must see the recorded failure, not rebuild"),
        }
        assert_eq!(recovery.rebuild_count(), 1);
    }

    /// A leader that vanishes without finishing (panic/cancel) records a
    /// failure: waiters are released and the next consumer errors instead of
    /// rebuilding or hanging.
    #[tokio::test]
    async fn abandoned_leader_records_failure() {
        let recovery = Arc::new(SessionRecovery::default());
        let RecoveryClaim::Leader(epoch) = recovery.claim("UDID-1", "hid_open") else {
            panic!("first claim must lead");
        };
        let guard = recovery.guard(epoch);
        let RecoveryClaim::Wait(_, rx) = recovery.claim("UDID-1", "png_screenshot") else {
            panic!("second claim must wait");
        };
        drop(guard);
        assert_eq!(
            SessionRecovery::wait_outcome(rx, Duration::from_secs(5)).await,
            Some(RecoveryOutcome::Failed("session rebuild abandoned".into()))
        );
        assert!(matches!(recovery.claim("UDID-1", "png_screenshot"), RecoveryClaim::AlreadyFailed { .. }));
        assert_eq!(recovery.rebuild_count(), 1);
    }

    /// Tap A waits on the shared recovery and hits its pre-send deadline;
    /// tap B is still waiting when recovery succeeds. A must return
    /// not-sent and never send late after recovery, B sends exactly once,
    /// and only one rebuild runs.
    #[tokio::test]
    async fn waiter_deadline_does_not_send_late_and_other_waiter_sends_once() {
        let recovery = Arc::new(SessionRecovery::default());
        let RecoveryClaim::Leader(epoch) = recovery.claim("UDID-1", "hid_open") else {
            panic!("first claim must lead");
        };
        let sends_a = Arc::new(AtomicUsize::new(0));
        let sends_b = Arc::new(AtomicUsize::new(0));
        let spawn_tap = |budget: Duration, sends: Arc<AtomicUsize>| {
            let recovery = Arc::clone(&recovery);
            tokio::spawn(async move {
                let RecoveryClaim::Wait(_, rx) = recovery.claim("UDID-1", "hid_open") else {
                    panic!("tap must wait on in-flight recovery");
                };
                match SessionRecovery::wait_outcome(rx, budget).await {
                    Some(RecoveryOutcome::Succeeded) => {
                        sends.fetch_add(1, Ordering::SeqCst);
                        Ok(())
                    }
                    Some(RecoveryOutcome::Failed(e)) => Err(e),
                    None => Err("tap pre-send deadline; not sent".to_string()),
                }
            })
        };
        let tap_a = spawn_tap(Duration::from_millis(20), Arc::clone(&sends_a));
        let tap_b = spawn_tap(Duration::from_secs(5), Arc::clone(&sends_b));
        // A expires while recovery is still running.
        assert_eq!(tap_a.await.unwrap(), Err("tap pre-send deadline; not sent".to_string()));
        assert_eq!(sends_a.load(Ordering::SeqCst), 0);
        // Recovery succeeds after A's deadline: B sends once, A stays unsent.
        tokio::time::sleep(Duration::from_millis(50)).await;
        recovery.finish(epoch, RecoveryOutcome::Succeeded);
        assert_eq!(tap_b.await.unwrap(), Ok(()));
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(sends_a.load(Ordering::SeqCst), 0, "A must not late-send after recovery");
        assert_eq!(sends_b.load(Ordering::SeqCst), 1, "B sends exactly once");
        assert_eq!(recovery.rebuild_count(), 1);
    }

    /// Simulated chain from the isolation logs: a PNG capture that
    /// never returns leads the shared recovery, the rebuild fails,
    /// and the screenshot request ends having reported the failure.
    /// The next round's tap must then lead a fresh recovery on a
    /// healthy session and send exactly once — not consume the
    /// screenshot's recorded failure (`AlreadyFailed`) after wasting
    /// its pre-send budget on probes. Without the request-boundary
    /// close, the tap below gets `AlreadyFailed` and never sends.
    #[tokio::test]
    async fn png_never_returns_does_not_poison_next_tap() {
        let recovery = Arc::new(SessionRecovery::default());
        // Screenshot round: PNG unresponsive, its recovery rebuild fails.
        let shot = consume(&recovery, "UDID-1", "png_screenshot", async {
            Err::<(), String>("PNG capture unresponsive, cancelled; tunnel rebuild failed".into())
        })
        .await;
        assert!(shot.is_err(), "screenshot reports its own failure");
        // Screenshot request boundary: recorded failure is closed, so
        // it cannot occupy the next tap's recovery slot.
        let failed = recovery.failed_epoch("UDID-1").expect("recorded failure parked");
        assert!(recovery.close_failed_epoch("UDID-1", failed, "screenshot"));
        assert!(!recovery.fault_open("UDID-1"));
        // Next round tap: leads a fresh recovery, healthy session, one send.
        let sends = Arc::new(AtomicUsize::new(0));
        let tap_sends = Arc::clone(&sends);
        let tap = consume(&recovery, "UDID-1", "hid_open", async move {
            tap_sends.fetch_add(1, Ordering::SeqCst);
            Ok(())
        })
        .await;
        assert_eq!(tap, Ok(()), "next tap recovers instead of eating AlreadyFailed");
        assert_eq!(sends.load(Ordering::SeqCst), 1, "tap sends exactly once, no late/double send");
        assert_eq!(recovery.rebuild_count(), 2, "one rebuild per request boundary");
    }

    /// The boundary close only drops a recorded failure: it must not
    /// cancel an in-flight shared recovery (waiters still share its
    /// outcome) nor an unclaimed fault awaiting its one rebuild.
    #[tokio::test]
    async fn close_failed_epoch_leaves_in_flight_recovery_alone() {
        let recovery = Arc::new(SessionRecovery::default());
        let epoch = recovery.mark_fault("UDID-1", "png failed");
        assert!(!recovery.close_failed_epoch("UDID-1", epoch, "screenshot"), "faulted epoch is not a recorded failure");
        let RecoveryClaim::Leader(leader_epoch) = recovery.claim("UDID-1", "png_screenshot") else {
            panic!("faulted epoch must still lead its one rebuild");
        };
        assert_eq!(leader_epoch, epoch);
        assert!(!recovery.close_failed_epoch("UDID-1", epoch, "screenshot"), "in-flight recovery must not be cancelled");
        let RecoveryClaim::Wait(_, rx) = recovery.claim("UDID-1", "hid_open") else {
            panic!("tap must wait on the in-flight recovery, not rebuild concurrently");
        };
        recovery.finish(epoch, RecoveryOutcome::Succeeded);
        assert_eq!(
            SessionRecovery::wait_outcome(rx, Duration::from_secs(5)).await,
            Some(RecoveryOutcome::Succeeded)
        );
        assert_eq!(recovery.rebuild_count(), 1);
    }

    /// Old screenshot exits late: its own recorded failure (epoch 1)
    /// was already delivered and closed, a new session then faulted
    /// and its rebuild failed (epoch 2). The old boundary close,
    /// scoped to epoch 1, must not clear epoch 2 — and a tap facing
    /// that genuinely broken new session must not send.
    #[tokio::test]
    async fn late_screenshot_close_does_not_clear_new_session_fault() {
        let recovery = Arc::new(SessionRecovery::default());
        // Old screenshot: PNG never returns, recovery fails (epoch 1).
        let shot = consume(&recovery, "UDID-1", "png_screenshot", async {
            Err::<(), String>("PNG unresponsive".into())
        }).await;
        assert!(shot.is_err());
        let old_epoch = recovery.failed_epoch("UDID-1").expect("old failure parked");
        // Same-fault consumer delivers epoch 1, closing it; the old
        // screenshot is still in cleanup and has not run its boundary.
        assert!(matches!(recovery.claim("UDID-1", "png_screenshot"), RecoveryClaim::AlreadyFailed { epoch, .. } if epoch == old_epoch));
        // New session faults and its one rebuild genuinely fails.
        let new = consume(&recovery, "UDID-1", "hid_open", async {
            Err::<(), String>("new session tunnel down".into())
        }).await;
        assert!(new.is_err());
        let new_epoch = recovery.failed_epoch("UDID-1").expect("new failure parked");
        assert_ne!(new_epoch, old_epoch);
        // Old screenshot finally exits: scoped close is a no-op.
        assert!(!recovery.close_failed_epoch("UDID-1", old_epoch, "screenshot"),
            "late close must not clear the new session's fault");
        assert_eq!(recovery.failed_epoch("UDID-1"), Some(new_epoch));
        // Tap on the genuinely broken session: explicit failure, no send.
        let sends = Arc::new(AtomicUsize::new(0));
        let tap_sends = Arc::clone(&sends);
        let tap = consume(&recovery, "UDID-1", "hid_open", async move {
            tap_sends.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }).await;
        assert!(tap.is_err(), "broken new session must not send");
        assert_eq!(sends.load(Ordering::SeqCst), 0);
    }

    /// A recorded failure of one device does not block another device.
    #[tokio::test]
    async fn other_device_is_not_blocked_by_failed_epoch() {
        let recovery = Arc::new(SessionRecovery::default());
        let _ = consume(&recovery, "UDID-1", "hid_open", async { Err::<(), String>("down".into()) }).await;
        let other = consume(&recovery, "UDID-2", "hid_open", async { Ok(()) }).await;
        assert_eq!(other, Ok(()));
        assert_eq!(recovery.rebuild_count(), 2);
    }
}
