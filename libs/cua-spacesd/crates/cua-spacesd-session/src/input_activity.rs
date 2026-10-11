// SPDX-License-Identifier: FSL-1.1-MIT
// Copyright (c) 2026 Cua AI, Inc.

//! Who is driving the guest pointer, and whether it is idle.
//!
//! Every path that injects input (ComputerService, media `interactive_input`,
//! cua-driver tools through `/mcp` and the Driver service) announces itself
//! here first and holds the pointer lock while it injects. Presence uses the
//! record two ways:
//!
//! - **Ownership:** the participant whose input was injected last, recently,
//!   owns the real pointer, so its cursor shape is the OS's real cursor.
//! - **Idleness:** the cursor-shape probe may move the real pointer only while
//!   nothing is pending and nothing was injected recently, and it holds the
//!   same lock, so a probe and an injection never interleave. An injection
//!   that arrives mid-probe is visible as `pending() > 0` before it waits for
//!   the lock, which makes the probe abort and restore first.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use cua_spacesd_provider_api::input_authority::{
    AdmissionKind, AuthorityError, CleanupReceipt, CleanupTicket, InputDispatchPermit,
    InputReservation, NativeInputAuthority, VerifiedSession,
};
use cua_spacesd_provider_api::{CheckedInputCleanup, ProviderError};
use tokio::sync::OwnedMutexGuard;

/// The last injected input.
#[derive(Debug, Clone, PartialEq)]
pub struct LastInput {
    /// `Principal.id` of whoever injected it (empty when unknown).
    pub principal: String,
    /// When it finished.
    pub at: Instant,
    /// Where it left the pointer, in global logical points, when known.
    pub position: Option<(f64, f64)>,
}

/// Input bookkeeping shared by every injection path. See the module docs.
#[derive(Debug)]
pub struct InputActivity {
    lock: Arc<tokio::sync::Mutex<()>>,
    pending: AtomicUsize,
    last: Mutex<Option<LastInput>>,
    authority: Arc<NativeInputAuthority>,
}

impl Default for InputActivity {
    fn default() -> Self {
        Self {
            lock: Arc::new(tokio::sync::Mutex::new(())),
            pending: AtomicUsize::new(0),
            last: Mutex::new(None),
            authority: cua_spacesd_provider_api::input_authority::process_authority().clone(),
        }
    }
}

/// The process-wide record every production injection path uses.
static GLOBAL: OnceLock<Arc<InputActivity>> = OnceLock::new();

/// Trusted startup configuration must run before any global input access.
/// Refuses replacement of an initialized record or its existing callers.
pub fn configure_global(authority: Arc<NativeInputAuthority>) -> Result<(), AuthorityError> {
    GLOBAL
        .set(InputActivity::with_authority(authority))
        .map_err(|_| AuthorityError::Busy)
}

pub fn global() -> &'static Arc<InputActivity> {
    GLOBAL.get_or_init(|| Arc::new(InputActivity::default()))
}

impl InputActivity {
    /// A fresh record (tests; production uses [`global`]).
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Construct with explicitly configured trusted authority. Production's
    /// existing global record remains disabled unless startup installs one.
    pub fn with_authority(authority: Arc<NativeInputAuthority>) -> Arc<Self> {
        Arc::new(Self {
            authority,
            ..Self::default()
        })
    }

    pub fn authority(&self) -> &Arc<NativeInputAuthority> {
        &self.authority
    }

    /// Fences generation before awaiting execution drain. Cleanup is trusted
    /// backend work and remains available after logout, expiry and cutoff.
    /// Availability requires checked release, drain, synchronization and no
    /// surviving admission reservations. Failure remains Unknown.
    pub async fn cleanup<F>(&self, cleanup: F) -> Result<CleanupReceipt, AuthorityError>
    where
        F: FnOnce() -> Result<CheckedInputCleanup, ProviderError>,
    {
        let ticket = self.authority.begin_cleanup()?;
        self.drain_cleanup(ticket, cleanup).await
    }

    /// Exact typed owner release; stale session/generation/media binding cannot
    /// fence a replacement lease. Trusted server revoke uses cleanup instead.
    pub async fn release<F>(
        &self,
        session: &VerifiedSession,
        generation: u64,
        cleanup: F,
    ) -> Result<CleanupReceipt, AuthorityError>
    where
        F: FnOnce() -> Result<CheckedInputCleanup, ProviderError>,
    {
        let ticket = self.authority.begin_release(session, generation)?;
        self.drain_cleanup(ticket, cleanup).await
    }

    pub(crate) async fn drain_cleanup<F>(
        &self,
        ticket: CleanupTicket,
        cleanup: F,
    ) -> Result<CleanupReceipt, AuthorityError>
    where
        F: FnOnce() -> Result<CheckedInputCleanup, ProviderError>,
    {
        let _execution = self.lock.clone().lock_owned().await;
        self.authority.complete_cleanup(ticket, cleanup())
    }

    /// Trusted server-side revocation after auth loss, bound to the old lease.
    pub async fn cleanup_generation<F>(
        &self,
        generation: u64,
        cleanup: F,
    ) -> Result<CleanupReceipt, AuthorityError>
    where
        F: FnOnce() -> Result<CheckedInputCleanup, ProviderError>,
    {
        let ticket = self.authority.begin_cleanup_generation(generation)?;
        self.drain_cleanup(ticket, cleanup).await
    }

    pub fn cleanup_blocking<F>(&self, cleanup: F) -> Result<CleanupReceipt, AuthorityError>
    where
        F: FnOnce() -> Result<CheckedInputCleanup, ProviderError>,
    {
        let ticket = self.authority.begin_cleanup()?;
        self.drain_cleanup_blocking(ticket, cleanup)
    }

    pub fn release_blocking<F>(
        &self,
        session: &VerifiedSession,
        generation: u64,
        cleanup: F,
    ) -> Result<CleanupReceipt, AuthorityError>
    where
        F: FnOnce() -> Result<CheckedInputCleanup, ProviderError>,
    {
        let ticket = self.authority.begin_release(session, generation)?;
        self.drain_cleanup_blocking(ticket, cleanup)
    }

    fn drain_cleanup_blocking<F>(
        &self,
        ticket: CleanupTicket,
        cleanup: F,
    ) -> Result<CleanupReceipt, AuthorityError>
    where
        F: FnOnce() -> Result<CheckedInputCleanup, ProviderError>,
    {
        let _execution = self.lock.clone().blocking_lock_owned();
        self.authority.complete_cleanup(ticket, cleanup())
    }

    /// Announce an injection: counted as pending at once, before the caller
    /// waits for the pointer lock.
    pub fn announce(self: &Arc<Self>, principal: &str) -> Announced {
        self.announce_reserved(
            principal,
            self.authority.reserve(AdmissionKind::NativeInput),
        )
    }

    /// Only a server-verified local token can announce exclusive owner input.
    pub fn announce_verified(
        self: &Arc<Self>,
        principal: &str,
        session: &VerifiedSession,
        generation: u64,
    ) -> Announced {
        self.announce_reserved(principal, self.authority.reserve_owner(session, generation))
    }

    fn announce_reserved(
        self: &Arc<Self>,
        principal: &str,
        reservation: Result<InputReservation, AuthorityError>,
    ) -> Announced {
        self.pending.fetch_add(1, Ordering::SeqCst);
        Announced {
            activity: self.clone(),
            principal: principal.to_owned(),
            position: None,
            done: false,
            reservation: Some(reservation),
            accepted: self.authority.is_disabled(),
        }
    }

    /// Record activity that does not inject through a locked path (for
    /// example the driver's cursor hook reporting an agent move).
    pub fn note(&self, principal: &str, position: Option<(f64, f64)>) {
        *self.last.lock().unwrap() = Some(LastInput {
            principal: principal.to_owned(),
            at: Instant::now(),
            position,
        });
    }

    /// Injections announced and not finished.
    pub fn pending(&self) -> usize {
        self.pending.load(Ordering::SeqCst)
    }

    /// The last injected input.
    pub fn last(&self) -> Option<LastInput> {
        self.last.lock().unwrap().clone()
    }

    /// Nothing pending and nothing injected within `quiet`.
    pub fn idle_for(&self, quiet: Duration) -> bool {
        self.pending() == 0 && self.last().is_none_or(|last| last.at.elapsed() >= quiet)
    }

    /// The pointer lock, if nobody holds it (the probe never waits).
    pub fn try_lock_pointer(&self) -> Option<InputProbeGuard> {
        if !self.authority.probes_allowed() {
            return None;
        }
        let reservation = self.authority.reserve(AdmissionKind::NativeInput).ok()?;
        let guard = self.lock.clone().try_lock_owned().ok()?;
        let permit = reservation.into_permit().ok()?;
        Some(InputProbeGuard {
            permit,
            _guard: guard,
        })
    }
}

/// Holds both probe admission and execution serialization. Physical probes
/// need the same immediate per-event check as injected input.
#[derive(Debug)]
pub struct InputProbeGuard {
    permit: InputDispatchPermit,
    _guard: OwnedMutexGuard<()>,
}
impl InputProbeGuard {
    pub fn check_event(&self) -> Result<(), AuthorityError> {
        self.permit.check_event()
    }
    pub fn dispatch_permit(&self) -> &InputDispatchPermit {
        &self.permit
    }
}

/// An announced injection. Acquire the pointer lock before injecting; the
/// record is written when the guard (or this, if never acquired) drops.
#[derive(Debug)]
pub struct Announced {
    activity: Arc<InputActivity>,
    principal: String,
    position: Option<(f64, f64)>,
    done: bool,
    reservation: Option<Result<InputReservation, AuthorityError>>,
    accepted: bool,
}

impl Announced {
    /// Admission is checked before queue/sequence mutation, then again after locking.
    pub fn check_admission(&self) -> Result<(), AuthorityError> {
        self.reservation
            .as_ref()
            .ok_or(AuthorityError::Unknown)?
            .as_ref()
            .map_err(|error| *error)?
            .check_event()
    }
    /// Where the injection leaves the pointer, when known.
    pub fn at(mut self, position: Option<(f64, f64)>) -> Self {
        self.position = position;
        self
    }

    /// Wait for the pointer lock (async paths).
    pub async fn acquire(mut self) -> Result<InputGuard, AuthorityError> {
        let guard = self.activity.lock.clone().lock_owned().await;
        let permit = self
            .reservation
            .take()
            .ok_or(AuthorityError::Unknown)??
            .into_permit()?;
        self.accepted = true;
        Ok(InputGuard {
            announced: self,
            _guard: guard,
            permit,
        })
    }

    /// Wait for the pointer lock from a blocking thread.
    pub fn acquire_blocking(mut self) -> Result<InputGuard, AuthorityError> {
        let guard = self.activity.lock.clone().blocking_lock_owned();
        let permit = self
            .reservation
            .take()
            .ok_or(AuthorityError::Unknown)??
            .into_permit()?;
        self.accepted = true;
        Ok(InputGuard {
            announced: self,
            _guard: guard,
            permit,
        })
    }

    fn finish(&mut self) {
        if self.done {
            return;
        }
        self.done = true;
        if self.accepted {
            self.activity.note(&self.principal, self.position);
        }
        self.activity.pending.fetch_sub(1, Ordering::SeqCst);
    }
}

impl Drop for Announced {
    fn drop(&mut self) {
        self.finish();
    }
}

/// Holds the pointer lock while input is injected.
#[derive(Debug)]
pub struct InputGuard {
    announced: Announced,
    permit: InputDispatchPermit,
    _guard: OwnedMutexGuard<()>,
}

impl InputGuard {
    /// Borrow while this guard owns the execution lock. Every native event
    /// must validate this permit immediately before its side effect.
    pub fn dispatch_permit(&self) -> &InputDispatchPermit {
        &self.permit
    }
    pub fn check_event(&self) -> Result<(), AuthorityError> {
        self.permit.check_event()
    }

    /// Correct the recorded end position (known only after injecting).
    pub fn set_position(&mut self, position: Option<(f64, f64)>) {
        self.announced.position = position;
    }
}

impl Drop for InputGuard {
    fn drop(&mut self) {
        self.announced.finish();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn announcing_is_pending_until_the_guard_drops_and_records_the_owner() {
        let a = InputActivity::new();
        assert!(a.idle_for(Duration::from_millis(0)));
        let announced = a.announce("alice").at(Some((1.0, 2.0)));
        assert_eq!(a.pending(), 1);
        assert!(!a.idle_for(Duration::from_millis(0)));
        let guard = announced.acquire().await.unwrap();
        assert!(a.try_lock_pointer().is_none(), "injection holds the lock");
        drop(guard);
        assert_eq!(a.pending(), 0);
        let last = a.last().unwrap();
        assert_eq!(last.principal, "alice");
        assert_eq!(last.position, Some((1.0, 2.0)));
        assert!(
            !a.idle_for(Duration::from_secs(5)),
            "recent input is not idle"
        );
        assert!(a.try_lock_pointer().is_some());
    }

    #[tokio::test]
    async fn a_pending_injection_waits_for_the_probe_lock() {
        let a = InputActivity::new();
        let probe = a.try_lock_pointer().unwrap();
        let announced = a.announce("bob");
        assert_eq!(
            a.pending(),
            1,
            "the probe sees the injection before it waits"
        );
        let waiter = tokio::spawn(async move { announced.acquire().await });
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(!waiter.is_finished());
        drop(probe);
        let guard = tokio::time::timeout(Duration::from_secs(2), waiter)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        drop(guard);
        assert_eq!(a.pending(), 0);
    }
    struct FixtureClock;
    impl cua_spacesd_provider_api::input_authority::AuthorityClock for FixtureClock {
        fn now(&self) -> cua_spacesd_provider_api::input_authority::ClockSample {
            cua_spacesd_provider_api::input_authority::ClockSample {
                unix_ms: (cua_spacesd_provider_api::input_authority::PILOT_CUTOFF_UNIX_SECONDS
                    - 60)
                    * 1000,
                monotonic_ms: 0,
            }
        }
    }
    struct FixtureVerifier;
    impl cua_spacesd_provider_api::input_authority::SessionVerifier for FixtureVerifier {
        fn verify_active(
            &self,
            proof: &cua_spacesd_provider_api::input_authority::SessionProof,
            _: u64,
        ) -> Result<cua_spacesd_provider_api::input_authority::OwnerSession, AuthorityError>
        {
            if proof.evidence != b"fixture-only" {
                return Err(AuthorityError::AuthenticationRequired);
            }
            Ok(cua_spacesd_provider_api::input_authority::OwnerSession {
                owner: "owner".into(),
                session: "session".into(),
            })
        }
    }
    fn successful_cleanup() -> Result<CheckedInputCleanup, ProviderError> {
        Ok(CheckedInputCleanup {
            released_keys: 0,
            released_buttons: 0,
            drained: true,
            synchronized: true,
        })
    }
    async fn enabled_fixture() -> (Arc<InputActivity>, VerifiedSession) {
        use cua_spacesd_provider_api::input_authority::{
            GuestIdentity, LeaseBinding, SessionProof, PILOT_CUTOFF_UNIX_SECONDS,
        };
        let guest = GuestIdentity {
            canonical_guest: "guest".into(),
            incarnation: "boot".into(),
        };
        let authority = NativeInputAuthority::enabled(
            guest.clone(),
            "input".into(),
            Arc::new(FixtureVerifier),
            Arc::new(FixtureClock),
        )
        .unwrap();
        let session = authority
            .verify_session(SessionProof {
                audience: "input".into(),
                binding: LeaseBinding {
                    guest,
                    media_session: "media".into(),
                    geometry_generation: 4,
                },
                nonce: "fixture-nonce".into(),
                expires_unix_ms: (PILOT_CUTOFF_UNIX_SECONDS - 10) * 1000,
                evidence: b"fixture-only".to_vec(),
            })
            .unwrap();
        let activity = InputActivity::with_authority(authority);
        activity.cleanup(successful_cleanup).await.unwrap();
        (activity, session)
    }
    #[tokio::test]
    async fn enabled_take_refuses_queued_native_input_and_physical_probe() {
        let (a, session) = enabled_fixture().await;
        let queued = a.announce("agent");
        assert_eq!(
            a.authority.take(&session, 1, "take").unwrap_err(),
            AuthorityError::Busy
        );
        drop(queued);
        let probe = a.try_lock_pointer().unwrap();
        assert_eq!(
            a.authority.take(&session, 1, "take").unwrap_err(),
            AuthorityError::Busy
        );
        drop(probe);
        let lease = a.authority.take(&session, 1, "take").unwrap();
        assert!(a.try_lock_pointer().is_none());
        assert_eq!(
            a.announce("agent").acquire().await.unwrap_err(),
            AuthorityError::NotOwner
        );
        assert!(a.last().is_none());
        assert_eq!(a.pending(), 0);
        let guard = a
            .announce_verified("owner", &session, lease.generation)
            .acquire()
            .await
            .unwrap();
        guard.check_event().unwrap();
        drop(guard);
        assert_eq!(a.last().unwrap().principal, "owner");
    }
    #[tokio::test]
    async fn cleanup_fences_before_waiting_for_execution_and_denies_queued_owner() {
        let (a, session) = enabled_fixture().await;
        let lease = a.authority.take(&session, 1, "take").unwrap();
        let guard = a
            .announce_verified("owner", &session, lease.generation)
            .acquire()
            .await
            .unwrap();
        let queued = a.announce_verified("owner", &session, lease.generation);
        let cleanup_activity = a.clone();
        let cleanup =
            tokio::spawn(async move { cleanup_activity.cleanup(successful_cleanup).await });
        tokio::task::yield_now().await;
        assert_eq!(a.authority.generation().unwrap(), lease.generation + 1);
        assert_eq!(guard.check_event().unwrap_err(), AuthorityError::Revoking);
        assert!(!cleanup.is_finished());
        drop(guard);
        // Queued reservation keeps cleanup unavailable until drained. It cannot
        // inject either after Revoking or after the resulting Unknown state.
        assert_eq!(queued.acquire().await.unwrap_err(), AuthorityError::Unknown);
        assert_eq!(
            cleanup.await.unwrap().unwrap_err(),
            AuthorityError::CleanupFailed
        );
        assert_eq!(a.pending(), 0);
        let receipt = a.cleanup(successful_cleanup).await.unwrap();
        assert!(receipt.available);
    }
    #[tokio::test]
    async fn cancelled_cleanup_lock_wait_keeps_fence_and_allows_scoped_retry() {
        // Exercise owner Release, trusted generic cleanup, and scoped retry.
        for path in 0..3 {
            let (a, session) = enabled_fixture().await;
            let lease = a.authority.take(&session, 1, "take").unwrap();
            let guard = a
                .announce_verified("owner", &session, lease.generation)
                .acquire()
                .await
                .unwrap();
            let called = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let task_called = called.clone();
            let task_activity = a.clone();
            let task = tokio::spawn(async move {
                let cleanup = || {
                    task_called.store(true, std::sync::atomic::Ordering::SeqCst);
                    successful_cleanup()
                };
                match path {
                    0 => {
                        task_activity
                            .release(&session, lease.generation, cleanup)
                            .await
                    }
                    1 => task_activity.cleanup(cleanup).await,
                    _ => {
                        task_activity
                            .cleanup_generation(lease.generation, cleanup)
                            .await
                    }
                }
            });
            tokio::task::yield_now().await;
            let fenced = a.authority.generation().unwrap();
            assert_eq!(fenced, lease.generation + 1);
            assert_eq!(guard.check_event().unwrap_err(), AuthorityError::Revoking);
            assert!(!task.is_finished());
            task.abort();
            assert!(task.await.unwrap_err().is_cancelled());
            assert!(!called.load(std::sync::atomic::Ordering::SeqCst));
            assert_eq!(a.authority.generation().unwrap(), fenced);
            assert_eq!(guard.check_event().unwrap_err(), AuthorityError::Unknown);
            assert!(a.announce("agent").check_admission().is_err());
            assert_eq!(
                a.cleanup_generation(lease.generation, successful_cleanup)
                    .await
                    .unwrap_err(),
                AuthorityError::StaleGeneration
            );
            drop(guard);
            let receipt = a
                .cleanup_generation(fenced, successful_cleanup)
                .await
                .unwrap();
            assert!(receipt.available);
        }
    }
}
