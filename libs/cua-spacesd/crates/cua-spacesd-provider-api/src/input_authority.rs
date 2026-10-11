// SPDX-License-Identifier: FSL-1.1-MIT
// Copyright (c) 2026 Cua AI, Inc.

//! Optional native dispatch authority. This covers cooperating native dispatch
//! and admissions only, not independent X11, CDP, shell or noVNC access.
//! No network claim, JSON field, UID or media session id is authentication.
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

pub const PILOT_CUTOFF_UNIX_SECONDS: u64 = 1_791_695_778;
const MAX_LEASE_MS: u64 = 5_000;

static PROCESS_AUTHORITY: OnceLock<Arc<NativeInputAuthority>> = OnceLock::new();
/// Trusted startup-only registration. Never expose to untrusted RPC requests.
pub fn configure_process_authority(
    authority: Arc<NativeInputAuthority>,
) -> Result<(), AuthorityError> {
    PROCESS_AUTHORITY
        .set(authority)
        .map_err(|_| AuthorityError::Busy)
}
pub fn process_authority() -> &'static Arc<NativeInputAuthority> {
    PROCESS_AUTHORITY.get_or_init(NativeInputAuthority::disabled)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuestIdentity {
    pub canonical_guest: String,
    pub incarnation: String,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnerSession {
    pub owner: String,
    pub session: String,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeaseBinding {
    pub guest: GuestIdentity,
    pub media_session: String,
    pub geometry_generation: u64,
}
/// Untrusted evidence supplied to a configured, trusted server verifier.
/// The verifier must authenticate all fields, reject replay, and consult fresh
/// revocable session state on every call. Cached JWT validity is insufficient.
#[derive(Clone)]
pub struct SessionProof {
    pub audience: String,
    pub binding: LeaseBinding,
    pub nonce: String,
    pub expires_unix_ms: u64,
    pub evidence: Vec<u8>,
}
impl fmt::Debug for SessionProof {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SessionProof(<redacted>)")
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthorityError {
    AuthenticationRequired,
    InvalidBinding,
    Busy,
    Unknown,
    Revoking,
    NotOwner,
    StaleGeneration,
    Expired,
    Cutoff,
    UnknownOperation,
    CleanupFailed,
    Poisoned,
}
impl fmt::Display for AuthorityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for AuthorityError {}

/// Trusted integration seam, intentionally default-deny. A real implementation
/// must bind audience, canonical guest/incarnation, media session, nonce and
/// expiry to server-authenticated identity and freshly active owner session.
pub trait SessionVerifier: Send + Sync {
    fn verify_active(
        &self,
        proof: &SessionProof,
        now_unix_ms: u64,
    ) -> Result<OwnerSession, AuthorityError>;
}
#[derive(Debug)]
pub struct DenySessionVerifier;
impl SessionVerifier for DenySessionVerifier {
    fn verify_active(&self, _: &SessionProof, _: u64) -> Result<OwnerSession, AuthorityError> {
        Err(AuthorityError::AuthenticationRequired)
    }
}
#[derive(Debug, Clone, Copy)]
pub struct ClockSample {
    pub unix_ms: u64,
    pub monotonic_ms: u64,
}
pub trait AuthorityClock: Send + Sync {
    fn now(&self) -> ClockSample;
}
pub struct SystemAuthorityClock {
    origin: Instant,
}
impl Default for SystemAuthorityClock {
    fn default() -> Self {
        Self {
            origin: Instant::now(),
        }
    }
}
impl AuthorityClock for SystemAuthorityClock {
    fn now(&self) -> ClockSample {
        ClockSample {
            unix_ms: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis()
                .try_into()
                .unwrap_or(u64::MAX),
            monotonic_ms: self
                .origin
                .elapsed()
                .as_millis()
                .try_into()
                .unwrap_or(u64::MAX),
        }
    }
}
/// Sealed, local evidence minted only after the configured verifier succeeds.
#[derive(Clone)]
pub struct VerifiedSession {
    issuer: u64,
    owner: OwnerSession,
    proof: Arc<SessionProof>,
}
impl VerifiedSession {
    /// Metadata from the trusted verifier; never exposes proof evidence.
    pub fn owner_session(&self) -> &OwnerSession {
        &self.owner
    }
    pub fn binding(&self) -> &LeaseBinding {
        &self.proof.binding
    }
}
impl fmt::Debug for VerifiedSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("VerifiedSession(<redacted>)")
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdmissionKind {
    NativeInput,
    AgentRunner,
    InteractiveOperator,
    Shell,
    BrowserMutation,
    Unclassified,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeaseReceipt {
    pub binding: LeaseBinding,
    pub generation: u64,
    pub deadline_unix_ms: u64,
}
/// Local unsigned result, not an authenticated availability assertion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CleanupReceipt {
    pub generation: u64,
    pub available: bool,
}
#[derive(Debug)]
struct Lease {
    session: VerifiedSession,
    receipt: LeaseReceipt,
    monotonic_deadline: u64,
    request: String,
}
#[derive(Debug)]
enum Phase {
    Disabled,
    Unknown,
    Idle,
    Exclusive(Lease),
    Revoking,
}
#[derive(Debug)]
struct State {
    phase: Phase,
    generation: u64,
    next_admission: u64,
    admissions: BTreeMap<u64, AdmissionKind>,
    consumed_nonces: BTreeSet<(String, String, String)>,
}
pub struct NativeInputAuthority {
    issuer: u64,
    guest: GuestIdentity,
    audience: String,
    verifier: Arc<dyn SessionVerifier>,
    clock: Arc<dyn AuthorityClock>,
    state: Arc<Mutex<State>>,
}
impl fmt::Debug for NativeInputAuthority {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NativeInputAuthority")
            .finish_non_exhaustive()
    }
}
impl Default for NativeInputAuthority {
    fn default() -> Self {
        Self::construct(
            GuestIdentity {
                canonical_guest: String::new(),
                incarnation: String::new(),
            },
            String::new(),
            Arc::new(DenySessionVerifier),
            Arc::new(SystemAuthorityClock::default()),
            Phase::Disabled,
        )
    }
}
impl NativeInputAuthority {
    fn construct(
        guest: GuestIdentity,
        audience: String,
        verifier: Arc<dyn SessionVerifier>,
        clock: Arc<dyn AuthorityClock>,
        phase: Phase,
    ) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        Self {
            issuer: NEXT.fetch_add(1, Ordering::Relaxed),
            guest,
            audience,
            verifier,
            clock,
            state: Arc::new(Mutex::new(State {
                phase,
                generation: 0,
                next_admission: 0,
                admissions: BTreeMap::new(),
                consumed_nonces: BTreeSet::new(),
            })),
        }
    }
    /// Explicit trusted configuration; enabled instances restart Unknown. Only
    /// checked native cleanup and admission reconciliation may establish Idle.
    pub fn enabled(
        guest: GuestIdentity,
        audience: String,
        verifier: Arc<dyn SessionVerifier>,
        clock: Arc<dyn AuthorityClock>,
    ) -> Result<Arc<Self>, AuthorityError> {
        if guest.canonical_guest.is_empty() || guest.incarnation.is_empty() || audience.is_empty() {
            return Err(AuthorityError::InvalidBinding);
        }
        Ok(Arc::new(Self::construct(
            guest,
            audience,
            verifier,
            clock,
            Phase::Unknown,
        )))
    }
    pub fn disabled() -> Arc<Self> {
        Arc::new(Self::default())
    }
    pub fn verify_session(&self, proof: SessionProof) -> Result<VerifiedSession, AuthorityError> {
        let now = self.clock.now();
        self.validate_proof(&proof, now)?;
        let owner = self.verifier.verify_active(&proof, now.unix_ms)?;
        self.validate_proof(&proof, self.clock.now())?;
        if owner.owner.is_empty() || owner.session.is_empty() {
            return Err(AuthorityError::AuthenticationRequired);
        }
        Ok(VerifiedSession {
            issuer: self.issuer,
            owner,
            proof: Arc::new(proof),
        })
    }
    fn validate_proof(&self, proof: &SessionProof, now: ClockSample) -> Result<(), AuthorityError> {
        if now.unix_ms >= PILOT_CUTOFF_UNIX_SECONDS * 1000 {
            return Err(AuthorityError::Cutoff);
        }
        if proof.expires_unix_ms <= now.unix_ms {
            return Err(AuthorityError::Expired);
        }
        if proof.audience != self.audience
            || proof.binding.guest != self.guest
            || proof.binding.media_session.is_empty()
            || proof.nonce.is_empty()
        {
            return Err(AuthorityError::InvalidBinding);
        }
        Ok(())
    }
    fn authenticate(
        &self,
        session: &VerifiedSession,
        now: ClockSample,
    ) -> Result<(), AuthorityError> {
        if session.issuer != self.issuer {
            return Err(AuthorityError::AuthenticationRequired);
        }
        self.validate_proof(&session.proof, now)?;
        if self.verifier.verify_active(&session.proof, now.unix_ms)? != session.owner {
            return Err(AuthorityError::NotOwner);
        }
        // A verifier may block; its entry timestamp cannot authorize work at
        // return. This local check does not invoke the verifier under state.
        self.validate_proof(&session.proof, self.clock.now())
    }
    /// Atomic take never replaces an existing lease or implicitly stops work.
    /// Exact retries of the same request return the original live receipt.
    pub fn take(
        &self,
        session: &VerifiedSession,
        expected_generation: u64,
        request: &str,
    ) -> Result<LeaseReceipt, AuthorityError> {
        let now = self.clock.now();
        self.authenticate(session, now)?;
        if request.is_empty() {
            return Err(AuthorityError::InvalidBinding);
        }
        let mut state = self.state.lock().map_err(|_| AuthorityError::Poisoned)?;
        let now = self.clock.now();
        self.validate_proof(&session.proof, now)?;
        if let Phase::Exclusive(lease) = &state.phase {
            if lease.request == request
                && lease.session.owner == session.owner
                && lease.session.proof.binding == session.proof.binding
                && lease.receipt.generation == expected_generation.saturating_add(1)
            {
                Self::live(lease, now)?;
                return Ok(lease.receipt.clone());
            }
            return Err(AuthorityError::Busy);
        }
        match state.phase {
            Phase::Unknown => return Err(AuthorityError::Unknown),
            Phase::Revoking => return Err(AuthorityError::Revoking),
            Phase::Disabled => return Err(AuthorityError::Unknown),
            Phase::Idle => {}
            Phase::Exclusive(_) => unreachable!(),
        }
        if state.generation != expected_generation {
            return Err(AuthorityError::StaleGeneration);
        }
        if !state.admissions.is_empty() {
            return Err(AuthorityError::Busy);
        }
        let nonce = (
            session.owner.owner.clone(),
            session.owner.session.clone(),
            session.proof.nonce.clone(),
        );
        if state.consumed_nonces.contains(&nonce) {
            return Err(AuthorityError::AuthenticationRequired);
        }
        let now = self.clock.now();
        self.validate_proof(&session.proof, now)?;
        state.consumed_nonces.insert(nonce);
        state.generation = state
            .generation
            .checked_add(1)
            .ok_or(AuthorityError::Unknown)?;
        let deadline = now
            .unix_ms
            .saturating_add(MAX_LEASE_MS)
            .min(session.proof.expires_unix_ms)
            .min(PILOT_CUTOFF_UNIX_SECONDS * 1000);
        let receipt = LeaseReceipt {
            binding: session.proof.binding.clone(),
            generation: state.generation,
            deadline_unix_ms: deadline,
        };
        state.phase = Phase::Exclusive(Lease {
            session: session.clone(),
            receipt: receipt.clone(),
            monotonic_deadline: now.monotonic_ms.saturating_add(deadline - now.unix_ms),
            request: request.to_owned(),
        });
        Ok(receipt)
    }
    fn live(lease: &Lease, now: ClockSample) -> Result<(), AuthorityError> {
        if now.unix_ms >= PILOT_CUTOFF_UNIX_SECONDS * 1000 {
            return Err(AuthorityError::Cutoff);
        }
        if now.unix_ms >= lease.receipt.deadline_unix_ms
            || now.monotonic_ms >= lease.monotonic_deadline
        {
            return Err(AuthorityError::Expired);
        }
        Ok(())
    }
    /// Renewal uses new server-verified evidence and freshly active session
    /// state. Browser heartbeat/cached-token validity cannot renew ownership.
    pub fn renew(
        &self,
        session: &VerifiedSession,
        generation: u64,
    ) -> Result<LeaseReceipt, AuthorityError> {
        let now = self.clock.now();
        self.authenticate(session, now)?;
        let mut state = self.state.lock().map_err(|_| AuthorityError::Poisoned)?;
        let now = self.clock.now();
        self.validate_proof(&session.proof, now)?;
        let nonce = (
            session.owner.owner.clone(),
            session.owner.session.clone(),
            session.proof.nonce.clone(),
        );
        if state.consumed_nonces.contains(&nonce) {
            return Err(AuthorityError::AuthenticationRequired);
        }
        let Phase::Exclusive(lease) = &mut state.phase else {
            return Err(AuthorityError::NotOwner);
        };
        Self::live(lease, now)?;
        if lease.receipt.generation != generation {
            return Err(AuthorityError::StaleGeneration);
        }
        if lease.session.owner != session.owner || lease.receipt.binding != session.proof.binding {
            return Err(AuthorityError::NotOwner);
        }
        if lease.session.proof.nonce == session.proof.nonce {
            return Err(AuthorityError::AuthenticationRequired);
        }
        let now = self.clock.now();
        self.validate_proof(&session.proof, now)?;
        Self::live(lease, now)?;
        let deadline = now
            .unix_ms
            .saturating_add(MAX_LEASE_MS)
            .min(session.proof.expires_unix_ms)
            .min(PILOT_CUTOFF_UNIX_SECONDS * 1000);
        lease.receipt.deadline_unix_ms = deadline;
        lease.monotonic_deadline = now.monotonic_ms.saturating_add(deadline - now.unix_ms);
        lease.session = session.clone();
        let receipt = lease.receipt.clone();
        state.consumed_nonces.insert(nonce);
        Ok(receipt)
    }
    pub fn is_disabled(&self) -> bool {
        self.state
            .lock()
            .is_ok_and(|state| matches!(state.phase, Phase::Disabled))
    }

    pub fn generation(&self) -> Result<u64, AuthorityError> {
        Ok(self
            .state
            .lock()
            .map_err(|_| AuthorityError::Poisoned)?
            .generation)
    }
    /// Reservation is held through queued and live work, including an idle
    /// runner's lifetime, until its caller has verified quiescence.
    pub fn reserve(
        self: &Arc<Self>,
        kind: AdmissionKind,
    ) -> Result<InputReservation, AuthorityError> {
        self.reserve_inner(kind, None, None)
    }
    pub fn reserve_owner(
        self: &Arc<Self>,
        session: &VerifiedSession,
        generation: u64,
    ) -> Result<InputReservation, AuthorityError> {
        self.authenticate(session, self.clock.now())?;
        self.reserve_inner(
            AdmissionKind::NativeInput,
            Some(session.clone()),
            Some(generation),
        )
    }
    fn reserve_inner(
        self: &Arc<Self>,
        kind: AdmissionKind,
        session: Option<VerifiedSession>,
        generation: Option<u64>,
    ) -> Result<InputReservation, AuthorityError> {
        let mut state = self.state.lock().map_err(|_| AuthorityError::Poisoned)?;
        if !matches!(state.phase, Phase::Disabled) && kind == AdmissionKind::Unclassified {
            return Err(AuthorityError::UnknownOperation);
        }
        self.validate_state(&state, session.as_ref(), generation, self.clock.now())?;
        state.next_admission = state
            .next_admission
            .checked_add(1)
            .ok_or(AuthorityError::Unknown)?;
        let id = state.next_admission;
        state.admissions.insert(id, kind);
        Ok(InputReservation {
            authority: self.clone(),
            id,
            generation: state.generation,
            session,
        })
    }
    fn validate_state(
        &self,
        state: &State,
        session: Option<&VerifiedSession>,
        generation: Option<u64>,
        now: ClockSample,
    ) -> Result<(), AuthorityError> {
        match &state.phase {
            Phase::Disabled => Ok(()),
            Phase::Unknown => Err(AuthorityError::Unknown),
            Phase::Revoking => Err(AuthorityError::Revoking),
            Phase::Idle => {
                if session.is_some() {
                    return Err(AuthorityError::NotOwner);
                }
                if generation.is_some_and(|g| g != state.generation) {
                    return Err(AuthorityError::StaleGeneration);
                }
                Ok(())
            }
            Phase::Exclusive(lease) => {
                Self::live(lease, now)?;
                let session = session.ok_or(AuthorityError::NotOwner)?;
                self.validate_proof(&session.proof, now)?;
                if generation != Some(lease.receipt.generation) {
                    return Err(AuthorityError::StaleGeneration);
                }
                if session.issuer != self.issuer
                    || session.owner != lease.session.owner
                    || session.proof.binding != lease.receipt.binding
                {
                    return Err(AuthorityError::NotOwner);
                }
                Ok(())
            }
        }
    }
    /// Authenticated client release, bound to the exact lease generation and
    /// native media/geometry/guest incarnation. A delayed old-owner request
    /// cannot revoke a replacement lease. Server cleanup after auth expiry or
    /// cutoff must instead use the trusted internal `begin_cleanup` path.
    pub fn begin_release(
        &self,
        session: &VerifiedSession,
        expected_generation: u64,
    ) -> Result<CleanupTicket, AuthorityError> {
        self.authenticate(session, self.clock.now())?;
        let mut state = self.state.lock().map_err(|_| AuthorityError::Poisoned)?;
        self.validate_proof(&session.proof, self.clock.now())?;
        if state.generation != expected_generation {
            return Err(AuthorityError::StaleGeneration);
        }
        let Phase::Exclusive(lease) = &state.phase else {
            return Err(AuthorityError::NotOwner);
        };
        if session.owner != lease.session.owner || session.proof.binding != lease.receipt.binding {
            return Err(AuthorityError::NotOwner);
        }
        state.generation = state
            .generation
            .checked_add(1)
            .ok_or(AuthorityError::Unknown)?;
        state.phase = Phase::Revoking;
        Ok(CleanupTicket {
            issuer: self.issuer,
            generation: state.generation,
            disabled: false,
            state: self.state.clone(),
            pending: true,
        })
    }

    /// Fences dispatch before any caller awaits the execution mutex. This is a
    /// trusted cleanup operation, independent of owner auth or an expired lease.
    pub fn begin_cleanup(&self) -> Result<CleanupTicket, AuthorityError> {
        let mut state = self.state.lock().map_err(|_| AuthorityError::Poisoned)?;
        if matches!(state.phase, Phase::Disabled) {
            return Ok(CleanupTicket {
                issuer: self.issuer,
                generation: state.generation,
                disabled: true,
                state: self.state.clone(),
                pending: false,
            });
        }
        if matches!(state.phase, Phase::Revoking) {
            return Err(AuthorityError::Revoking);
        }
        state.generation = state
            .generation
            .checked_add(1)
            .ok_or(AuthorityError::Unknown)?;
        state.phase = Phase::Revoking;
        Ok(CleanupTicket {
            issuer: self.issuer,
            generation: state.generation,
            disabled: false,
            state: self.state.clone(),
            pending: true,
        })
    }
    /// Trusted logout/error/watchdog cleanup bound to the affected generation.
    /// Does not require current owner authentication, and cannot revoke a successor.
    pub fn begin_cleanup_generation(
        &self,
        expected_generation: u64,
    ) -> Result<CleanupTicket, AuthorityError> {
        let mut state = self.state.lock().map_err(|_| AuthorityError::Poisoned)?;
        if state.generation != expected_generation {
            return Err(AuthorityError::StaleGeneration);
        }
        if !matches!(state.phase, Phase::Exclusive(_) | Phase::Unknown) {
            return Err(AuthorityError::NotOwner);
        }
        state.generation = state
            .generation
            .checked_add(1)
            .ok_or(AuthorityError::Unknown)?;
        state.phase = Phase::Revoking;
        Ok(CleanupTicket {
            issuer: self.issuer,
            generation: state.generation,
            disabled: false,
            state: self.state.clone(),
            pending: true,
        })
    }

    /// Complete only after native release, queue drain and synchronization. The
    /// closure returns structured native cleanup evidence; it cannot mint owner
    /// authority. Unsigned receipts need authenticated signing for remote use.
    pub fn complete_cleanup(
        &self,
        mut ticket: CleanupTicket,
        native: Result<crate::CheckedInputCleanup, crate::ProviderError>,
    ) -> Result<CleanupReceipt, AuthorityError> {
        let mut state = self.state.lock().map_err(|_| AuthorityError::Poisoned)?;
        if ticket.issuer != self.issuer || state.generation != ticket.generation {
            return Err(AuthorityError::StaleGeneration);
        }
        if ticket.disabled {
            return Ok(CleanupReceipt {
                generation: state.generation,
                available: false,
            });
        }
        if !matches!(state.phase, Phase::Revoking) {
            return Err(AuthorityError::Unknown);
        }
        ticket.pending = false;
        let success =
            native.is_ok_and(|r| r.drained && r.synchronized) && state.admissions.is_empty();
        state.phase = if success { Phase::Idle } else { Phase::Unknown };
        if !success {
            return Err(AuthorityError::CleanupFailed);
        }
        Ok(CleanupReceipt {
            generation: state.generation,
            available: true,
        })
    }
    /// Physical cursor probes are mutations and unavailable while fenced.
    pub fn probes_allowed(&self) -> bool {
        self.state
            .lock()
            .is_ok_and(|s| matches!(s.phase, Phase::Disabled | Phase::Idle))
    }
}
#[derive(Debug)]
pub struct CleanupTicket {
    issuer: u64,
    generation: u64,
    disabled: bool,
    state: Arc<Mutex<State>>,
    pending: bool,
}
impl CleanupTicket {
    /// Exact already-fenced generation for trusted cleanup bookkeeping.
    pub fn generation(&self) -> u64 {
        self.generation
    }
}
impl Drop for CleanupTicket {
    fn drop(&mut self) {
        if !self.pending || self.disabled {
            return;
        }
        // Cancellation or panic must not certify native cleanup. Preserve the
        // fenced generation, but make exact-generation trusted retry possible.
        // A stale ticket can never invalidate a successor's ownership.
        if let Ok(mut state) = self.state.lock() {
            if state.generation == self.generation && matches!(state.phase, Phase::Revoking) {
                state.phase = Phase::Unknown;
            }
        }
    }
}
#[derive(Debug)]
pub struct InputReservation {
    authority: Arc<NativeInputAuthority>,
    id: u64,
    generation: u64,
    session: Option<VerifiedSession>,
}
impl InputReservation {
    /// Call only after acquiring the native execution lock. The reservation
    /// remains alive in the resulting permit until the native guard drops.
    pub fn into_permit(self) -> Result<InputDispatchPermit, AuthorityError> {
        self.check_event()?;
        Ok(InputDispatchPermit { reservation: self })
    }
    pub fn check_event(&self) -> Result<(), AuthorityError> {
        let now = self.authority.clock.now();
        if let Some(session) = &self.session {
            self.authority.authenticate(session, now)?;
        }
        let state = self
            .authority
            .state
            .lock()
            .map_err(|_| AuthorityError::Poisoned)?;
        if !state.admissions.contains_key(&self.id) {
            return Err(AuthorityError::Unknown);
        }
        self.authority.validate_state(
            &state,
            self.session.as_ref(),
            Some(self.generation),
            self.authority.clock.now(),
        )
    }
}
impl Drop for InputReservation {
    fn drop(&mut self) {
        if let Ok(mut state) = self.authority.state.lock() {
            state.admissions.remove(&self.id);
        }
    }
}
#[derive(Debug)]
pub struct InputDispatchPermit {
    reservation: InputReservation,
}
impl InputDispatchPermit {
    pub fn check_event(&self) -> Result<(), AuthorityError> {
        self.reservation.check_event()
    }
    /// Revalidate immediately before one bounded synchronous native event.
    /// The state mutex is released before native I/O. One already admitted
    /// event may finish during revocation; the execution lock drains it before
    /// cleanup can report availability. Never batch multiple events here.
    pub fn with_event<T, E>(
        &self,
        action: impl FnOnce() -> Result<T, E>,
    ) -> Result<T, PermitEventError<E>> {
        self.check_event().map_err(PermitEventError::Authority)?;
        action().map_err(PermitEventError::Native)
    }
}
#[derive(Debug)]
pub enum PermitEventError<E> {
    Authority(AuthorityError),
    Native(E),
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;

    struct FixtureClock {
        unix: AtomicU64,
        monotonic: AtomicU64,
    }
    impl AuthorityClock for FixtureClock {
        fn now(&self) -> ClockSample {
            ClockSample {
                unix_ms: self.unix.load(Ordering::SeqCst),
                monotonic_ms: self.monotonic.load(Ordering::SeqCst),
            }
        }
    }
    struct FixtureVerifier {
        active: AtomicBool,
        calls: AtomicU64,
        clock: Arc<FixtureClock>,
        advance_to: AtomicU64,
    }
    impl SessionVerifier for FixtureVerifier {
        fn verify_active(
            &self,
            proof: &SessionProof,
            _: u64,
        ) -> Result<OwnerSession, AuthorityError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let advance_to = self.advance_to.load(Ordering::SeqCst);
            if advance_to != 0 {
                self.clock.unix.store(advance_to, Ordering::SeqCst);
            }
            // Public dummy fixture bytes; no keys or real authentication.
            if !self.active.load(Ordering::SeqCst)
                || (proof.evidence != b"fixture-only" && proof.evidence != b"fixture-other-owner")
            {
                return Err(AuthorityError::AuthenticationRequired);
            }
            Ok(OwnerSession {
                owner: if proof.evidence == b"fixture-other-owner" {
                    "other-owner"
                } else {
                    "fixture-owner"
                }
                .into(),
                session: "fixture-session".into(),
            })
        }
    }
    fn fixture() -> (
        Arc<NativeInputAuthority>,
        Arc<FixtureClock>,
        Arc<FixtureVerifier>,
    ) {
        let clock = Arc::new(FixtureClock {
            unix: AtomicU64::new((PILOT_CUTOFF_UNIX_SECONDS - 60) * 1000),
            monotonic: AtomicU64::new(1000),
        });
        let verifier = Arc::new(FixtureVerifier {
            active: AtomicBool::new(true),
            calls: AtomicU64::new(0),
            clock: clock.clone(),
            advance_to: AtomicU64::new(0),
        });
        let authority = NativeInputAuthority::enabled(
            GuestIdentity {
                canonical_guest: "guest".into(),
                incarnation: "boot".into(),
            },
            "native-input".into(),
            verifier.clone(),
            clock.clone(),
        )
        .unwrap();
        (authority, clock, verifier)
    }
    fn proof(
        a: &NativeInputAuthority,
        clock: &FixtureClock,
        media: &str,
        nonce: &str,
    ) -> SessionProof {
        SessionProof {
            audience: "native-input".into(),
            binding: LeaseBinding {
                guest: a.guest.clone(),
                media_session: media.into(),
                geometry_generation: 8,
            },
            nonce: nonce.into(),
            expires_unix_ms: clock.now().unix_ms + 30_000,
            evidence: b"fixture-only".to_vec(),
        }
    }
    fn cleaned(a: &NativeInputAuthority) {
        let ticket = a.begin_cleanup().unwrap();
        let result = a
            .complete_cleanup(
                ticket,
                Ok(crate::CheckedInputCleanup {
                    released_keys: 0,
                    released_buttons: 0,
                    drained: true,
                    synchronized: true,
                }),
            )
            .unwrap();
        assert!(result.available);
    }
    #[test]
    fn enabled_restart_is_unknown_and_default_verifier_denies() {
        let (a, c, _) = fixture();
        assert_eq!(
            a.reserve(AdmissionKind::NativeInput).unwrap_err(),
            AuthorityError::Unknown
        );
        let owner = a.verify_session(proof(&a, &c, "media", "n")).unwrap();
        assert_eq!(
            a.take(&owner, 0, "take").unwrap_err(),
            AuthorityError::Unknown
        );
        let deny = NativeInputAuthority::enabled(
            a.guest.clone(),
            "native-input".into(),
            Arc::new(DenySessionVerifier),
            c.clone(),
        )
        .unwrap();
        assert_eq!(
            deny.verify_session(proof(&deny, &c, "media", "n"))
                .unwrap_err(),
            AuthorityError::AuthenticationRequired
        );
    }
    #[test]
    fn take_refuses_all_queued_and_lifetime_operator_admissions() {
        let (a, c, _) = fixture();
        cleaned(&a);
        let owner = a.verify_session(proof(&a, &c, "media", "n")).unwrap();
        for kind in [
            AdmissionKind::NativeInput,
            AdmissionKind::AgentRunner,
            AdmissionKind::InteractiveOperator,
            AdmissionKind::Shell,
            AdmissionKind::BrowserMutation,
        ] {
            let reservation = a.reserve(kind).unwrap();
            assert_eq!(a.take(&owner, 1, "take").unwrap_err(), AuthorityError::Busy);
            drop(reservation);
        }
        assert_eq!(
            a.reserve(AdmissionKind::Unclassified).unwrap_err(),
            AuthorityError::UnknownOperation
        );
        assert_eq!(
            a.take(&owner, 0, "take").unwrap_err(),
            AuthorityError::StaleGeneration
        );
        let receipt = a.take(&owner, 1, "take").unwrap();
        assert_eq!(a.take(&owner, 1, "take").unwrap(), receipt);
        assert_eq!(
            a.take(&owner, 2, "other").unwrap_err(),
            AuthorityError::Busy
        );
    }
    #[test]
    fn exclusive_denies_legacy_wrong_media_geometry_and_foreign_local_tokens() {
        let (a, c, _) = fixture();
        cleaned(&a);
        let owner = a.verify_session(proof(&a, &c, "media", "n")).unwrap();
        let lease = a.take(&owner, 1, "take").unwrap();
        assert_eq!(
            a.reserve(AdmissionKind::NativeInput).unwrap_err(),
            AuthorityError::NotOwner
        );
        let other_media = a.verify_session(proof(&a, &c, "other", "n2")).unwrap();
        assert_eq!(
            a.reserve_owner(&other_media, lease.generation).unwrap_err(),
            AuthorityError::NotOwner
        );
        let mut changed = proof(&a, &c, "media", "n3");
        changed.binding.geometry_generation += 1;
        let changed = a.verify_session(changed).unwrap();
        assert_eq!(
            a.reserve_owner(&changed, lease.generation).unwrap_err(),
            AuthorityError::NotOwner
        );
        let (foreign, _, _) = fixture();
        assert_eq!(
            foreign.reserve_owner(&owner, lease.generation).unwrap_err(),
            AuthorityError::AuthenticationRequired
        );
        assert_eq!(
            a.reserve_owner(&owner, lease.generation - 1).unwrap_err(),
            AuthorityError::StaleGeneration
        );
    }
    #[test]
    fn proof_binds_audience_guest_incarnation_and_nonce() {
        let (a, c, _) = fixture();
        for which in 0..4 {
            let mut p = proof(&a, &c, "media", "n");
            match which {
                0 => p.audience = "other".into(),
                1 => p.binding.guest.canonical_guest = "other".into(),
                2 => p.binding.guest.incarnation = "oldboot".into(),
                _ => p.nonce.clear(),
            }
            assert_eq!(
                a.verify_session(p).unwrap_err(),
                AuthorityError::InvalidBinding
            );
        }
    }
    #[test]
    fn per_event_checks_fresh_session_and_monotonic_five_second_deadline() {
        let (a, c, v) = fixture();
        cleaned(&a);
        let owner = a.verify_session(proof(&a, &c, "media", "n")).unwrap();
        let lease = a.take(&owner, 1, "take").unwrap();
        assert_eq!(lease.deadline_unix_ms, c.now().unix_ms + 5000);
        let permit = a
            .reserve_owner(&owner, lease.generation)
            .unwrap()
            .into_permit()
            .unwrap();
        permit.check_event().unwrap();
        let calls = v.calls.load(Ordering::SeqCst);
        permit.check_event().unwrap();
        assert!(v.calls.load(Ordering::SeqCst) > calls);
        v.active.store(false, Ordering::SeqCst);
        assert_eq!(
            permit.check_event().unwrap_err(),
            AuthorityError::AuthenticationRequired
        );
        v.active.store(true, Ordering::SeqCst);
        c.unix.fetch_sub(5000, Ordering::SeqCst);
        c.monotonic.fetch_add(5000, Ordering::SeqCst);
        assert_eq!(permit.check_event().unwrap_err(), AuthorityError::Expired);
    }
    #[test]
    fn renewal_requires_fresh_nonce_and_active_session_not_heartbeat() {
        let (a, c, v) = fixture();
        cleaned(&a);
        let owner = a.verify_session(proof(&a, &c, "media", "n")).unwrap();
        let lease = a.take(&owner, 1, "take").unwrap();
        assert_eq!(
            a.renew(&owner, lease.generation).unwrap_err(),
            AuthorityError::AuthenticationRequired
        );
        c.unix.fetch_add(1000, Ordering::SeqCst);
        c.monotonic.fetch_add(1000, Ordering::SeqCst);
        let fresh = a.verify_session(proof(&a, &c, "media", "fresh")).unwrap();
        assert!(
            a.renew(&fresh, lease.generation).unwrap().deadline_unix_ms > lease.deadline_unix_ms
        );
        v.active.store(false, Ordering::SeqCst);
        assert_eq!(
            a.renew(&fresh, lease.generation).unwrap_err(),
            AuthorityError::AuthenticationRequired
        );
    }
    #[test]
    fn cleanup_is_auth_independent_and_failure_or_pending_work_stays_unknown() {
        let (a, c, v) = fixture();
        cleaned(&a);
        let owner = a.verify_session(proof(&a, &c, "media", "n")).unwrap();
        let lease = a.take(&owner, 1, "take").unwrap();
        let permit = a
            .reserve_owner(&owner, lease.generation)
            .unwrap()
            .into_permit()
            .unwrap();
        v.active.store(false, Ordering::SeqCst);
        c.unix
            .store(PILOT_CUTOFF_UNIX_SECONDS * 1000, Ordering::SeqCst);
        let ticket = a.begin_cleanup().unwrap();
        assert_eq!(a.generation().unwrap(), lease.generation + 1);
        assert_eq!(
            a.reserve(AdmissionKind::NativeInput).unwrap_err(),
            AuthorityError::Revoking
        );
        assert_eq!(
            a.complete_cleanup(
                ticket,
                Ok(crate::CheckedInputCleanup {
                    released_keys: 1,
                    released_buttons: 1,
                    drained: true,
                    synchronized: true
                })
            )
            .unwrap_err(),
            AuthorityError::CleanupFailed
        );
        assert_eq!(
            a.reserve(AdmissionKind::NativeInput).unwrap_err(),
            AuthorityError::Unknown
        );
        drop(permit);
        cleaned(&a); // Recovery remains possible after cutoff/logout.
        assert_eq!(
            a.verify_session(proof(&a, &c, "media", "fresh"))
                .unwrap_err(),
            AuthorityError::Cutoff
        );
        let ticket = a.begin_cleanup().unwrap();
        assert_eq!(
            a.complete_cleanup(
                ticket,
                Ok(crate::CheckedInputCleanup {
                    released_keys: 0,
                    released_buttons: 0,
                    drained: true,
                    synchronized: false
                })
            )
            .unwrap_err(),
            AuthorityError::CleanupFailed
        );
        assert!(!a.probes_allowed());
    }
    #[test]
    fn revoke_does_not_wait_for_blocked_native_event_and_denies_the_next_event() {
        let (a, c, _) = fixture();
        cleaned(&a);
        let owner = a.verify_session(proof(&a, &c, "media", "n")).unwrap();
        let lease = a.take(&owner, 1, "take").unwrap();
        let permit = a
            .reserve_owner(&owner, lease.generation)
            .unwrap()
            .into_permit()
            .unwrap();
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (finish_tx, finish_rx) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            permit
                .with_event(|| {
                    entered_tx.send(()).unwrap();
                    finish_rx.recv().unwrap();
                    Ok::<_, ()>(())
                })
                .unwrap();
            assert_eq!(permit.check_event().unwrap_err(), AuthorityError::Revoking);
        });
        entered_rx
            .recv_timeout(std::time::Duration::from_secs(1))
            .unwrap();
        let ticket = a.begin_cleanup().unwrap();
        assert_eq!(a.generation().unwrap(), lease.generation + 1);
        finish_tx.send(()).unwrap();
        worker.join().unwrap();
        assert!(
            a.complete_cleanup(
                ticket,
                Ok(crate::CheckedInputCleanup {
                    released_keys: 0,
                    released_buttons: 0,
                    drained: true,
                    synchronized: true
                })
            )
            .unwrap()
            .available
        );
    }
    #[test]
    fn typed_old_owner_release_cannot_revoke_replacement_or_new_incarnation() {
        let (a, c, _) = fixture();
        cleaned(&a);
        let old = a
            .verify_session(proof(&a, &c, "old-media", "old-nonce"))
            .unwrap();
        let first = a.take(&old, 1, "first").unwrap();
        let ticket = a.begin_release(&old, first.generation).unwrap();
        a.complete_cleanup(
            ticket,
            Ok(crate::CheckedInputCleanup {
                released_keys: 0,
                released_buttons: 0,
                drained: true,
                synchronized: true,
            }),
        )
        .unwrap();
        let mut p = proof(&a, &c, "new-media", "new-nonce");
        p.evidence = b"fixture-other-owner".to_vec();
        let new = a.verify_session(p).unwrap();
        let second = a.take(&new, a.generation().unwrap(), "second").unwrap();
        assert_eq!(
            a.begin_release(&old, first.generation).unwrap_err(),
            AuthorityError::StaleGeneration
        );
        assert_eq!(
            a.begin_release(&old, second.generation).unwrap_err(),
            AuthorityError::NotOwner
        );
        a.reserve_owner(&new, second.generation)
            .unwrap()
            .into_permit()
            .unwrap()
            .check_event()
            .unwrap();
        assert_eq!(a.generation().unwrap(), second.generation);
        let (restarted, _, _) = fixture();
        assert_eq!(
            restarted.begin_release(&old, first.generation).unwrap_err(),
            AuthorityError::AuthenticationRequired
        );
        assert_eq!(restarted.generation().unwrap(), 0);
    }
    #[test]
    fn previously_consumed_nonce_cannot_renew_again_or_retake_after_release() {
        let (a, c, _) = fixture();
        cleaned(&a);
        let first = a
            .verify_session(proof(&a, &c, "media", "first-nonce"))
            .unwrap();
        let lease = a.take(&first, 1, "first").unwrap();
        let fresh = a
            .verify_session(proof(&a, &c, "media", "fresh-nonce"))
            .unwrap();
        a.renew(&fresh, lease.generation).unwrap();
        assert_eq!(
            a.renew(&first, lease.generation).unwrap_err(),
            AuthorityError::AuthenticationRequired
        );
        let ticket = a.begin_release(&fresh, lease.generation).unwrap();
        a.complete_cleanup(
            ticket,
            Ok(crate::CheckedInputCleanup {
                released_keys: 0,
                released_buttons: 0,
                drained: true,
                synchronized: true,
            }),
        )
        .unwrap();
        assert_eq!(
            a.take(&first, a.generation().unwrap(), "retake")
                .unwrap_err(),
            AuthorityError::AuthenticationRequired
        );
    }
    #[test]
    fn slow_verifier_cannot_mint_take_or_verified_session_after_expiry_or_cutoff() {
        for cutoff in [false, true] {
            let (a, c, v) = fixture();
            cleaned(&a);
            let p = proof(&a, &c, "media", "n");
            let expiry = p.expires_unix_ms;
            let owner = a.verify_session(p.clone()).unwrap();
            v.advance_to.store(
                if cutoff {
                    PILOT_CUTOFF_UNIX_SECONDS * 1000
                } else {
                    expiry
                },
                Ordering::SeqCst,
            );
            let expected = if cutoff {
                AuthorityError::Cutoff
            } else {
                AuthorityError::Expired
            };
            assert_eq!(a.take(&owner, 1, "take").unwrap_err(), expected);
            let state = a.state.lock().unwrap();
            assert!(matches!(state.phase, Phase::Idle));
            assert_eq!(state.generation, 1);
            assert!(state.consumed_nonces.is_empty());
            drop(state);
            c.unix.store(expiry - 30_000, Ordering::SeqCst);
            assert_eq!(a.verify_session(p).unwrap_err(), expected);
        }
    }
    #[test]
    fn slow_verifier_cannot_renew_or_dispatch_after_proof_expiry_or_cutoff() {
        for cutoff in [false, true] {
            let (a, c, v) = fixture();
            cleaned(&a);
            let mut p = proof(&a, &c, "media", "initial");
            p.expires_unix_ms = c.now().unix_ms + 2000;
            let owner = a.verify_session(p.clone()).unwrap();
            let first = a.take(&owner, 1, "take").unwrap();
            let permit = a
                .reserve_owner(&owner, first.generation)
                .unwrap()
                .into_permit()
                .unwrap();
            let mut fresh_proof = proof(&a, &c, "media", "fresh");
            fresh_proof.expires_unix_ms = p.expires_unix_ms;
            let fresh = a.verify_session(fresh_proof).unwrap();
            v.advance_to.store(
                if cutoff {
                    PILOT_CUTOFF_UNIX_SECONDS * 1000
                } else {
                    p.expires_unix_ms
                },
                Ordering::SeqCst,
            );
            let expected = if cutoff {
                AuthorityError::Cutoff
            } else {
                AuthorityError::Expired
            };
            assert_eq!(a.renew(&fresh, first.generation).unwrap_err(), expected);
            let state = a.state.lock().unwrap();
            let Phase::Exclusive(lease) = &state.phase else {
                panic!("renew changed phase");
            };
            assert_eq!(lease.receipt, first);
            assert_eq!(lease.session.proof.nonce, "initial");
            assert_eq!(state.consumed_nonces.len(), 1);
            drop(state);
            c.unix.store(p.expires_unix_ms - 2000, Ordering::SeqCst);
            let invoked = AtomicBool::new(false);
            let result = permit.with_event(|| {
                invoked.store(true, Ordering::SeqCst);
                Ok::<_, ()>(())
            });
            assert!(matches!(result, Err(PermitEventError::Authority(error)) if error == expected));
            assert!(!invoked.load(Ordering::SeqCst));
        }
    }
    #[test]
    fn dropped_cleanup_ticket_preserves_fence_and_recovers_only_exact_generation() {
        let (a, clock, _) = fixture();
        cleaned(&a);
        let session = a
            .verify_session(proof(&a, &clock, "media", "cancel"))
            .unwrap();
        let lease = a.take(&session, a.generation().unwrap(), "take").unwrap();
        let ticket = a.begin_release(&session, lease.generation).unwrap();
        let fenced = a.generation().unwrap();
        drop(ticket);
        assert_eq!(a.generation().unwrap(), fenced);
        assert_eq!(
            a.reserve(AdmissionKind::NativeInput).unwrap_err(),
            AuthorityError::Unknown
        );
        assert_eq!(
            a.begin_cleanup_generation(lease.generation).unwrap_err(),
            AuthorityError::StaleGeneration
        );
        let retry = a.begin_cleanup_generation(fenced).unwrap();
        let next = a.generation().unwrap();
        // Dropping a second attempt also leaves a recoverable Unknown fence.
        drop(retry);
        assert_eq!(a.generation().unwrap(), next);
        cleaned(&a);
        assert!(a.probes_allowed());
    }
}
