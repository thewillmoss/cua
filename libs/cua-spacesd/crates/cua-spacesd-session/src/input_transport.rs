// SPDX-License-Identifier: FSL-1.1-MIT
// Copyright (c) 2026 Cua AI, Inc.

//! Source-only native JSON transport. Startup must provide an authenticating
//! SessionVerifier, a server-owned native session registry and a receipt signer.
//! None is inferred from UID, Principal, root token or a caller's boolean.
//! This module does not install a network endpoint or establish Space confinement.
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use cua_media_protocol::{
    InputGesturePhase, InputKeyState, InputModifier, InputPointerButton, InputPointerPhase,
    InteractiveInputBatch, InteractiveInputEvent, WindowSessionId,
};
use cua_spacesd_provider_api::input_authority::{
    AuthorityError, GuestIdentity, LeaseBinding, OwnerSession, SessionProof, VerifiedSession,
};
use cua_spacesd_provider_api::InteractiveInputLease;
use serde::{Deserialize, Serialize};

use crate::input_activity::InputActivity;

pub const MAX_REQUEST_BYTES: usize = 4096;
const MAX_LEDGER_ENTRIES: usize = 1024;
const MAX_OPERATIONS: usize = 4096;

/// Trusted startup lookup, keyed only by the exact verified guest/media/geometry.
/// Implementations must refuse retired native sessions and incarnations.
pub trait RegisteredNativeSessions: Send + Sync {
    fn lookup(&self, binding: &LeaseBinding) -> Option<Arc<dyn InteractiveInputLease>>;
}

/// Trusted server signer seam. Availability must mean signing is configured and
/// usable, never that the caller supplied a token or requested signing. The
/// implementation authenticates the exact canonical claims with its server key.
pub trait ReceiptIssuer: Send + Sync {
    fn ready(&self) -> Result<(), TransportError>;
    fn issue(&self, claims: ReceiptClaims) -> Result<SignedReceipt, TransportError>;
}
pub struct UnavailableReceiptIssuer;
impl ReceiptIssuer for UnavailableReceiptIssuer {
    fn ready(&self) -> Result<(), TransportError> {
        Err(TransportError::ReceiptUnavailable)
    }
    fn issue(&self, _: ReceiptClaims) -> Result<SignedReceipt, TransportError> {
        Err(TransportError::ReceiptUnavailable)
    }
}

/// Unsigned data for the trusted signer only; never a transport success response.
#[derive(Clone, Serialize)]
pub struct ReceiptClaims {
    pub version: u8,
    pub provenance: &'static str,
    pub guest: String,
    pub incarnation: String,
    pub owner: String,
    pub owner_session: String,
    pub media_session: String,
    pub generation: u64,
    pub geometry_generation: u64,
    pub op_id: String,
    pub handle: String,
    pub outcome: ReceiptOutcome,
    pub first_sequence: Option<u64>,
    pub through_sequence: Option<u64>,
    pub event_count: usize,
    pub deadline_unix_ms: Option<u64>,
    pub drained: bool,
    pub synchronized: bool,
    pub available: bool,
}
#[derive(Clone, Copy, Serialize, PartialEq, Eq, Debug)]
#[serde(rename_all = "snake_case")]
pub enum ReceiptOutcome {
    Taken,
    Dispatched,
    Released,
    CleanupUnknown,
    DispatchUnknown,
}

/// Only an authenticated envelope is exportable. The constructor is a trusted
/// signer integration API, not an assertion that arbitrary bytes are a signature.
/// Callers must verify this envelope against their configured server issuer.
#[derive(Clone, Serialize)]
pub struct SignedReceipt {
    issuer: String,
    claims: ReceiptClaims,
    authentication: Vec<u8>,
}
impl SignedReceipt {
    pub fn from_trusted_signer(
        issuer: String,
        claims: ReceiptClaims,
        authentication: Vec<u8>,
    ) -> Result<Self, TransportError> {
        if issuer.is_empty() || authentication.is_empty() {
            return Err(TransportError::ReceiptUnavailable);
        }
        Ok(Self {
            issuer,
            claims,
            authentication,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportError {
    InvalidFrame,
    ReceiptUnavailable,
    NativeSessionUnavailable,
    InvalidBinding,
    UnknownHandle,
    DuplicateOperation,
    InFlight,
    Sequence,
    Capacity,
    Poisoned,
    Authority(AuthorityError),
}
impl From<AuthorityError> for TransportError {
    fn from(value: AuthorityError) -> Self {
        Self::Authority(value)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProofFrame {
    audience: String,
    guest: String,
    incarnation: String,
    media_session: String,
    geometry_generation: u64,
    nonce: String,
    expires_unix_ms: u64,
    evidence: Vec<u8>,
}
impl ProofFrame {
    fn into_proof(self) -> Result<SessionProof, TransportError> {
        if !identifier(&self.guest)
            || !identifier(&self.incarnation)
            || !identifier(&self.media_session)
            || !identifier(&self.audience)
            || !identifier(&self.nonce)
            || self.evidence.is_empty()
            || self.evidence.len() > 2048
        {
            return Err(TransportError::InvalidFrame);
        }
        Ok(SessionProof {
            audience: self.audience,
            binding: LeaseBinding {
                guest: GuestIdentity {
                    canonical_guest: self.guest,
                    incarnation: self.incarnation,
                },
                media_session: self.media_session,
                geometry_generation: self.geometry_generation,
            },
            nonce: self.nonce,
            expires_unix_ms: self.expires_unix_ms,
            evidence: self.evidence,
        })
    }
}
#[derive(Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
enum RequestFrame {
    Take {
        version: u8,
        proof: ProofFrame,
        op_id: String,
        expected_generation: u64,
    },
    Input {
        version: u8,
        proof: ProofFrame,
        op_id: String,
        handle: String,
        generation: u64,
        batch: BatchFrame,
    },
    Release {
        version: u8,
        proof: ProofFrame,
        op_id: String,
        handle: String,
        generation: u64,
    },
}
fn identifier(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_-.:".contains(&c))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BatchFrame {
    session_id: String,
    first_sequence: u64,
    events: Vec<EventFrame>,
}
#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum EventFrame {
    TextCommit {
        text: String,
    },
    Key {
        key: String,
        state: InputKeyState,
        modifiers: Vec<InputModifier>,
        repeat: bool,
    },
    Pointer {
        phase: InputPointerPhase,
        button: Option<InputPointerButton>,
        x_normalized: f64,
        y_normalized: f64,
        modifiers: Vec<InputModifier>,
    },
    Scroll {
        x_normalized: f64,
        y_normalized: f64,
        delta_x: f64,
        delta_y: f64,
        phase: InputGesturePhase,
        momentum_phase: InputGesturePhase,
        precise: bool,
    },
}
impl From<EventFrame> for InteractiveInputEvent {
    fn from(event: EventFrame) -> Self {
        match event {
            EventFrame::TextCommit { text } => Self::TextCommit { text },
            EventFrame::Key {
                key,
                state,
                modifiers,
                repeat,
            } => Self::Key {
                key,
                state,
                modifiers,
                repeat,
            },
            EventFrame::Pointer {
                phase,
                button,
                x_normalized,
                y_normalized,
                modifiers,
            } => Self::Pointer {
                phase,
                button,
                x_normalized,
                y_normalized,
                modifiers,
            },
            EventFrame::Scroll {
                x_normalized,
                y_normalized,
                delta_x,
                delta_y,
                phase,
                momentum_phase,
                precise,
            } => Self::Scroll {
                x_normalized,
                y_normalized,
                delta_x,
                delta_y,
                phase,
                momentum_phase,
                precise,
            },
        }
    }
}
/// RCDP tolerates extra fields; the strict transport mirror does not. It also
/// rejects duplicate JSON fields rather than silently replacing payload values.
fn decode_batch(frame: BatchFrame) -> Result<InteractiveInputBatch, TransportError> {
    if frame.events.is_empty() || frame.events.len() > 32 {
        return Err(TransportError::InvalidFrame);
    }
    let batch = InteractiveInputBatch {
        session_id: WindowSessionId(frame.session_id),
        first_sequence: frame.first_sequence,
        events: frame.events.into_iter().map(Into::into).collect(),
    };
    batch.validate().map_err(|_| TransportError::InvalidFrame)?;
    let text_bytes: usize = batch
        .events
        .iter()
        .map(|event| match event {
            InteractiveInputEvent::TextCommit { text } => text.len(),
            _ => 0,
        })
        .sum();
    if text_bytes > 2048 || !identifier(&batch.session_id.0) {
        return Err(TransportError::InvalidFrame);
    }
    Ok(batch)
}

#[derive(Clone)]
struct Entry {
    session: VerifiedSession,
    binding: LeaseBinding,
    owner: OwnerSession,
    generation: u64,
    native: Arc<dyn InteractiveInputLease>,
    next_sequence: u64,
    closed: bool,
    in_flight: bool,
    operations: BTreeSet<String>,
}
#[derive(Default)]
struct Ledger {
    next_handle: u64,
    entries: BTreeMap<String, Entry>,
    takes: BTreeSet<(String, String, String)>,
}
pub struct NativeInputTransport {
    activity: Arc<InputActivity>,
    sessions: Arc<dyn RegisteredNativeSessions>,
    issuer: Arc<dyn ReceiptIssuer>,
    ledger: Mutex<Ledger>,
}
impl NativeInputTransport {
    pub fn new(
        activity: Arc<InputActivity>,
        sessions: Arc<dyn RegisteredNativeSessions>,
        issuer: Arc<dyn ReceiptIssuer>,
    ) -> Self {
        Self {
            activity,
            sessions,
            issuer,
            ledger: Mutex::new(Ledger::default()),
        }
    }
    /// Executes actual native payload through InputActivity and the native lease.
    /// All ledger locks are short; no lock is held across provider calls or awaits.
    pub async fn handle_json(&self, bytes: &[u8]) -> Result<SignedReceipt, TransportError> {
        if bytes.is_empty() || bytes.len() > MAX_REQUEST_BYTES {
            return Err(TransportError::InvalidFrame);
        }
        let frame: RequestFrame =
            serde_json::from_slice(bytes).map_err(|_| TransportError::InvalidFrame)?;
        // Refuse before take, sequence reservations or native side effects.
        self.issuer.ready()?;
        match frame {
            RequestFrame::Take {
                version,
                proof,
                op_id,
                expected_generation,
            } => {
                validate_header(version, &op_id)?;
                let session = self
                    .activity
                    .authority()
                    .verify_session(proof.into_proof()?)?;
                let binding = session.binding().clone();
                let owner = session.owner_session().clone();
                let native = self
                    .sessions
                    .lookup(&binding)
                    .ok_or(TransportError::NativeSessionUnavailable)?;
                let handle = {
                    let mut ledger = self.ledger.lock().map_err(|_| TransportError::Poisoned)?;
                    if ledger.entries.len() >= MAX_LEDGER_ENTRIES
                        || ledger.takes.len() >= MAX_OPERATIONS
                    {
                        return Err(TransportError::Capacity);
                    }
                    if !ledger.takes.insert((
                        owner.owner.clone(),
                        owner.session.clone(),
                        op_id.clone(),
                    )) {
                        return Err(TransportError::DuplicateOperation);
                    }
                    ledger.next_handle = ledger
                        .next_handle
                        .checked_add(1)
                        .ok_or(TransportError::Capacity)?;
                    format!("native-{}", ledger.next_handle)
                };
                let taken =
                    self.activity
                        .authority()
                        .take(&session, expected_generation, &op_id)?;
                let entry = Entry {
                    session,
                    binding,
                    owner,
                    generation: taken.generation,
                    native,
                    next_sequence: 1,
                    closed: false,
                    in_flight: false,
                    operations: BTreeSet::new(),
                };
                self.ledger
                    .lock()
                    .map_err(|_| TransportError::Poisoned)?
                    .entries
                    .insert(handle.clone(), entry.clone());
                let mut claims = claims(&entry, &handle, &op_id, ReceiptOutcome::Taken);
                claims.deadline_unix_ms = Some(taken.deadline_unix_ms);
                match self.issuer.issue(claims) {
                    Ok(receipt) => Ok(receipt),
                    Err(error) => {
                        self.close(&handle)?;
                        let _ = self
                            .activity
                            .cleanup_generation(entry.generation, || {
                                entry.native.release_all_checked()
                            })
                            .await;
                        Err(error)
                    }
                }
            }
            RequestFrame::Input {
                version,
                proof,
                op_id,
                handle,
                generation,
                batch,
            } => {
                validate_header(version, &op_id)?;
                let batch = decode_batch(batch)?;
                let through = batch.validate().map_err(|_| TransportError::InvalidFrame)?;
                let entry = self.reserve(proof, &handle, generation, &op_id, Some(&batch))?;
                let announced =
                    self.activity
                        .announce_verified(&entry.owner.owner, &entry.session, generation);
                announced.check_admission()?;
                let guard = announced.acquire().await?;
                let outcome = entry
                    .native
                    .dispatch_authorized(&batch, guard.dispatch_permit());
                drop(guard);
                let mut receipt = claims(&entry, &handle, &op_id, ReceiptOutcome::DispatchUnknown);
                if let Ok(outcome) = outcome {
                    if outcome.through_sequence == through
                        && outcome.event_count == batch.events.len()
                    {
                        receipt.outcome = ReceiptOutcome::Dispatched;
                        receipt.first_sequence = Some(batch.first_sequence);
                        receipt.through_sequence = Some(outcome.through_sequence);
                        receipt.event_count = outcome.event_count;
                        return match self.issuer.issue(receipt) {
                            Ok(signed) => {
                                self.finish(&handle)?;
                                Ok(signed)
                            }
                            Err(error) => {
                                self.close(&handle)?;
                                let _ = self
                                    .activity
                                    .cleanup_generation(generation, || {
                                        entry.native.release_all_checked()
                                    })
                                    .await;
                                Err(error)
                            }
                        };
                    }
                }
                // Partial native delivery cannot be retried. Fence and checked
                // cleanup before any handoff; unsuccessful cleanup stays Unknown.
                self.close(&handle)?;
                let cleanup = self
                    .activity
                    .cleanup_generation(generation, || entry.native.release_all_checked())
                    .await;
                if let Ok(cleanup) = cleanup {
                    receipt.generation = cleanup.generation;
                    receipt.drained = true;
                    receipt.synchronized = true;
                    receipt.available = cleanup.available;
                }
                self.issuer.issue(receipt)
            }
            RequestFrame::Release {
                version,
                proof,
                op_id,
                handle,
                generation,
            } => {
                validate_header(version, &op_id)?;
                let entry = self.reserve(proof, &handle, generation, &op_id, None)?;
                self.close(&handle)?;
                let result = self
                    .activity
                    .release(&entry.session, generation, || {
                        entry.native.release_all_checked()
                    })
                    .await;
                let mut receipt = claims(&entry, &handle, &op_id, ReceiptOutcome::CleanupUnknown);
                match result {
                    Ok(cleanup) => {
                        receipt.generation = cleanup.generation;
                        receipt.outcome = ReceiptOutcome::Released;
                        receipt.drained = true;
                        receipt.synchronized = true;
                        receipt.available = cleanup.available;
                    }
                    Err(AuthorityError::CleanupFailed) => {
                        receipt.generation =
                            generation.checked_add(1).ok_or(TransportError::Sequence)?;
                    }
                    Err(error) => return Err(error.into()),
                }
                self.issuer.issue(receipt)
            }
        }
    }
    fn finish(&self, handle: &str) -> Result<(), TransportError> {
        let mut ledger = self.ledger.lock().map_err(|_| TransportError::Poisoned)?;
        let entry = ledger
            .entries
            .get_mut(handle)
            .ok_or(TransportError::UnknownHandle)?;
        if !entry.closed {
            entry.in_flight = false;
        }
        Ok(())
    }
    fn close(&self, handle: &str) -> Result<(), TransportError> {
        self.ledger
            .lock()
            .map_err(|_| TransportError::Poisoned)?
            .entries
            .get_mut(handle)
            .ok_or(TransportError::UnknownHandle)?
            .closed = true;
        Ok(())
    }
    fn reserve(
        &self,
        proof: ProofFrame,
        handle: &str,
        generation: u64,
        op_id: &str,
        batch: Option<&InteractiveInputBatch>,
    ) -> Result<Entry, TransportError> {
        if !identifier(handle) {
            return Err(TransportError::InvalidFrame);
        }
        let session = self
            .activity
            .authority()
            .verify_session(proof.into_proof()?)?;
        let current_native = self
            .sessions
            .lookup(session.binding())
            .ok_or(TransportError::NativeSessionUnavailable)?;
        let mut ledger = self.ledger.lock().map_err(|_| TransportError::Poisoned)?;
        let entry = ledger
            .entries
            .get_mut(handle)
            .ok_or(TransportError::UnknownHandle)?;
        if !Arc::ptr_eq(&current_native, &entry.native) {
            return Err(TransportError::NativeSessionUnavailable);
        }
        if session.binding() != &entry.binding
            || session.owner_session() != &entry.owner
            || generation != entry.generation
        {
            return Err(TransportError::InvalidBinding);
        }
        if entry.closed {
            return Err(TransportError::UnknownHandle);
        }
        if entry.operations.contains(op_id) {
            return Err(TransportError::DuplicateOperation);
        }
        // Only one operation may reserve a handle until its authenticated
        // result is known. Reservation order cannot race execution-lock order.
        // Cancellation or failed admission intentionally leaves this latched.
        if entry.in_flight {
            return Err(TransportError::InFlight);
        }
        if entry.operations.len() >= MAX_OPERATIONS {
            return Err(TransportError::Capacity);
        }
        if let Some(batch) = batch {
            if batch.session_id.0 != entry.binding.media_session {
                return Err(TransportError::InvalidBinding);
            }
            if batch.first_sequence != entry.next_sequence {
                return Err(TransportError::Sequence);
            }
            entry.next_sequence = batch
                .validate()
                .map_err(|_| TransportError::InvalidFrame)?
                .checked_add(1)
                .ok_or(TransportError::Sequence)?;
        }
        // Burn the opID before native delivery: an uncertain/lost ack never
        // authorizes duplicate injection. Retain no text, events or payload hash.
        entry.in_flight = true;
        entry.operations.insert(op_id.to_owned());
        // Use the freshly verified proof for every batch and every native event.
        entry.session = session;
        Ok(entry.clone())
    }
}
fn validate_header(version: u8, op_id: &str) -> Result<(), TransportError> {
    if version != 1 || !identifier(op_id) {
        Err(TransportError::InvalidFrame)
    } else {
        Ok(())
    }
}
fn claims(entry: &Entry, handle: &str, op_id: &str, outcome: ReceiptOutcome) -> ReceiptClaims {
    ReceiptClaims {
        version: 1,
        provenance: "cua-spacesd-native-input-v1",
        guest: entry.binding.guest.canonical_guest.clone(),
        incarnation: entry.binding.guest.incarnation.clone(),
        owner: entry.owner.owner.clone(),
        owner_session: entry.owner.session.clone(),
        media_session: entry.binding.media_session.clone(),
        generation: entry.generation,
        geometry_generation: entry.binding.geometry_generation,
        op_id: op_id.into(),
        handle: handle.into(),
        outcome,
        first_sequence: None,
        through_sequence: None,
        event_count: 0,
        deadline_unix_ms: None,
        drained: false,
        synchronized: false,
        available: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cua_spacesd_provider_api::input_authority::{
        AuthorityClock, ClockSample, InputDispatchPermit, NativeInputAuthority, SessionVerifier,
        PILOT_CUTOFF_UNIX_SECONDS,
    };
    use cua_spacesd_provider_api::{
        CheckedInputCleanup, InteractiveInputOutcome, ProviderError, ProviderErrorCode,
    };
    use serde_json::{json, Value};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    struct FixtureClock;
    impl AuthorityClock for FixtureClock {
        fn now(&self) -> ClockSample {
            ClockSample {
                unix_ms: (PILOT_CUTOFF_UNIX_SECONDS - 60) * 1000,
                monotonic_ms: 0,
            }
        }
    }
    struct FixtureVerifier(Arc<AtomicBool>);
    impl SessionVerifier for FixtureVerifier {
        fn verify_active(
            &self,
            proof: &SessionProof,
            _: u64,
        ) -> Result<OwnerSession, AuthorityError> {
            if !self.0.load(Ordering::SeqCst) || proof.evidence != b"fixture" {
                return Err(AuthorityError::AuthenticationRequired);
            }
            Ok(OwnerSession {
                owner: "fixture-owner".into(),
                session: "fixture-session".into(),
            })
        }
    }
    #[derive(Default)]
    struct FixtureNative {
        events: Mutex<Vec<InteractiveInputEvent>>,
        cleanups: AtomicUsize,
        fail_cleanup: AtomicBool,
        partial: AtomicBool,
        revoke_on_event: Mutex<Option<Arc<AtomicBool>>>,
    }
    impl InteractiveInputLease for FixtureNative {
        fn dispatch(
            &self,
            _: &InteractiveInputBatch,
        ) -> Result<InteractiveInputOutcome, ProviderError> {
            panic!("unprotected native dispatch must never be used")
        }
        fn dispatch_authorized(
            &self,
            batch: &InteractiveInputBatch,
            permit: &InputDispatchPermit,
        ) -> Result<InteractiveInputOutcome, ProviderError> {
            for event in &batch.events {
                permit.check_event().map_err(|_| {
                    ProviderError::new(ProviderErrorCode::Unsupported, "fixture denied")
                })?;
                self.events.lock().unwrap().push(event.clone());
                if let Some(active) = self.revoke_on_event.lock().unwrap().as_ref() {
                    active.store(false, Ordering::SeqCst);
                }
                if self.partial.load(Ordering::SeqCst) {
                    return Err(ProviderError::new(
                        ProviderErrorCode::Unsupported,
                        "fixture partial delivery",
                    ));
                }
            }
            Ok(InteractiveInputOutcome {
                through_sequence: batch.validate().unwrap(),
                event_count: batch.events.len(),
                dispatch_micros: 0,
            })
        }
        fn release_all_checked(&self) -> Result<CheckedInputCleanup, ProviderError> {
            self.cleanups.fetch_add(1, Ordering::SeqCst);
            if self.fail_cleanup.load(Ordering::SeqCst) {
                return Err(ProviderError::new(
                    ProviderErrorCode::Unsupported,
                    "fixture cleanup failure",
                ));
            }
            Ok(cleanup())
        }
    }
    struct Registry(Arc<FixtureNative>);
    impl RegisteredNativeSessions for Registry {
        fn lookup(&self, binding: &LeaseBinding) -> Option<Arc<dyn InteractiveInputLease>> {
            if binding.media_session == "media" && binding.geometry_generation == 4 {
                Some(self.0.clone())
            } else {
                None
            }
        }
    }
    // Deliberately not cryptographic: only verifies handler/signing ordering in
    // hermetic unit tests. This fixture is never part of production startup.
    struct FixtureIssuer;
    impl ReceiptIssuer for FixtureIssuer {
        fn ready(&self) -> Result<(), TransportError> {
            Ok(())
        }
        fn issue(&self, claims: ReceiptClaims) -> Result<SignedReceipt, TransportError> {
            SignedReceipt::from_trusted_signer(
                "unit-fixture-only".into(),
                claims,
                b"not-a-real-signature".to_vec(),
            )
        }
    }
    fn cleanup() -> CheckedInputCleanup {
        CheckedInputCleanup {
            released_keys: 0,
            released_buttons: 0,
            drained: true,
            synchronized: true,
        }
    }
    fn proof() -> Value {
        json!({"audience":"input","guest":"guest","incarnation":"boot","media_session":"media","geometry_generation":4,"nonce":"nonce","expires_unix_ms":(PILOT_CUTOFF_UNIX_SECONDS-10)*1000,"evidence":b"fixture"})
    }
    fn take() -> Value {
        json!({"version":1,"operation":"take","proof":proof(),"op_id":"take","expected_generation":1})
    }
    fn input(first: u64, op: &str) -> Value {
        json!({"version":1,"operation":"input","proof":proof(),"op_id":op,"handle":"native-1","generation":2,
            "batch":{"session_id":"media","first_sequence":first,"events":[{"kind":"text_commit","text":"hello 🦀"}]}})
    }
    fn release(generation: u64) -> Value {
        json!({"version":1,"operation":"release","proof":proof(),"op_id":"release","handle":"native-1","generation":generation})
    }
    async fn fixture(
        issuer: Arc<dyn ReceiptIssuer>,
    ) -> (NativeInputTransport, Arc<FixtureNative>, Arc<AtomicBool>) {
        let active = Arc::new(AtomicBool::new(true));
        let authority = NativeInputAuthority::enabled(
            GuestIdentity {
                canonical_guest: "guest".into(),
                incarnation: "boot".into(),
            },
            "input".into(),
            Arc::new(FixtureVerifier(active.clone())),
            Arc::new(FixtureClock),
        )
        .unwrap();
        let activity = InputActivity::with_authority(authority);
        activity.cleanup(|| Ok(cleanup())).await.unwrap();
        let native = Arc::new(FixtureNative::default());
        (
            NativeInputTransport::new(activity, Arc::new(Registry(native.clone())), issuer),
            native,
            active,
        )
    }
    async fn send(
        transport: &NativeInputTransport,
        frame: Value,
    ) -> Result<SignedReceipt, TransportError> {
        transport
            .handle_json(&serde_json::to_vec(&frame).unwrap())
            .await
    }
    fn error(result: Result<SignedReceipt, TransportError>) -> TransportError {
        match result {
            Err(error) => error,
            Ok(_) => panic!("expected exact refusal"),
        }
    }
    #[tokio::test]
    async fn unavailable_signer_denies_before_take_or_native_mutation() {
        let (transport, native, _) = fixture(Arc::new(UnavailableReceiptIssuer)).await;
        assert_eq!(
            error(send(&transport, take()).await),
            TransportError::ReceiptUnavailable
        );
        assert_eq!(transport.activity.authority().generation().unwrap(), 1);
        assert_eq!(native.cleanups.load(Ordering::SeqCst), 0);
        assert!(native.events.lock().unwrap().is_empty());
    }
    #[tokio::test]
    async fn real_batch_dispatched_once_lost_ack_retry_and_sequence_refused() {
        let (transport, native, _) = fixture(Arc::new(FixtureIssuer)).await;
        let taken = send(&transport, take()).await.unwrap();
        assert_eq!(taken.claims.outcome, ReceiptOutcome::Taken);
        let delivered = send(&transport, input(1, "event-1")).await.unwrap();
        assert_eq!(delivered.claims.first_sequence, Some(1));
        assert_eq!(delivered.claims.through_sequence, Some(1));
        assert_eq!(delivered.claims.outcome, ReceiptOutcome::Dispatched);
        assert_eq!(
            native.events.lock().unwrap().as_slice(),
            &[InteractiveInputEvent::TextCommit {
                text: "hello 🦀".into()
            }]
        );
        assert_eq!(
            error(send(&transport, input(1, "event-1")).await),
            TransportError::DuplicateOperation
        );
        assert_eq!(
            error(send(&transport, input(3, "gap")).await),
            TransportError::Sequence
        );
        send(&transport, input(2, "event-2")).await.unwrap();
        assert_eq!(native.events.lock().unwrap().len(), 2);
        let released = send(&transport, release(2)).await.unwrap();
        assert_eq!(released.claims.outcome, ReceiptOutcome::Released);
        assert!(
            released.claims.available && released.claims.drained && released.claims.synchronized
        );
    }
    #[tokio::test]
    async fn strict_fields_limits_and_binding_fail_before_native_calls() {
        let (transport, native, _) = fixture(Arc::new(FixtureIssuer)).await;
        let mut unknown = take();
        unknown["rootToken"] = json!("caller");
        assert_eq!(
            error(send(&transport, unknown).await),
            TransportError::InvalidFrame
        );
        send(&transport, take()).await.unwrap();
        let mut unknown = input(1, "unknown");
        unknown["batch"]["events"][0]["tool"] = json!("shell");
        assert_eq!(
            error(send(&transport, unknown).await),
            TransportError::InvalidFrame
        );
        let mut long = input(1, "large");
        long["batch"]["events"][0]["text"] = json!("x".repeat(2049));
        assert_eq!(
            error(send(&transport, long).await),
            TransportError::InvalidFrame
        );
        let mut wrong = input(1, "wrong-media");
        wrong["batch"]["session_id"] = json!("another");
        assert_eq!(
            error(send(&transport, wrong).await),
            TransportError::InvalidBinding
        );
        assert_eq!(
            error(transport.handle_json(&vec![b' '; 4097]).await),
            TransportError::InvalidFrame
        );
        assert!(native.events.lock().unwrap().is_empty());
    }
    #[tokio::test]
    async fn fresh_logout_refuses_and_cleanup_failure_never_asserts_available() {
        let (transport, native, active) = fixture(Arc::new(FixtureIssuer)).await;
        send(&transport, take()).await.unwrap();
        active.store(false, Ordering::SeqCst);
        assert_eq!(
            error(send(&transport, input(1, "logout")).await),
            TransportError::Authority(AuthorityError::AuthenticationRequired)
        );
        active.store(true, Ordering::SeqCst);
        native.fail_cleanup.store(true, Ordering::SeqCst);
        let released = send(&transport, release(2)).await.unwrap();
        assert_eq!(released.claims.outcome, ReceiptOutcome::CleanupUnknown);
        assert!(
            !released.claims.available && !released.claims.drained && !released.claims.synchronized
        );
        assert_eq!(native.cleanups.load(Ordering::SeqCst), 1);
    }
    #[tokio::test]
    async fn stale_release_cannot_revoke_new_generation_and_partial_dispatch_is_burned() {
        let (transport, native, _) = fixture(Arc::new(FixtureIssuer)).await;
        send(&transport, take()).await.unwrap();
        assert_eq!(
            error(send(&transport, release(1)).await),
            TransportError::InvalidBinding
        );
        assert_eq!(transport.activity.authority().generation().unwrap(), 2);
        native.partial.store(true, Ordering::SeqCst);
        let receipt = send(&transport, input(1, "partial")).await.unwrap();
        assert_eq!(receipt.claims.outcome, ReceiptOutcome::DispatchUnknown);
        assert_eq!(receipt.claims.through_sequence, None);
        assert_eq!(native.events.lock().unwrap().len(), 1);
        assert_eq!(native.cleanups.load(Ordering::SeqCst), 1);
        assert_eq!(
            error(send(&transport, input(1, "partial")).await),
            TransportError::UnknownHandle
        );
    }
    struct FailingIssuer {
        calls: AtomicUsize,
        fail_at: usize,
    }
    impl ReceiptIssuer for FailingIssuer {
        fn ready(&self) -> Result<(), TransportError> {
            Ok(())
        }
        fn issue(&self, claims: ReceiptClaims) -> Result<SignedReceipt, TransportError> {
            if self.calls.fetch_add(1, Ordering::SeqCst) == self.fail_at {
                return Err(TransportError::ReceiptUnavailable);
            }
            FixtureIssuer.issue(claims)
        }
    }
    #[tokio::test]
    async fn failed_signing_fences_and_cleans_after_actual_dispatch() {
        let (transport, native, _) = fixture(Arc::new(FailingIssuer {
            calls: AtomicUsize::new(0),
            fail_at: 1,
        }))
        .await;
        send(&transport, take()).await.unwrap();
        assert_eq!(
            error(send(&transport, input(1, "sign-failed")).await),
            TransportError::ReceiptUnavailable
        );
        assert_eq!(native.events.lock().unwrap().len(), 1);
        assert_eq!(native.cleanups.load(Ordering::SeqCst), 1);
        assert_eq!(transport.activity.authority().generation().unwrap(), 3);
        assert_eq!(
            error(send(&transport, input(1, "sign-failed")).await),
            TransportError::UnknownHandle
        );
    }
    #[tokio::test]
    async fn duplicate_json_fields_rejected_before_dispatch() {
        let (transport, native, _) = fixture(Arc::new(FixtureIssuer)).await;
        send(&transport, take()).await.unwrap();
        let frame = serde_json::to_string(&input(1, "duplicate-field")).unwrap();
        let frame = frame.replace(
            "\"text\":\"hello 🦀\"",
            "\"text\":\"first\",\"text\":\"second\"",
        );
        assert_eq!(
            error(transport.handle_json(frame.as_bytes()).await),
            TransportError::InvalidFrame
        );
        assert!(native.events.lock().unwrap().is_empty());
    }
    #[tokio::test]
    async fn logout_between_native_events_stops_batch_and_still_performs_cleanup() {
        let (transport, native, active) = fixture(Arc::new(FixtureIssuer)).await;
        send(&transport, take()).await.unwrap();
        *native.revoke_on_event.lock().unwrap() = Some(active);
        let mut frame = input(1, "mid-batch-logout");
        frame["batch"]["events"]
            .as_array_mut()
            .unwrap()
            .push(json!({"kind":"text_commit","text":"must not dispatch"}));
        let receipt = send(&transport, frame).await.unwrap();
        assert_eq!(receipt.claims.outcome, ReceiptOutcome::DispatchUnknown);
        assert_eq!(native.events.lock().unwrap().len(), 1);
        assert_eq!(native.cleanups.load(Ordering::SeqCst), 1);
        assert_eq!(receipt.claims.generation, 3);
        assert!(receipt.claims.available && receipt.claims.drained && receipt.claims.synchronized);
    }
    #[tokio::test]
    async fn second_sequence_cannot_overtake_reserved_waiting_dispatch() {
        let (transport, native, _) = fixture(Arc::new(FixtureIssuer)).await;
        send(&transport, take()).await.unwrap();
        let transport = Arc::new(transport);
        let session = transport
            .activity
            .authority()
            .verify_session(
                serde_json::from_value::<ProofFrame>(proof())
                    .unwrap()
                    .into_proof()
                    .unwrap(),
            )
            .unwrap();
        // Use the real public execution lock to pause seq1 after reservation,
        // before native execution; there is no shipped test hook or injector.
        let blocker = transport
            .activity
            .announce_verified("fixture-owner", &session, 2)
            .acquire()
            .await
            .unwrap();
        let first_transport = transport.clone();
        let first =
            tokio::spawn(async move { send(&first_transport, input(1, "waiting-first")).await });
        tokio::time::timeout(std::time::Duration::from_secs(1), async {
            while transport.activity.pending() < 2 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(
            error(send(&transport, input(2, "second")).await),
            TransportError::InFlight
        );
        assert!(native.events.lock().unwrap().is_empty());
        drop(blocker);
        first.await.unwrap().unwrap();
        send(&transport, input(2, "second")).await.unwrap();
        assert_eq!(native.events.lock().unwrap().len(), 2);
    }
    #[tokio::test]
    async fn canceled_reserved_dispatch_stays_inflight_and_cannot_retry() {
        let (transport, native, _) = fixture(Arc::new(FixtureIssuer)).await;
        send(&transport, take()).await.unwrap();
        let transport = Arc::new(transport);
        let session = transport
            .activity
            .authority()
            .verify_session(
                serde_json::from_value::<ProofFrame>(proof())
                    .unwrap()
                    .into_proof()
                    .unwrap(),
            )
            .unwrap();
        let blocker = transport
            .activity
            .announce_verified("fixture-owner", &session, 2)
            .acquire()
            .await
            .unwrap();
        let first_transport = transport.clone();
        let first = tokio::spawn(async move { send(&first_transport, input(1, "canceled")).await });
        tokio::time::timeout(std::time::Duration::from_secs(1), async {
            while transport.activity.pending() < 2 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        first.abort();
        match first.await {
            Err(error) => assert!(error.is_cancelled()),
            Ok(_) => panic!("reserved dispatch must have been canceled"),
        }
        drop(blocker);
        assert_eq!(
            error(send(&transport, input(1, "canceled")).await),
            TransportError::DuplicateOperation
        );
        assert_eq!(
            error(send(&transport, input(2, "successor")).await),
            TransportError::InFlight
        );
        assert!(native.events.lock().unwrap().is_empty());
    }
}
