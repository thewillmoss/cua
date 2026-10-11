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
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;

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
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReceiptClaims {
    pub version: u8,
    pub provenance: String,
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
#[derive(Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Debug)]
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
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedReceipt {
    scheme: String,
    issuer: String,
    claims: ReceiptClaims,
    authentication: Vec<u8>,
}
impl SignedReceipt {
    pub fn from_trusted_signer(
        scheme: String,
        issuer: String,
        claims: ReceiptClaims,
        authentication: Vec<u8>,
    ) -> Result<Self, TransportError> {
        if scheme.is_empty() || issuer.is_empty() || authentication.is_empty() {
            return Err(TransportError::ReceiptUnavailable);
        }
        Ok(Self {
            scheme,
            issuer,
            claims,
            authentication,
        })
    }
}

const NATIVE_RECEIPT_SCHEME: &str = "hmac-sha256-v1";
const NATIVE_RECEIPT_DOMAIN: &[u8] = b"cua-spacesd/native-input-receipt/v1\0";
const RECEIPT_PROVENANCE: &str = "cua-spacesd-native-input-v1";

/// Key material explicitly supplied by trusted server startup. Never a browser
/// key or agent credential. This type does not establish custody against another
/// process under the same UID; deployments must establish that boundary separately.
/// There is deliberately no generator, environment/file loader or token fallback.
pub struct TrustedReceiptKey(Vec<u8>);
impl TrustedReceiptKey {
    pub fn from_trusted_startup(bytes: Vec<u8>) -> Result<Self, TransportError> {
        if bytes.len() < 32 {
            return Err(TransportError::ReceiptUnavailable);
        }
        Ok(Self(bytes))
    }
}

/// Standard HMAC signing source seam. Operational key custody and owner-session
/// authentication remain unconfigured unless trusted startup supplies them.
pub struct NativeHmacReceiptIssuer {
    issuer: String,
    mac: Hmac<Sha256>,
}
/// Trusted backend's exact expected operation identity. Successful MAC validation
/// is not proof of current availability, fresh ownership or replay acceptance;
/// those checks still belong to the authority and operation ledger.
#[derive(Clone)]
pub struct ReceiptExpectation {
    pub binding: LeaseBinding,
    pub owner: OwnerSession,
    pub generation: u64,
    pub op_id: String,
    pub handle: String,
    pub outcome: ReceiptOutcome,
    pub first_sequence: Option<u64>,
    pub through_sequence: Option<u64>,
    pub event_count: usize,
    pub deadline_unix_ms: Option<u64>,
}
/// A sealed cryptographically checked receipt, never deserializable by callers.
pub struct VerifiedNativeReceipt(ReceiptClaims);
impl VerifiedNativeReceipt {
    pub fn claims(&self) -> &ReceiptClaims {
        &self.0
    }
}
impl NativeHmacReceiptIssuer {
    pub fn new(issuer: String, key: TrustedReceiptKey) -> Result<Self, TransportError> {
        if !identifier(&issuer) {
            return Err(TransportError::ReceiptUnavailable);
        }
        let mac = Hmac::<Sha256>::new_from_slice(&key.0)
            .map_err(|_| TransportError::ReceiptUnavailable)?;
        Ok(Self { issuer, mac })
    }
    fn authenticated_bytes(
        issuer: &str,
        claims: &ReceiptClaims,
    ) -> Result<Vec<u8>, TransportError> {
        // Tuple framing plus the domain prefix eliminates concatenation ambiguity;
        // typed serde fields have fixed order and no caller-controlled extensions.
        serde_json::to_vec(&(NATIVE_RECEIPT_SCHEME, issuer, claims))
            .map_err(|_| TransportError::ReceiptAuthentication)
    }
    pub fn verify_json(
        &self,
        bytes: &[u8],
        expected: &ReceiptExpectation,
    ) -> Result<VerifiedNativeReceipt, TransportError> {
        if bytes.is_empty() || bytes.len() > MAX_REQUEST_BYTES {
            return Err(TransportError::ReceiptAuthentication);
        }
        let receipt: SignedReceipt =
            serde_json::from_slice(bytes).map_err(|_| TransportError::ReceiptAuthentication)?;
        if receipt.scheme != NATIVE_RECEIPT_SCHEME || receipt.issuer != self.issuer {
            return Err(TransportError::ReceiptAuthentication);
        }
        validate_receipt_claims(&receipt.claims)?;
        let mut mac = self.mac.clone();
        mac.update(NATIVE_RECEIPT_DOMAIN);
        mac.update(&Self::authenticated_bytes(
            &receipt.issuer,
            &receipt.claims,
        )?);
        // The standard implementation compares authentication in constant time.
        mac.verify_slice(&receipt.authentication)
            .map_err(|_| TransportError::ReceiptAuthentication)?;
        let c = &receipt.claims;
        if c.guest != expected.binding.guest.canonical_guest
            || c.incarnation != expected.binding.guest.incarnation
            || c.media_session != expected.binding.media_session
            || c.geometry_generation != expected.binding.geometry_generation
            || c.owner != expected.owner.owner
            || c.owner_session != expected.owner.session
            || c.generation != expected.generation
            || c.op_id != expected.op_id
            || c.handle != expected.handle
            || c.outcome != expected.outcome
            || c.first_sequence != expected.first_sequence
            || c.through_sequence != expected.through_sequence
            || c.event_count != expected.event_count
            || c.deadline_unix_ms != expected.deadline_unix_ms
        {
            return Err(TransportError::ReceiptAuthentication);
        }
        Ok(VerifiedNativeReceipt(receipt.claims))
    }
}
impl ReceiptIssuer for NativeHmacReceiptIssuer {
    fn ready(&self) -> Result<(), TransportError> {
        Ok(())
    }
    fn issue(&self, claims: ReceiptClaims) -> Result<SignedReceipt, TransportError> {
        validate_receipt_claims(&claims)?;
        let mut mac = self.mac.clone();
        mac.update(NATIVE_RECEIPT_DOMAIN);
        mac.update(&Self::authenticated_bytes(&self.issuer, &claims)?);
        SignedReceipt::from_trusted_signer(
            NATIVE_RECEIPT_SCHEME.into(),
            self.issuer.clone(),
            claims,
            mac.finalize().into_bytes().to_vec(),
        )
    }
}
fn validate_receipt_claims(c: &ReceiptClaims) -> Result<(), TransportError> {
    let bad = TransportError::ReceiptAuthentication;
    if c.version != 1
        || c.provenance != RECEIPT_PROVENANCE
        || c.generation == 0
        || [
            &c.guest,
            &c.incarnation,
            &c.owner,
            &c.owner_session,
            &c.media_session,
            &c.op_id,
            &c.handle,
        ]
        .iter()
        .any(|s| !identifier(s))
        || c.drained != c.synchronized
        || (c.available && !c.drained)
    {
        return Err(bad);
    }
    match c.outcome {
        ReceiptOutcome::Dispatched => {
            let first = c.first_sequence.ok_or(bad)?;
            let through = c.through_sequence.ok_or(bad)?;
            if first == 0
                || c.event_count == 0
                || c.event_count > 32
                || first.checked_add(c.event_count as u64 - 1) != Some(through)
                || c.deadline_unix_ms.is_some()
                || c.drained
                || c.available
            {
                return Err(bad);
            }
        }
        _ => {
            if c.first_sequence.is_some() || c.through_sequence.is_some() || c.event_count != 0 {
                return Err(bad);
            }
            match c.outcome {
                ReceiptOutcome::Taken => {
                    if c.deadline_unix_ms.is_none() || c.drained || c.available {
                        return Err(bad);
                    }
                }
                ReceiptOutcome::Released => {
                    if c.deadline_unix_ms.is_some() || !c.drained {
                        return Err(bad);
                    }
                }
                ReceiptOutcome::CleanupUnknown => {
                    if c.deadline_unix_ms.is_some() || c.drained || c.available {
                        return Err(bad);
                    }
                }
                ReceiptOutcome::DispatchUnknown => {
                    if c.deadline_unix_ms.is_some() {
                        return Err(bad);
                    }
                }
                ReceiptOutcome::Dispatched => unreachable!(),
            }
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportError {
    InvalidFrame,
    ReceiptUnavailable,
    ReceiptAuthentication,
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
    validate_phone_events(&batch)?;
    Ok(batch)
}

/// Narrow initial phone contract. Coordinates are normalized; precise scroll
/// deltas are CSS pixels. Other keyboard/modifier/button semantics require a
/// separate provider contract rather than permissive RCDP forwarding.
fn validate_phone_events(batch: &InteractiveInputBatch) -> Result<(), TransportError> {
    for event in &batch.events {
        match event {
            InteractiveInputEvent::TextCommit { text } => {
                if text.contains('\0') {
                    return Err(TransportError::InvalidFrame);
                }
            }
            InteractiveInputEvent::Key {
                key,
                modifiers,
                repeat,
                ..
            } => {
                if !modifiers.is_empty()
                    || *repeat
                    || !matches!(
                        key.as_str(),
                        "Enter"
                            | "Tab"
                            | "Backspace"
                            | "Delete"
                            | "Escape"
                            | "Home"
                            | "End"
                            | "PageUp"
                            | "PageDown"
                            | "ArrowUp"
                            | "ArrowDown"
                            | "ArrowLeft"
                            | "ArrowRight"
                    )
                {
                    return Err(TransportError::InvalidFrame);
                }
            }
            InteractiveInputEvent::Pointer {
                phase,
                button,
                modifiers,
                ..
            } => {
                if !modifiers.is_empty() {
                    return Err(TransportError::InvalidFrame);
                }
                match phase {
                    InputPointerPhase::Move if button.is_none() => {}
                    InputPointerPhase::Down | InputPointerPhase::Up
                        if *button == Some(InputPointerButton::Left) => {}
                    // Blur/cancel clients must request explicit Release. An
                    // Input frame never changes meaning into a cleanup operation.
                    _ => return Err(TransportError::InvalidFrame),
                }
            }
            InteractiveInputEvent::Scroll {
                delta_x,
                delta_y,
                precise,
                ..
            } => {
                if !*precise || delta_x.abs() > 1200.0 || delta_y.abs() > 1200.0 {
                    return Err(TransportError::InvalidFrame);
                }
            }
        }
    }
    Ok(())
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
    cleanup_complete: bool,
    cleanup_generation: u64,
    in_flight: bool,
    operations: BTreeSet<String>,
}
#[derive(Default)]
struct Ledger {
    next_handle: u64,
    entries: BTreeMap<String, Entry>,
    takes: BTreeSet<(String, String, String)>,
}
/// Construct only inside a trusted server authentication/revocation callback.
/// These fields are selectors for an already verified ledger entry, never
/// authentication of caller-supplied JSON, UID, Principal or root token.
/// This seam installs no callback, broker, timer, watchdog or network endpoint.
pub struct TrustedSessionRevocation {
    owner: OwnerSession,
    binding: LeaseBinding,
    generation: u64,
}
impl TrustedSessionRevocation {
    pub fn from_trusted_auth_callback(
        owner: OwnerSession,
        binding: LeaseBinding,
        generation: u64,
    ) -> Self {
        Self {
            owner,
            binding,
            generation,
        }
    }
}
pub struct NativeInputTransport {
    activity: Arc<InputActivity>,
    sessions: Arc<dyn RegisteredNativeSessions>,
    issuer: Arc<dyn ReceiptIssuer>,
    ledger: Mutex<Ledger>,
}
impl NativeInputTransport {
    /// Read-only binding for trusted startup consistency checks.
    pub fn input_activity(&self) -> &Arc<InputActivity> {
        &self.activity
    }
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
    /// Trusted logout/expiry/watchdog source seam. Exact incarnation, owner
    /// session, media, geometry and generation must match the stored verified
    /// entry. Cleanup runs even after proof expiry/cutoff or signer unavailability;
    /// no unsigned availability result is exported when signing is unavailable.
    /// Startup must wire an authenticated callback separately; none is automatic.
    pub async fn revoke_from_trusted_callback(
        &self,
        revocation: TrustedSessionRevocation,
        op_id: &str,
    ) -> Result<Option<SignedReceipt>, TransportError> {
        validate_header(1, op_id)?;
        let selected = {
            let mut ledger = self.ledger.lock().map_err(|_| TransportError::Poisoned)?;
            let found = ledger.entries.iter_mut().find(|(_, entry)| {
                !entry.cleanup_complete
                    && entry.owner == revocation.owner
                    && entry.binding == revocation.binding
                    && entry.generation == revocation.generation
            });
            match found {
                None => None,
                Some((handle, entry)) => {
                    entry.closed = true;
                    Some((handle.clone(), entry.clone()))
                }
            }
        };
        let Some((handle, entry)) = selected else {
            return Ok(None);
        };
        let cleanup = self
            .cleanup_scoped(&handle, &entry, entry.cleanup_generation)
            .await;
        let mut receipt = claims(&entry, &handle, op_id, ReceiptOutcome::CleanupUnknown);
        match cleanup {
            Ok(cleanup) => {
                receipt.generation = cleanup.generation;
                receipt.outcome = ReceiptOutcome::Released;
                receipt.drained = true;
                receipt.synchronized = true;
                receipt.available = cleanup.available;
            }
            Err(AuthorityError::CleanupFailed) => {
                receipt.generation = entry
                    .cleanup_generation
                    .checked_add(1)
                    .ok_or(TransportError::Sequence)?;
            }
            Err(error) => return Err(error.into()),
        }
        self.issuer.ready()?;
        self.issuer.issue(receipt).map(Some)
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
                    cleanup_complete: false,
                    cleanup_generation: taken.generation,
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
                            .cleanup_scoped(&handle, &entry, entry.cleanup_generation)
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
                                let _ = self.cleanup_scoped(&handle, &entry, generation).await;
                                Err(error)
                            }
                        };
                    }
                }
                // Partial native delivery cannot be retried. Fence and checked
                // cleanup before any handoff; unsuccessful cleanup stays Unknown.
                self.close(&handle)?;
                let cleanup = self.cleanup_scoped(&handle, &entry, generation).await;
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
                let mut result = match self
                    .activity
                    .authority()
                    .begin_release(&entry.session, generation)
                {
                    Ok(ticket) => self.drain_selected_cleanup(&handle, &entry, ticket).await,
                    Err(error) => Err(error),
                };
                self.record_cleanup(&handle, &result)?;
                if matches!(result,Err(error) if error != AuthorityError::CleanupFailed) {
                    // Selection already authenticated this exact sealed owner
                    // and generation. If auth expires between selection and
                    // begin_release, cleanup must still fence the selected lease.
                    // The atomic generation comparison cannot revoke a successor.
                    result = self
                        .cleanup_scoped(&handle, &entry, entry.cleanup_generation)
                        .await;
                }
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
    async fn cleanup_scoped(
        &self,
        handle: &str,
        entry: &Entry,
        generation: u64,
    ) -> Result<cua_spacesd_provider_api::input_authority::CleanupReceipt, AuthorityError> {
        let ticket = self
            .activity
            .authority()
            .begin_cleanup_generation(generation)?;
        let result = self.drain_selected_cleanup(handle, entry, ticket).await;
        self.record_cleanup(handle, &result)
            .map_err(|_| AuthorityError::Poisoned)?;
        result
    }
    async fn drain_selected_cleanup(
        &self,
        handle: &str,
        entry: &Entry,
        ticket: cua_spacesd_provider_api::input_authority::CleanupTicket,
    ) -> Result<cua_spacesd_provider_api::input_authority::CleanupReceipt, AuthorityError> {
        // No await between authoritative fencing and ledger cursor publication.
        // Cancellation leaves Unknown at precisely this ticket's generation,
        // so trusted retry never reads or guesses a successor's generation.
        {
            let mut ledger = self.ledger.lock().map_err(|_| AuthorityError::Poisoned)?;
            let current = ledger
                .entries
                .get_mut(handle)
                .ok_or(AuthorityError::Unknown)?;
            current.cleanup_generation = ticket.generation();
        }
        self.activity
            .drain_cleanup(ticket, || entry.native.release_all_checked())
            .await
    }
    fn record_cleanup(
        &self,
        handle: &str,
        result: &Result<cua_spacesd_provider_api::input_authority::CleanupReceipt, AuthorityError>,
    ) -> Result<(), TransportError> {
        let mut ledger = self.ledger.lock().map_err(|_| TransportError::Poisoned)?;
        let entry = ledger
            .entries
            .get_mut(handle)
            .ok_or(TransportError::UnknownHandle)?;
        match result {
            Ok(cleanup) => {
                entry.cleanup_complete = true;
                entry.cleanup_generation = cleanup.generation;
            }
            // Actual ticket generation was published before drain. An older
            // failed attempt must never overwrite a newer retry's cursor.
            Err(_) => {}
        }
        Ok(())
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
        if batch.is_some() && entry.in_flight {
            return Err(TransportError::InFlight);
        }
        if batch.is_some() && entry.operations.len() >= MAX_OPERATIONS {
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
        if batch.is_none() {
            // Exact owner Release fences independently of an input waiting or
            // executing. The authority fences before awaiting execution drain.
            entry.closed = true;
        }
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
        provenance: "cua-spacesd-native-input-v1".into(),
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
        held_keys: AtomicUsize,
        fail_cleanup: AtomicBool,
        partial: AtomicBool,
        revoke_on_event: Mutex<Option<Arc<AtomicBool>>>,
        blocking: Mutex<Option<Arc<BlockedEvent>>>,
    }
    #[derive(Default)]
    struct BlockedEvent {
        entered: tokio::sync::Notify,
        started: AtomicBool,
        proceed: Mutex<bool>,
        wake: std::sync::Condvar,
    }
    impl BlockedEvent {
        fn unblock(&self) {
            *self.proceed.lock().unwrap() = true;
            self.wake.notify_all();
        }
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
                if let InteractiveInputEvent::Key { state, .. } = event {
                    match state {
                        InputKeyState::Down => {
                            self.held_keys.fetch_add(1, Ordering::SeqCst);
                        }
                        InputKeyState::Up => {
                            self.held_keys.store(0, Ordering::SeqCst);
                        }
                        InputKeyState::Unknown => {}
                    }
                }
                if let Some(blocked) = self.blocking.lock().unwrap().as_ref() {
                    if !blocked.started.swap(true, Ordering::SeqCst) {
                        blocked.entered.notify_one();
                        let mut proceed = blocked.proceed.lock().unwrap();
                        while !*proceed {
                            proceed = blocked.wake.wait(proceed).unwrap();
                        }
                    }
                }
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
            self.held_keys.store(0, Ordering::SeqCst);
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
                "unit-fixture-unsigned".into(),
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
    // Fixed public unit-test vector material, never an operational credential.
    const PUBLIC_TEST_KEY: [u8; 32] = [0x0b; 32];
    fn crypto_issuer(name: &str, key: Vec<u8>) -> NativeHmacReceiptIssuer {
        NativeHmacReceiptIssuer::new(
            name.into(),
            TrustedReceiptKey::from_trusted_startup(key).unwrap(),
        )
        .unwrap()
    }
    fn expected_dispatch() -> ReceiptExpectation {
        ReceiptExpectation {
            binding: LeaseBinding {
                guest: GuestIdentity {
                    canonical_guest: "guest".into(),
                    incarnation: "boot".into(),
                },
                media_session: "media".into(),
                geometry_generation: 4,
            },
            owner: OwnerSession {
                owner: "fixture-owner".into(),
                session: "fixture-session".into(),
            },
            generation: 2,
            op_id: "crypto-input".into(),
            handle: "native-1".into(),
            outcome: ReceiptOutcome::Dispatched,
            first_sequence: Some(1),
            through_sequence: Some(1),
            event_count: 1,
            deadline_unix_ms: None,
        }
    }
    fn verify_error(result: Result<VerifiedNativeReceipt, TransportError>) -> TransportError {
        match result {
            Err(error) => error,
            Ok(_) => panic!("expected authenticated receipt refusal"),
        }
    }
    #[tokio::test]
    async fn real_hmac_handler_roundtrip_and_authenticated_tampering_refused() {
        let issuer = Arc::new(crypto_issuer("test-server", PUBLIC_TEST_KEY.to_vec()));
        let (transport, _, _) = fixture(issuer.clone()).await;
        send(&transport, take()).await.unwrap();
        let receipt = send(&transport, input(1, "crypto-input")).await.unwrap();
        let bytes = serde_json::to_vec(&receipt).unwrap();
        let expected = expected_dispatch();
        let verified = issuer.verify_json(&bytes, &expected).unwrap();
        assert_eq!(verified.claims().through_sequence, Some(1));
        assert_eq!(receipt.scheme, "hmac-sha256-v1");
        assert_eq!(receipt.authentication.len(), 32);
        let wrong_key = crypto_issuer("test-server", vec![0x0c; 32]);
        assert_eq!(
            verify_error(wrong_key.verify_json(&bytes, &expected)),
            TransportError::ReceiptAuthentication
        );
        let wrong_issuer = crypto_issuer("another-server", PUBLIC_TEST_KEY.to_vec());
        assert_eq!(
            verify_error(wrong_issuer.verify_json(&bytes, &expected)),
            TransportError::ReceiptAuthentication
        );
        for (field, value) in [
            ("guest", json!("other-guest")),
            ("incarnation", json!("other-boot")),
            ("owner", json!("other-owner")),
            ("owner_session", json!("other-session")),
            ("media_session", json!("other-media")),
            ("generation", json!(3)),
            ("geometry_generation", json!(5)),
            ("op_id", json!("other-operation")),
            ("version", json!(2)),
            ("provenance", json!("untrusted")),
        ] {
            let mut altered = serde_json::to_value(&receipt).unwrap();
            altered["claims"][field] = value;
            assert_eq!(
                verify_error(issuer.verify_json(&serde_json::to_vec(&altered).unwrap(), &expected)),
                TransportError::ReceiptAuthentication
            );
        }
        for field in ["unexpected", "scheme", "issuer", "authentication"] {
            let mut altered = serde_json::to_value(&receipt).unwrap();
            altered[field] = match field {
                "authentication" => json!(vec![0; 32]),
                _ => json!("altered"),
            };
            assert_eq!(
                verify_error(issuer.verify_json(&serde_json::to_vec(&altered).unwrap(), &expected)),
                TransportError::ReceiptAuthentication
            );
        }
        let mut unknown = serde_json::to_value(&receipt).unwrap();
        unknown["claims"]["extra"] = json!(true);
        assert_eq!(
            verify_error(issuer.verify_json(&serde_json::to_vec(&unknown).unwrap(), &expected)),
            TransportError::ReceiptAuthentication
        );
        let mut wrong_expected = expected.clone();
        wrong_expected.owner.session = "other-session".into();
        assert_eq!(
            verify_error(issuer.verify_json(&bytes, &wrong_expected)),
            TransportError::ReceiptAuthentication
        );
        let mut wrong_expected = expected.clone();
        wrong_expected.binding.guest.incarnation = "other-boot".into();
        assert_eq!(
            verify_error(issuer.verify_json(&bytes, &wrong_expected)),
            TransportError::ReceiptAuthentication
        );
        // JSON key ordering/whitespace is immaterial: the verifier authenticates
        // the same typed canonical bytes, not unauthenticated wire formatting.
        let pretty = serde_json::to_vec_pretty(&serde_json::to_value(&receipt).unwrap()).unwrap();
        issuer.verify_json(&pretty, &expected).unwrap();
    }
    #[test]
    fn explicit_key_minimum_and_receipt_semantics_are_checked() {
        assert!(matches!(
            TrustedReceiptKey::from_trusted_startup(vec![0x0b; 31]),
            Err(TransportError::ReceiptUnavailable)
        ));
        let issuer = crypto_issuer("test-server", PUBLIC_TEST_KEY.to_vec());
        let expected = expected_dispatch();
        let claims = ReceiptClaims {
            version: 1,
            provenance: RECEIPT_PROVENANCE.into(),
            guest: expected.binding.guest.canonical_guest.clone(),
            incarnation: expected.binding.guest.incarnation.clone(),
            owner: expected.owner.owner.clone(),
            owner_session: expected.owner.session.clone(),
            media_session: expected.binding.media_session.clone(),
            generation: 2,
            geometry_generation: 4,
            op_id: expected.op_id.clone(),
            handle: expected.handle.clone(),
            outcome: ReceiptOutcome::Dispatched,
            first_sequence: Some(1),
            through_sequence: Some(1),
            event_count: 1,
            deadline_unix_ms: None,
            drained: false,
            synchronized: false,
            available: false,
        };
        let signed = issuer.issue(claims.clone()).unwrap();
        // Independent Python stdlib HMAC-SHA256 vector for the fixed public
        // key and canonical version/domain/issuer/claims bytes above.
        let tag = signed
            .authentication
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        assert_eq!(
            tag,
            "e6664769fcecddfc38d79551c61e182bc3b77eedfe72a5787d435db582ab587c"
        );
        let mut invalid = claims.clone();
        invalid.through_sequence = Some(3);
        assert_eq!(
            error(issuer.issue(invalid)),
            TransportError::ReceiptAuthentication
        );
        let mut invalid = claims.clone();
        invalid.available = true;
        assert_eq!(
            error(issuer.issue(invalid)),
            TransportError::ReceiptAuthentication
        );
        let mut invalid = claims;
        invalid.provenance = "fixture".into();
        assert_eq!(
            error(issuer.issue(invalid)),
            TransportError::ReceiptAuthentication
        );
    }
    #[tokio::test]
    async fn narrow_phone_semantics_reject_before_reservation_or_native_calls() {
        let (transport, native, _) = fixture(Arc::new(FixtureIssuer)).await;
        send(&transport, take()).await.unwrap();
        let key = json!({"kind":"key","key":"Enter","state":"down","modifiers":[],"repeat":false});
        let pointer = json!({"kind":"pointer","phase":"move","button":null,"x_normalized":0.5,"y_normalized":0.5,"modifiers":[]});
        let scroll = json!({"kind":"scroll","x_normalized":0.5,"y_normalized":0.5,"delta_x":0.0,"delta_y":1200.0,"phase":"changed","momentum_phase":"none","precise":true});
        let mut invalid = vec![json!({"kind":"text_commit","text":"NUL\0denied"})];
        for (field, value) in [
            ("key", json!("Function")),
            ("key", json!("a")),
            ("modifiers", json!(["function"])),
            ("modifiers", json!(["control"])),
            ("repeat", json!(true)),
        ] {
            let mut event = key.clone();
            event[field] = value;
            invalid.push(event);
        }
        for (field, value) in [
            ("button", json!("left")),
            ("button", json!("right")),
            ("modifiers", json!(["shift"])),
            ("phase", json!("down")),
        ] {
            let mut event = pointer.clone();
            event[field] = value;
            invalid.push(event);
        }
        for (field, value) in [
            ("delta_x", json!(1200.1)),
            ("delta_y", json!(-1200.1)),
            ("delta_y", json!(1e100)),
            ("precise", json!(false)),
            ("phase", json!("unclassified")),
        ] {
            let mut event = scroll.clone();
            event[field] = value;
            invalid.push(event);
        }
        for (index, event) in invalid.into_iter().enumerate() {
            let mut frame = input(1, &format!("invalid-{index}"));
            frame["batch"]["events"] = json!([event]);
            assert_eq!(
                error(send(&transport, frame).await),
                TransportError::InvalidFrame
            );
        }
        assert!(native.events.lock().unwrap().is_empty());
        assert_eq!(native.cleanups.load(Ordering::SeqCst), 0);
        // Every fixed navigation key is accepted without broad key aliases.
        let mut first = 1;
        for name in [
            "Enter",
            "Tab",
            "Backspace",
            "Delete",
            "Escape",
            "Home",
            "End",
            "PageUp",
            "PageDown",
            "ArrowUp",
            "ArrowDown",
            "ArrowLeft",
            "ArrowRight",
        ] {
            let mut event = key.clone();
            event["key"] = json!(name);
            let mut frame = input(first, name);
            frame["batch"]["events"] = json!([event]);
            send(&transport, frame).await.unwrap();
            first += 1;
        }
        let mut down = pointer.clone();
        down["phase"] = json!("down");
        down["button"] = json!("left");
        let mut up = down.clone();
        up["phase"] = json!("up");
        let mut frame = input(first, "bounded-pointer-scroll");
        frame["batch"]["events"] = json!([pointer, down, up, scroll]);
        send(&transport, frame).await.unwrap();
        assert_eq!(native.events.lock().unwrap().len(), 17);
    }
    #[tokio::test]
    async fn pointer_cancel_is_refused_and_explicit_release_checks_cleanup() {
        let (transport, native, _) = fixture(Arc::new(FixtureIssuer)).await;
        send(&transport, take()).await.unwrap();
        let cancel = json!({"kind":"pointer","phase":"cancel","button":null,"x_normalized":0.5,"y_normalized":0.5,"modifiers":[]});
        let mut frame = input(1, "cancel");
        frame["batch"]["events"] = json!([cancel]);
        assert_eq!(
            error(send(&transport, frame).await),
            TransportError::InvalidFrame
        );
        assert!(native.events.lock().unwrap().is_empty());
        assert_eq!(native.cleanups.load(Ordering::SeqCst), 0);
        let receipt = send(&transport, release(2)).await.unwrap();
        assert_eq!(receipt.claims.outcome, ReceiptOutcome::Released);
        assert_eq!(receipt.claims.generation, 3);
        assert!(receipt.claims.drained && receipt.claims.synchronized && receipt.claims.available);
        assert_eq!(native.cleanups.load(Ordering::SeqCst), 1);
    }
    #[tokio::test]
    async fn authentic_receipt_for_another_sequence_or_deadline_is_refused() {
        let issuer = Arc::new(crypto_issuer("test-server", PUBLIC_TEST_KEY.to_vec()));
        let (transport, _, _) = fixture(issuer.clone()).await;
        let take_receipt = send(&transport, take()).await.unwrap();
        let receipt = send(&transport, input(1, "crypto-input")).await.unwrap();
        let expected = expected_dispatch();
        let mut claims = receipt.claims.clone();
        claims.first_sequence = Some(2);
        claims.through_sequence = Some(2);
        let wrong = issuer.issue(claims).unwrap();
        assert_eq!(
            verify_error(issuer.verify_json(&serde_json::to_vec(&wrong).unwrap(), &expected)),
            TransportError::ReceiptAuthentication
        );
        let mut claims = receipt.claims.clone();
        claims.event_count = 2;
        claims.through_sequence = Some(2);
        let wrong = issuer.issue(claims).unwrap();
        assert_eq!(
            verify_error(issuer.verify_json(&serde_json::to_vec(&wrong).unwrap(), &expected)),
            TransportError::ReceiptAuthentication
        );
        let mut take_expected = expected;
        take_expected.op_id = "take".into();
        take_expected.outcome = ReceiptOutcome::Taken;
        take_expected.first_sequence = None;
        take_expected.through_sequence = None;
        take_expected.event_count = 0;
        take_expected.deadline_unix_ms = take_receipt.claims.deadline_unix_ms;
        let bytes = serde_json::to_vec(&take_receipt).unwrap();
        issuer.verify_json(&bytes, &take_expected).unwrap();
        take_expected.deadline_unix_ms =
            take_expected.deadline_unix_ms.map(|deadline| deadline + 1);
        assert_eq!(
            verify_error(issuer.verify_json(&bytes, &take_expected)),
            TransportError::ReceiptAuthentication
        );
    }
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn owner_release_fences_blocked_batch_before_waiting_for_drain() {
        let (transport, native, _) = fixture(Arc::new(FixtureIssuer)).await;
        send(&transport, take()).await.unwrap();
        let transport = Arc::new(transport);
        let blocked = Arc::new(BlockedEvent::default());
        *native.blocking.lock().unwrap() = Some(blocked.clone());
        let input_transport = transport.clone();
        let mut frame = input(1, "blocked-batch");
        frame["batch"]["events"]
            .as_array_mut()
            .unwrap()
            .push(json!({"kind":"text_commit","text":"must not dispatch"}));
        let input_task = tokio::spawn(async move { send(&input_transport, frame).await });
        tokio::time::timeout(
            std::time::Duration::from_secs(1),
            blocked.entered.notified(),
        )
        .await
        .unwrap();
        let release_transport = transport.clone();
        let release_task = tokio::spawn(async move { send(&release_transport, release(2)).await });
        tokio::time::timeout(std::time::Duration::from_secs(1), async {
            while transport.activity.authority().generation().unwrap() != 3 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(!release_task.is_finished());
        assert_eq!(native.cleanups.load(Ordering::SeqCst), 0);
        blocked.unblock();
        let late_input = input_task.await.unwrap().unwrap();
        assert_eq!(late_input.claims.outcome, ReceiptOutcome::DispatchUnknown);
        assert!(!late_input.claims.available);
        let released = release_task.await.unwrap().unwrap();
        assert_eq!(released.claims.generation, 3);
        assert_eq!(released.claims.outcome, ReceiptOutcome::Released);
        assert!(released.claims.available && released.claims.drained);
        assert_eq!(native.events.lock().unwrap().len(), 1);
        assert_eq!(native.cleanups.load(Ordering::SeqCst), 1);
        assert_eq!(
            error(send(&transport, input(3, "late")).await),
            TransportError::UnknownHandle
        );
    }
    #[tokio::test]
    async fn trusted_revoke_scopes_exact_verified_identity_and_survives_logout_without_signer() {
        let (mut transport, native, active) = fixture(Arc::new(FixtureIssuer)).await;
        send(&transport, take()).await.unwrap();
        let expected = expected_dispatch();
        let mut wrong_binding = expected.binding.clone();
        wrong_binding.guest.incarnation = "successor-boot".into();
        let wrong = TrustedSessionRevocation::from_trusted_auth_callback(
            expected.owner.clone(),
            wrong_binding,
            2,
        );
        assert!(transport
            .revoke_from_trusted_callback(wrong, "wrong-boot")
            .await
            .unwrap()
            .is_none());
        let mut wrong_owner = expected.owner.clone();
        wrong_owner.session = "another-owner-session".into();
        let wrong = TrustedSessionRevocation::from_trusted_auth_callback(
            wrong_owner,
            expected.binding.clone(),
            2,
        );
        assert!(transport
            .revoke_from_trusted_callback(wrong, "wrong-owner")
            .await
            .unwrap()
            .is_none());
        assert_eq!(transport.activity.authority().generation().unwrap(), 2);
        active.store(false, Ordering::SeqCst);
        transport.issuer = Arc::new(UnavailableReceiptIssuer);
        let exact = TrustedSessionRevocation::from_trusted_auth_callback(
            expected.owner,
            expected.binding,
            2,
        );
        match transport
            .revoke_from_trusted_callback(exact, "logout-revoke")
            .await
        {
            Err(error) => assert_eq!(error, TransportError::ReceiptUnavailable),
            Ok(_) => panic!("unsigned availability receipt must never be returned"),
        }
        assert_eq!(transport.activity.authority().generation().unwrap(), 3);
        assert_eq!(native.cleanups.load(Ordering::SeqCst), 1);
        assert!(transport.ledger.lock().unwrap().entries["native-1"].closed);
    }
    struct ExpiringVerifier(AtomicUsize);
    impl SessionVerifier for ExpiringVerifier {
        fn verify_active(
            &self,
            proof: &SessionProof,
            _: u64,
        ) -> Result<OwnerSession, AuthorityError> {
            if proof.evidence != b"fixture"
                || self
                    .0
                    .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |remaining| {
                        remaining.checked_sub(1)
                    })
                    .is_err()
            {
                return Err(AuthorityError::AuthenticationRequired);
            }
            Ok(OwnerSession {
                owner: "fixture-owner".into(),
                session: "fixture-session".into(),
            })
        }
    }
    async fn expiring_release_fixture() -> (
        NativeInputTransport,
        Arc<FixtureNative>,
        Arc<ExpiringVerifier>,
    ) {
        let verifier = Arc::new(ExpiringVerifier(AtomicUsize::new(usize::MAX)));
        let authority = NativeInputAuthority::enabled(
            GuestIdentity {
                canonical_guest: "guest".into(),
                incarnation: "boot".into(),
            },
            "input".into(),
            verifier.clone(),
            Arc::new(FixtureClock),
        )
        .unwrap();
        let activity = InputActivity::with_authority(authority);
        activity.cleanup(|| Ok(cleanup())).await.unwrap();
        let native = Arc::new(FixtureNative::default());
        let transport = NativeInputTransport::new(
            activity,
            Arc::new(Registry(native.clone())),
            Arc::new(FixtureIssuer),
        );
        send(&transport, take()).await.unwrap();
        let mut frame = input(1, "held-key");
        frame["batch"]["events"] =
            json!([{"kind":"key","key":"Enter","state":"down","modifiers":[],"repeat":false}]);
        send(&transport, frame).await.unwrap();
        assert_eq!(native.held_keys.load(Ordering::SeqCst), 1);
        // Release's exact initial proof verification succeeds, then the fresh
        // authentication inside begin_release deterministically fails.
        verifier.0.store(1, Ordering::SeqCst);
        (transport, native, verifier)
    }
    #[tokio::test]
    async fn auth_loss_after_release_selection_still_fences_and_releases_held_key() {
        let (transport, native, _) = expiring_release_fixture().await;
        let receipt = send(&transport, release(2)).await.unwrap();
        assert_eq!(receipt.claims.outcome, ReceiptOutcome::Released);
        assert_eq!(receipt.claims.generation, 3);
        assert!(receipt.claims.available && receipt.claims.drained);
        assert_eq!(native.held_keys.load(Ordering::SeqCst), 0);
        assert_eq!(native.cleanups.load(Ordering::SeqCst), 1);
        assert!(transport.ledger.lock().unwrap().entries["native-1"].cleanup_complete);
    }
    #[tokio::test]
    async fn trusted_callback_retries_closed_but_uncleaned_failed_owner_release() {
        let (transport, native, _) = expiring_release_fixture().await;
        native.fail_cleanup.store(true, Ordering::SeqCst);
        let receipt = send(&transport, release(2)).await.unwrap();
        assert_eq!(receipt.claims.outcome, ReceiptOutcome::CleanupUnknown);
        assert!(!receipt.claims.available);
        assert_eq!(native.held_keys.load(Ordering::SeqCst), 1);
        {
            let ledger = transport.ledger.lock().unwrap();
            assert!(ledger.entries["native-1"].closed);
            assert!(!ledger.entries["native-1"].cleanup_complete);
            assert_eq!(ledger.entries["native-1"].cleanup_generation, 3);
        }
        native.fail_cleanup.store(false, Ordering::SeqCst);
        let expected = expected_dispatch();
        let selector = TrustedSessionRevocation::from_trusted_auth_callback(
            expected.owner,
            expected.binding,
            2,
        );
        let recovered = transport
            .revoke_from_trusted_callback(selector, "retry-cleanup")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(recovered.claims.outcome, ReceiptOutcome::Released);
        assert_eq!(recovered.claims.generation, 4);
        assert_eq!(native.held_keys.load(Ordering::SeqCst), 0);
        assert_eq!(native.cleanups.load(Ordering::SeqCst), 2);
        assert!(transport.ledger.lock().unwrap().entries["native-1"].cleanup_complete);
    }
    #[tokio::test]
    async fn canceled_transport_cleanup_lock_wait_recovers_via_trusted_callback() {
        for owner_release in [true, false] {
            let (transport, native, _) = fixture(Arc::new(FixtureIssuer)).await;
            send(&transport, take()).await.unwrap();
            let mut frame = input(1, "held-key-cancel");
            frame["batch"]["events"] =
                json!([{"kind":"key","key":"Enter","state":"down","modifiers":[],"repeat":false}]);
            send(&transport, frame).await.unwrap();
            assert_eq!(native.held_keys.load(Ordering::SeqCst), 1);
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
            let selected = transport.clone();
            let task = tokio::spawn(async move {
                if owner_release {
                    send(&selected, release(2)).await.map(Some)
                } else {
                    let expected = expected_dispatch();
                    selected
                        .revoke_from_trusted_callback(
                            TrustedSessionRevocation::from_trusted_auth_callback(
                                expected.owner,
                                expected.binding,
                                2,
                            ),
                            "canceled-revoke",
                        )
                        .await
                }
            });
            tokio::time::timeout(std::time::Duration::from_secs(1), async {
                while transport.activity.authority().generation().unwrap() == 2 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
            assert!(!task.is_finished());
            assert_eq!(blocker.check_event().unwrap_err(), AuthorityError::Revoking);
            task.abort();
            assert!(matches!(task.await, Err(error) if error.is_cancelled()));
            assert_eq!(transport.activity.authority().generation().unwrap(), 3);
            assert_eq!(blocker.check_event().unwrap_err(), AuthorityError::Unknown);
            assert_eq!(native.cleanups.load(Ordering::SeqCst), 0);
            assert_eq!(native.held_keys.load(Ordering::SeqCst), 1);
            {
                let ledger = transport.ledger.lock().unwrap();
                let entry = &ledger.entries["native-1"];
                assert!(entry.closed && !entry.cleanup_complete);
                assert_eq!(entry.cleanup_generation, 3);
            }
            drop(blocker);
            let expected = expected_dispatch();
            let recovered = transport
                .revoke_from_trusted_callback(
                    TrustedSessionRevocation::from_trusted_auth_callback(
                        expected.owner,
                        expected.binding,
                        2,
                    ),
                    "recovered-after-cancel",
                )
                .await
                .unwrap()
                .unwrap();
            assert_eq!(recovered.claims.outcome, ReceiptOutcome::Released);
            assert_eq!(recovered.claims.generation, 4);
            assert!(recovered.claims.available && recovered.claims.synchronized);
            assert_eq!(native.held_keys.load(Ordering::SeqCst), 0);
            assert_eq!(native.cleanups.load(Ordering::SeqCst), 1);
        }
    }
    #[tokio::test]
    async fn late_failed_cleanup_record_cannot_regress_published_retry_cursor() {
        let (transport, _, _) = fixture(Arc::new(FixtureIssuer)).await;
        send(&transport, take()).await.unwrap();
        transport.close("native-1").unwrap();
        transport
            .ledger
            .lock()
            .unwrap()
            .entries
            .get_mut("native-1")
            .unwrap()
            .cleanup_generation = 4;
        transport
            .record_cleanup("native-1", &Err(AuthorityError::CleanupFailed))
            .unwrap();
        let ledger = transport.ledger.lock().unwrap();
        assert_eq!(ledger.entries["native-1"].cleanup_generation, 4);
        assert!(!ledger.entries["native-1"].cleanup_complete);
    }
}
