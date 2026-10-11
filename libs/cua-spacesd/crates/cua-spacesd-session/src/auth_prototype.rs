// SPDX-License-Identifier: FSL-1.1-MIT
// Copyright (c) 2026 Cua AI, Inc.
//! Test-only synthetic broker integration. PUBLIC keys provide no operational
//! authentication. No production startup, provider, credential or channel wiring.
use crate::input_activity::InputActivity;
use crate::input_transport::{
    NativeHmacReceiptIssuer, NativeInputTransport, RegisteredNativeSessions, TrustedReceiptKey,
    TrustedSessionRevocation,
};
use cua_media_protocol::{InputKeyState, InteractiveInputBatch, InteractiveInputEvent};
use cua_spacesd_provider_api::input_authority::*;
use cua_spacesd_provider_api::{
    CheckedInputCleanup, InteractiveInputLease, InteractiveInputOutcome, ProviderError,
    ProviderErrorCode,
};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
const DOMAIN: &[u8] = b"cua-owner-session-proof-v1\0";
const MAX_FRESH_MS: u64 = 3500;
const WATCHDOG_MS: u64 = 500;
const CLEANUP_BUDGET_MS: u64 = 1000;
const PUBLIC_KEY: [u8; 32] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25,
    26, 27, 28, 29, 30, 31,
];
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Claims {
    version: u64,
    issuer: String,
    audience: String,
    owner: String,
    owner_session: String,
    guest: String,
    incarnation: String,
    media_session: String,
    geometry_generation: u64,
    nonce: String,
    issued_unix_ms: u64,
    expires_unix_ms: u64,
    authoritative_checked_unix_ms: u64,
    revocation_epoch: u64,
    proof_id: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    payload: Claims,
    mac: String,
}
fn canonical(c: &Claims) -> Vec<u8> {
    let value = serde_json::to_value(c).unwrap();
    let ordered: BTreeMap<String, Value> = value
        .as_object()
        .unwrap()
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    serde_json::to_vec(&ordered).unwrap()
}
fn signed(c: &Claims) -> Vec<u8> {
    let mut mac = Hmac::<Sha256>::new_from_slice(&PUBLIC_KEY).unwrap();
    mac.update(DOMAIN);
    mac.update(&canonical(c));
    let hex = mac
        .finalize()
        .into_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    serde_json::to_vec(&Envelope {
        payload: c.clone(),
        mac: hex,
    })
    .unwrap()
}
#[derive(Default)]
struct Clock {
    wall: AtomicU64,
    mono: AtomicU64,
    samples: AtomicU64,
}
impl AuthorityClock for Clock {
    fn now(&self) -> ClockSample {
        self.samples.fetch_add(1, Ordering::SeqCst);
        ClockSample {
            unix_ms: self.wall.load(Ordering::SeqCst),
            monotonic_ms: self.mono.load(Ordering::SeqCst),
        }
    }
}
impl Clock {
    fn advance(&self, ms: u64) {
        self.wall.fetch_add(ms, Ordering::SeqCst);
        self.mono.fetch_add(ms, Ordering::SeqCst);
    }
}
#[derive(Clone)]
struct BrokerSnapshot {
    owner: OwnerSession,
    epoch: u64,
    active: bool,
    checked_mono: u64,
    expires_mono: u64,
}
/// A bounded local fixture lookup, not an operational broker/channel or token.
struct Challenge {
    nonce: String,
    deadline_mono: u64,
    binding: LeaseBinding,
    owner: OwnerSession,
    epoch: u64,
    associated_proof_id: Option<String>,
}
struct Verifier {
    clock: Arc<Clock>,
    broker: Mutex<Option<BrokerSnapshot>>,
    seen: Mutex<BTreeMap<String, [u8; 32]>>,
    challenges: Mutex<BTreeMap<String, Challenge>>,
}
impl Verifier {
    // Test-only trusted native issuance, BEFORE broker query/validation starts.
    // Public fixture identifiers are not an operational nonce generator.
    fn challenge(&self, nonce: &str, owner: OwnerSession, binding: LeaseBinding, epoch: u64) {
        let deadline = self
            .clock
            .now()
            .monotonic_ms
            .checked_add(MAX_FRESH_MS)
            .unwrap();
        let mut ledger = self.challenges.lock().unwrap();
        assert!(ledger.len() < 1024 && !ledger.contains_key(nonce));
        ledger.insert(
            nonce.into(),
            Challenge {
                nonce: nonce.into(),
                deadline_mono: deadline,
                binding,
                owner,
                epoch,
                associated_proof_id: None,
            },
        );
    }
}
impl SessionVerifier for Verifier {
    fn verify_active(&self, p: &SessionProof, now: u64) -> Result<OwnerSession, AuthorityError> {
        let deny = AuthorityError::AuthenticationRequired;
        if p.evidence.len() > 4096 {
            return Err(deny);
        }
        let envelope: Envelope = serde_json::from_slice(&p.evidence).map_err(|_| deny)?;
        let c = envelope.payload;
        let strings = [
            &c.issuer,
            &c.audience,
            &c.owner,
            &c.owner_session,
            &c.guest,
            &c.incarnation,
            &c.media_session,
            &c.nonce,
            &c.proof_id,
        ];
        if strings
            .iter()
            .any(|s| s.is_empty() || s.len() > 128 || !s.is_ascii() || s.contains('\0'))
            || c.version != 1
            || c.issuer != "cua-auth-prototype-v1"
            || c.audience != "input"
        {
            return Err(deny);
        }
        if envelope.mac.len() != 64
            || !envelope
                .mac
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(deny);
        }
        let bytes: Vec<u8> = (0..64)
            .step_by(2)
            .map(|i| u8::from_str_radix(&envelope.mac[i..i + 2], 16).unwrap())
            .collect();
        let canon = canonical(&c);
        let mut mac = Hmac::<Sha256>::new_from_slice(&PUBLIC_KEY).unwrap();
        mac.update(DOMAIN);
        mac.update(&canon);
        mac.verify_slice(&bytes).map_err(|_| deny)?;
        if c.audience != p.audience
            || c.guest != p.binding.guest.canonical_guest
            || c.incarnation != p.binding.guest.incarnation
            || c.media_session != p.binding.media_session
            || c.geometry_generation != p.binding.geometry_generation
            || c.nonce != p.nonce
            || c.expires_unix_ms != p.expires_unix_ms
        {
            return Err(deny);
        }
        let t = self.clock.now();
        if c.authoritative_checked_unix_ms > c.issued_unix_ms
            || c.issued_unix_ms > now
            || now >= c.expires_unix_ms
            || t.unix_ms >= c.expires_unix_ms
            || c.expires_unix_ms
                .checked_sub(c.authoritative_checked_unix_ms)
                .is_none_or(|v| v == 0 || v > MAX_FRESH_MS)
        {
            return Err(deny);
        }
        let state = self.broker.lock().map_err(|_| deny)?.clone().ok_or(deny)?;
        if !state.active
            || t.monotonic_ms >= state.expires_mono
            || state.epoch != c.revocation_epoch
            || state.owner.owner != c.owner
            || state.owner.session != c.owner_session
            || t.monotonic_ms
                .checked_sub(state.checked_mono)
                .is_none_or(|v| v >= MAX_FRESH_MS)
        {
            return Err(deny);
        }
        let digest: [u8; 32] = Sha256::digest(&canon).into();
        let mut seen = self.seen.lock().map_err(|_| deny)?;
        if seen.len() >= 1024 && !seen.contains_key(&c.proof_id) {
            return Err(deny);
        }
        let mut challenges = self.challenges.lock().map_err(|_| deny)?;
        let challenge = challenges.get_mut(&c.nonce).ok_or(deny)?;
        if challenge.nonce != c.nonce
            || t.monotonic_ms >= challenge.deadline_mono
            || challenge.binding != p.binding
            || challenge.owner != state.owner
            || challenge.epoch != c.revocation_epoch
            || challenge
                .associated_proof_id
                .as_ref()
                .is_some_and(|id| id != &c.proof_id)
        {
            return Err(deny);
        }
        let prior = seen.entry(c.proof_id.clone()).or_insert(digest);
        if *prior != digest {
            return Err(deny);
        }
        // A contended local lock must not turn a delayed proof into a new
        // lease. Resample under the final fresh-state lock before acceptance.
        let current = self.broker.lock().map_err(|_| deny)?;
        let current = current.as_ref().ok_or(deny)?;
        let final_time = self.clock.now();
        if !current.active
            || current.epoch != c.revocation_epoch
            || current.owner != state.owner
            || final_time.monotonic_ms >= current.expires_mono
            || final_time
                .monotonic_ms
                .checked_sub(current.checked_mono)
                .is_none_or(|v| v >= MAX_FRESH_MS)
            || final_time.monotonic_ms >= challenge.deadline_mono
            || final_time.unix_ms >= c.expires_unix_ms
        {
            return Err(deny);
        }
        challenge.associated_proof_id.get_or_insert(c.proof_id);
        Ok(current.owner.clone())
    }
}
#[derive(Default)]
struct Native {
    held: AtomicBool,
    effects: AtomicU64,
    fail: AtomicBool,
    clock: Arc<Clock>,
    release_ms: AtomicU64,
    revoke_after_edge: Mutex<Option<Arc<Verifier>>>,
}
impl InteractiveInputLease for Native {
    fn dispatch(
        &self,
        _: &InteractiveInputBatch,
    ) -> Result<InteractiveInputOutcome, ProviderError> {
        panic!("unfenced fixture input")
    }
    fn dispatch_authorized(
        &self,
        b: &InteractiveInputBatch,
        p: &InputDispatchPermit,
    ) -> Result<InteractiveInputOutcome, ProviderError> {
        for e in &b.events {
            p.check_event().map_err(|_| {
                ProviderError::new(ProviderErrorCode::Unsupported, "synthetic denied")
            })?;
            self.effects.fetch_add(1, Ordering::SeqCst);
            if let Some(v) = self.revoke_after_edge.lock().unwrap().as_ref() {
                v.broker.lock().unwrap().as_mut().unwrap().active = false;
            }
            if let InteractiveInputEvent::Key { state, .. } = e {
                self.held
                    .store(matches!(state, InputKeyState::Down), Ordering::SeqCst);
            }
        }
        Ok(InteractiveInputOutcome {
            through_sequence: b.validate().unwrap(),
            event_count: b.events.len(),
            dispatch_micros: 0,
        })
    }
    fn release_all_checked(&self) -> Result<CheckedInputCleanup, ProviderError> {
        let latency = self.release_ms.load(Ordering::SeqCst);
        self.clock.advance(latency);
        if self.fail.load(Ordering::SeqCst) || latency > CLEANUP_BUDGET_MS {
            return Err(ProviderError::new(
                ProviderErrorCode::Unsupported,
                "synthetic release failed",
            ));
        }
        let held = self.held.swap(false, Ordering::SeqCst);
        Ok(CheckedInputCleanup {
            released_keys: usize::from(held),
            released_buttons: 0,
            drained: true,
            synchronized: true,
        })
    }
}
struct Registry(Arc<Native>);
impl RegisteredNativeSessions for Registry {
    fn lookup(&self, _: &LeaseBinding) -> Option<Arc<dyn InteractiveInputLease>> {
        Some(self.0.clone())
    }
}
struct Fixture {
    clock: Arc<Clock>,
    verifier: Arc<Verifier>,
    activity: Arc<InputActivity>,
    transport: Arc<NativeInputTransport>,
    native: Arc<Native>,
    claims: Claims,
    current: tokio::sync::Mutex<Claims>,
}
impl Fixture {
    async fn new() -> Self {
        let clock = Arc::new(Clock::default());
        clock
            .wall
            .store((PILOT_CUTOFF_UNIX_SECONDS - 60) * 1000, Ordering::SeqCst);
        let owner = OwnerSession {
            owner: "synthetic-owner".into(),
            session: "synthetic-broker-ref".into(),
        };
        let verifier = Arc::new(Verifier {
            clock: clock.clone(),
            broker: Mutex::new(Some(BrokerSnapshot {
                owner: owner.clone(),
                epoch: 1,
                active: true,
                checked_mono: 0,
                expires_mono: 30_000,
            })),
            seen: Mutex::new(BTreeMap::new()),
            challenges: Mutex::new(BTreeMap::new()),
        });
        let guest = GuestIdentity {
            canonical_guest: "guest".into(),
            incarnation: "boot".into(),
        };
        let authority =
            NativeInputAuthority::enabled(guest, "input".into(), verifier.clone(), clock.clone())
                .unwrap();
        let activity = InputActivity::with_authority(authority);
        let native = Arc::new(Native {
            clock: clock.clone(),
            ..Native::default()
        });
        activity
            .cleanup(|| native.release_all_checked())
            .await
            .unwrap();
        let issuer = NativeHmacReceiptIssuer::new(
            "synthetic-receipt".into(),
            TrustedReceiptKey::from_trusted_startup(PUBLIC_KEY.to_vec()).unwrap(),
        )
        .unwrap();
        let transport = Arc::new(NativeInputTransport::new(
            activity.clone(),
            Arc::new(Registry(native.clone())),
            Arc::new(issuer),
        ));
        let wall = clock.now().unix_ms;
        let claims = Claims {
            version: 1,
            issuer: "cua-auth-prototype-v1".into(),
            audience: "input".into(),
            owner: owner.owner,
            owner_session: owner.session,
            guest: "guest".into(),
            incarnation: "boot".into(),
            media_session: "media".into(),
            geometry_generation: 1,
            nonce: "nonce-1".into(),
            issued_unix_ms: wall,
            expires_unix_ms: wall + MAX_FRESH_MS,
            authoritative_checked_unix_ms: wall,
            revocation_epoch: 1,
            proof_id: "proof-1".into(),
        };
        verifier.challenge(
            &claims.nonce,
            OwnerSession {
                owner: claims.owner.clone(),
                session: claims.owner_session.clone(),
            },
            LeaseBinding {
                guest: GuestIdentity {
                    canonical_guest: claims.guest.clone(),
                    incarnation: claims.incarnation.clone(),
                },
                media_session: claims.media_session.clone(),
                geometry_generation: claims.geometry_generation,
            },
            claims.revocation_epoch,
        );
        Self {
            clock,
            verifier,
            activity,
            transport,
            native,
            current: tokio::sync::Mutex::new(claims.clone()),
            claims,
        }
    }
    fn proof(&self, c: &Claims) -> SessionProof {
        SessionProof {
            audience: c.audience.clone(),
            binding: self.binding(),
            nonce: c.nonce.clone(),
            expires_unix_ms: c.expires_unix_ms,
            evidence: signed(c),
        }
    }
    fn binding(&self) -> LeaseBinding {
        LeaseBinding {
            guest: GuestIdentity {
                canonical_guest: "guest".into(),
                incarnation: "boot".into(),
            },
            media_session: "media".into(),
            geometry_generation: 1,
        }
    }
    fn frameproof(&self, c: &Claims) -> Value {
        let p = self.proof(c);
        json!({"audience":p.audience,"guest":p.binding.guest.canonical_guest,"incarnation":p.binding.guest.incarnation,"media_session":p.binding.media_session,"geometry_generation":p.binding.geometry_generation,"nonce":p.nonce,"expires_unix_ms":p.expires_unix_ms,"evidence":p.evidence})
    }
    async fn take_and_hold(&self) {
        self.transport.handle_json(&serde_json::to_vec(&json!({"operation":"take","version":1,"proof":self.frameproof(&self.claims),"expected_generation":1,"op_id":"take"})).unwrap()).await.unwrap();
        self.transport.handle_json(&serde_json::to_vec(&json!({"operation":"input","version":1,"proof":self.frameproof(&self.claims),"handle":"native-1","generation":2,"op_id":"hold","batch":{"session_id":"media","first_sequence":1,"events":[{"kind":"key","key":"Enter","state":"down","modifiers":[],"repeat":false}]}})).unwrap()).await.unwrap();
        assert!(self.native.held.load(Ordering::SeqCst));
    }
    fn register_challenge(&self, c: &Claims) {
        self.verifier.challenge(
            &c.nonce,
            OwnerSession {
                owner: c.owner.clone(),
                session: c.owner_session.clone(),
            },
            self.binding(),
            c.revocation_epoch,
        );
    }
    async fn renew(&self, claims: Claims) {
        let mut current = self.current.lock().await;
        let verified = self
            .activity
            .authority()
            .verify_session(self.proof(&claims))
            .unwrap();
        self.activity.authority().renew(&verified, 2).unwrap();
        *current = claims;
    }
    /// Test-only scheduled poll. Real scheduler/channel remains unconfigured.
    async fn watchdog(&self) -> bool {
        // Renewal and expiry selection share one fixture lock. A delayed poll
        // reads current authenticated context, never an obsolete request proof.
        let current = self.current.lock().await;
        if self
            .verifier
            .verify_active(&self.proof(&current), self.clock.now().unix_ms)
            .is_ok()
        {
            return false;
        }
        let selector = TrustedSessionRevocation::from_trusted_auth_callback(
            OwnerSession {
                owner: current.owner.clone(),
                session: current.owner_session.clone(),
            },
            self.binding(),
            2,
        );
        self.transport
            .revoke_from_trusted_callback(selector, "synthetic-watchdog")
            .await
            .unwrap()
            .is_some_and(|r| {
                serde_json::to_value(&r).unwrap()["claims"]["available"] == json!(true)
                    && serde_json::to_value(&r).unwrap()["claims"]["outcome"] == json!("released")
            })
    }
}
#[tokio::test]
async fn signed_wire_per_step_revalidation_and_nonce_replay_are_distinct() {
    let f = Fixture::new().await;
    f.take_and_hold().await;
    let p = f.proof(&f.claims);
    for _ in 0..3 {
        f.verifier.verify_active(&p, f.clock.now().unix_ms).unwrap();
    }
    let s = f.activity.authority().verify_session(p).unwrap();
    assert_eq!(
        f.activity.authority().renew(&s, 2).unwrap_err(),
        AuthorityError::AuthenticationRequired
    );
}
#[tokio::test]
async fn dropped_logout_callback_and_broken_broker_release_within_synthetic_budget() {
    for missing in [true, false] {
        let f = Fixture::new().await;
        f.take_and_hold().await;
        if missing {
            *f.verifier.broker.lock().unwrap() = None;
        } else {
            let mut b = f.verifier.broker.lock().unwrap();
            b.as_mut().unwrap().active = false;
            b.as_mut().unwrap().epoch += 1;
        }
        f.clock.advance(250);
        assert!(f.watchdog().await);
        assert!(!f.native.held.load(Ordering::SeqCst));
        assert!(f.clock.now().monotonic_ms <= 5000);
        assert!(f.activity.announce("agent").check_admission().is_ok());
    }
}
#[tokio::test]
async fn dropped_all_callbacks_and_cached_positive_expire_without_sliding() {
    let f = Fixture::new().await;
    f.take_and_hold().await;
    for _ in 0..13 {
        f.clock.advance(250);
        assert!(!f.watchdog().await);
    }
    f.clock.advance(250);
    assert!(f.watchdog().await);
    assert!(!f.native.held.load(Ordering::SeqCst));
    assert!(f.clock.now().monotonic_ms <= 5000);
}
#[tokio::test]
async fn wall_clock_rollback_cannot_extend_first_proof_monotonic_deadline() {
    let f = Fixture::new().await;
    f.take_and_hold().await;
    f.clock.mono.store(MAX_FRESH_MS, Ordering::SeqCst);
    f.clock.wall.fetch_sub(1, Ordering::SeqCst);
    assert!(f.watchdog().await);
    assert!(!f.native.held.load(Ordering::SeqCst));
}
#[tokio::test]
async fn strict_tampering_scope_malformed_types_and_late_response_deny() {
    let f = Fixture::new().await;
    for field in [
        "owner",
        "owner_session",
        "guest",
        "incarnation",
        "media_session",
        "audience",
        "nonce",
        "proof_id",
    ] {
        let mut e: Value = serde_json::from_slice(&signed(&f.claims)).unwrap();
        e["payload"][field] = json!("changed");
        let mut p = f.proof(&f.claims);
        p.evidence = serde_json::to_vec(&e).unwrap();
        assert!(f.verifier.verify_active(&p, f.clock.now().unix_ms).is_err());
    }
    for value in [json!(true), json!(1.5)] {
        let mut e: Value = serde_json::from_slice(&signed(&f.claims)).unwrap();
        e["payload"]["geometry_generation"] = value;
        let mut p = f.proof(&f.claims);
        p.evidence = serde_json::to_vec(&e).unwrap();
        assert!(f.verifier.verify_active(&p, f.clock.now().unix_ms).is_err());
    }
    let mut c = f.claims.clone();
    c.issued_unix_ms += 3000;
    c.expires_unix_ms += 3000;
    assert!(f
        .verifier
        .verify_active(&f.proof(&c), c.issued_unix_ms)
        .is_err());
}
#[tokio::test]
async fn reused_proof_id_cannot_renew_or_change_authenticated_scope() {
    let f = Fixture::new().await;
    f.take_and_hold().await;
    f.clock.advance(500);
    let mut c = f.claims.clone();
    c.nonce = "fresh-nonce".into();
    c.issued_unix_ms += 500;
    c.authoritative_checked_unix_ms += 500;
    c.expires_unix_ms += 500;
    assert!(f
        .verifier
        .verify_active(&f.proof(&c), f.clock.now().unix_ms)
        .is_err());
    c.proof_id = "fresh-id".into();
    f.register_challenge(&c);
    let s = f.activity.authority().verify_session(f.proof(&c)).unwrap();
    f.activity.authority().renew(&s, 2).unwrap();
}
#[tokio::test]
async fn blocked_cleanup_never_reports_availability_and_cancel_retry_stays_scoped() {
    let f = Fixture::new().await;
    f.take_and_hold().await;
    let s = f
        .activity
        .authority()
        .verify_session(f.proof(&f.claims))
        .unwrap();
    let guard = f
        .activity
        .announce_verified("synthetic-owner", &s, 2)
        .acquire()
        .await
        .unwrap();
    *f.verifier.broker.lock().unwrap() = None;
    f.clock.advance(250);
    let t = f.transport.clone();
    let binding = f.binding();
    let owner = OwnerSession {
        owner: f.claims.owner.clone(),
        session: f.claims.owner_session.clone(),
    };
    let task = tokio::spawn(async move {
        t.revoke_from_trusted_callback(
            TrustedSessionRevocation::from_trusted_auth_callback(owner, binding, 2),
            "blocked-watchdog",
        )
        .await
    });
    tokio::task::yield_now().await;
    assert_eq!(f.activity.authority().generation().unwrap(), 3);
    assert!(!task.is_finished());
    assert!(f.native.held.load(Ordering::SeqCst));
    task.abort();
    assert!(matches!(task.await,Err(e) if e.is_cancelled()));
    drop(guard);
    assert!(f.watchdog().await);
    assert!(!f.native.held.load(Ordering::SeqCst));
}

#[tokio::test]
async fn delayed_positive_cannot_extend_native_challenge_deadline() {
    let f = Fixture::new().await;
    // Query started at monotonic zero. Cross-host wall values still fit their
    // signed range, but the delayed response arrived after the local deadline.
    f.clock.mono.store(4000, Ordering::SeqCst);
    f.clock.wall.fetch_add(3000, Ordering::SeqCst);
    f.verifier
        .broker
        .lock()
        .unwrap()
        .as_mut()
        .unwrap()
        .checked_mono = 4000;
    let mut c = f.claims.clone();
    c.issued_unix_ms += 3000;
    assert!(f
        .verifier
        .verify_active(&f.proof(&c), f.clock.now().unix_ms)
        .is_err());
    assert_eq!(f.native.effects.load(Ordering::SeqCst), 0);
}
#[tokio::test]
async fn broker_session_expiry_and_old_epoch_deny_without_live_idp_assumption() {
    for expiry in [true, false] {
        let f = Fixture::new().await;
        f.take_and_hold().await;
        if expiry {
            f.verifier
                .broker
                .lock()
                .unwrap()
                .as_mut()
                .unwrap()
                .expires_mono = 500;
        } else {
            f.verifier.broker.lock().unwrap().as_mut().unwrap().epoch = 2;
        }
        f.clock.advance(500);
        assert!(f.watchdog().await);
        assert!(!f.native.held.load(Ordering::SeqCst));
    }
}

#[tokio::test]
async fn responsive_release_fits_explicit_budget_and_slow_release_stays_unknown() {
    assert_eq!(MAX_FRESH_MS + WATCHDOG_MS + CLEANUP_BUDGET_MS, 5000);
    for latency in [CLEANUP_BUDGET_MS, CLEANUP_BUDGET_MS + 1] {
        let f = Fixture::new().await;
        f.take_and_hold().await;
        f.native.release_ms.store(latency, Ordering::SeqCst);
        f.clock.advance(MAX_FRESH_MS + WATCHDOG_MS);
        let available = f.watchdog().await;
        if latency <= CLEANUP_BUDGET_MS {
            assert!(available);
            assert!(!f.native.held.load(Ordering::SeqCst));
            assert!(f.clock.now().monotonic_ms <= 5000);
        } else {
            assert!(!available);
            assert!(f.native.held.load(Ordering::SeqCst));
            assert_eq!(
                f.activity.announce("agent").check_admission().unwrap_err(),
                AuthorityError::Unknown
            );
        }
    }
}
#[tokio::test]
async fn delayed_scheduler_does_not_extend_input_and_cannot_claim_five_second_cleanup() {
    let f = Fixture::new().await;
    f.take_and_hold().await;
    f.clock.mono.store(6000, Ordering::SeqCst);
    assert!(f
        .verifier
        .verify_active(&f.proof(&f.claims), f.clock.now().unix_ms)
        .is_err());
    assert!(f.native.held.load(Ordering::SeqCst));
    assert!(f.watchdog().await);
    assert!(f.clock.now().monotonic_ms > 5000);
}
#[tokio::test]
async fn logout_after_native_admission_allows_that_edge_but_denies_next_edge() {
    let f = Fixture::new().await;
    f.take_and_hold().await;
    *f.native.revoke_after_edge.lock().unwrap() = Some(f.verifier.clone());
    let frame = json!({"operation":"input","version":1,"proof":f.frameproof(&f.claims),"handle":"native-1","generation":2,"op_id":"logout-between","batch":{"session_id":"media","first_sequence":2,"events":[{"kind":"key","key":"Enter","state":"down","modifiers":[],"repeat":false},{"kind":"key","key":"Enter","state":"up","modifiers":[],"repeat":false}]}});
    let receipt = f
        .transport
        .handle_json(&serde_json::to_vec(&frame).unwrap())
        .await
        .unwrap();
    assert_eq!(
        serde_json::to_value(&receipt).unwrap()["claims"]["outcome"],
        json!("dispatch_unknown")
    );
    assert_eq!(f.native.effects.load(Ordering::SeqCst), 2);
    assert!(!f.native.held.load(Ordering::SeqCst));
}

#[tokio::test]
async fn actual_python_broker_vector_interoperates_and_late_challenge_or_tamper_denies() {
    let vector: Value =
        serde_json::from_str(include_str!("fixtures/synthetic-owner-proof-v1.json")).unwrap();
    assert_eq!(vector["test_only"], json!(true));
    assert_eq!(vector["native_challenge_budget_ms"], json!(MAX_FRESH_MS));
    let f = Fixture::new().await;
    let enrolled = OwnerSession {
        owner: "synthetic-owner".into(),
        session: "synthetic-vector-session-4".into(),
    };
    {
        let mut broker = f.verifier.broker.lock().unwrap();
        let broker = broker.as_mut().unwrap();
        broker.owner = enrolled.clone();
        broker.epoch = 0;
    }
    // Native nonce/enrollment exists BEFORE response and knows no proof_id.
    // The supplied fixture uses nonce-1; initial Fixture enrollment reserved it
    // for a different session. Remove only this fixture setup record and issue
    // the actual native nonce against the vector's enrolled session before read.
    f.verifier.challenges.lock().unwrap().remove("nonce-1");
    f.verifier.challenge("nonce-1", enrolled, f.binding(), 0);
    let c: Claims = serde_json::from_value(vector["envelope"]["payload"].clone()).unwrap();
    let outer = &vector["outer"];
    let p = SessionProof {
        audience: outer["audience"].as_str().unwrap().into(),
        binding: LeaseBinding {
            guest: GuestIdentity {
                canonical_guest: outer["guest"].as_str().unwrap().into(),
                incarnation: outer["incarnation"].as_str().unwrap().into(),
            },
            media_session: outer["media_session"].as_str().unwrap().into(),
            geometry_generation: outer["geometry_generation"].as_u64().unwrap(),
        },
        nonce: outer["nonce"].as_str().unwrap().into(),
        expires_unix_ms: outer["expires_unix_ms"].as_u64().unwrap(),
        evidence: outer["evidence"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| u8::try_from(v.as_u64().unwrap()).unwrap())
            .collect(),
    };
    // Use Python's bytes/MAC without re-signing or replacing its opaque session.
    assert_eq!(
        serde_json::from_slice::<Value>(&p.evidence).unwrap(),
        vector["envelope"]
    );
    let verified = f.verifier.verify_active(&p, f.clock.now().unix_ms).unwrap();
    assert_eq!(verified.session, "synthetic-vector-session-4");
    assert_eq!(
        f.verifier.challenges.lock().unwrap()["nonce-1"]
            .associated_proof_id
            .as_deref(),
        Some(c.proof_id.as_str())
    );
    f.activity.authority().verify_session(p.clone()).unwrap();
    let mut altered = vector["envelope"].clone();
    altered["payload"]["owner_session"] = json!("another-ref");
    let mut tampered = p.clone();
    tampered.evidence = serde_json::to_vec(&altered).unwrap();
    assert!(f
        .verifier
        .verify_active(&tampered, f.clock.now().unix_ms)
        .is_err());
    // Wall clock can lag while native challenge monotonic time still expires.
    f.clock.mono.store(MAX_FRESH_MS, Ordering::SeqCst);
    assert!(f.verifier.verify_active(&p, f.clock.now().unix_ms).is_err());
}
#[tokio::test]
async fn native_challenge_scope_and_unknown_wire_fields_are_not_broker_authority() {
    let f = Fixture::new().await;
    let mut c = f.claims.clone();
    c.media_session = "different-media".into();
    let mut p = f.proof(&c);
    p.binding.media_session = c.media_session.clone();
    // Valid fixture MAC and matching outer scope still fail native-issued scope.
    assert!(f.verifier.verify_active(&p, f.clock.now().unix_ms).is_err());
    let mut e: Value = serde_json::from_slice(&signed(&f.claims)).unwrap();
    e["payload"]["active"] = json!(true);
    p = f.proof(&f.claims);
    p.evidence = serde_json::to_vec(&e).unwrap();
    assert!(f.verifier.verify_active(&p, f.clock.now().unix_ms).is_err());
}

#[tokio::test]
async fn contended_verification_resamples_monotonic_deadline_before_accepting() {
    let f = Fixture::new().await;
    let proof = f.proof(&f.claims);
    let wall = f.clock.now().unix_ms;
    let broker = f.verifier.broker.lock().unwrap();
    let baseline = f.clock.samples.load(Ordering::SeqCst);
    let verifier = f.verifier.clone();
    let thread = std::thread::spawn(move || verifier.verify_active(&proof, wall));
    let until = std::time::Instant::now() + std::time::Duration::from_secs(1);
    while f.clock.samples.load(Ordering::SeqCst) == baseline {
        assert!(std::time::Instant::now() < until);
        std::thread::yield_now();
    }
    // The verifier is blocked after its initial sample; wall time stays fixed.
    f.clock.mono.store(MAX_FRESH_MS, Ordering::SeqCst);
    drop(broker);
    assert_eq!(
        thread.join().unwrap().unwrap_err(),
        AuthorityError::AuthenticationRequired
    );
}
#[tokio::test]
async fn stale_scheduled_watchdog_observes_renewal_then_revokes_new_deadline() {
    let f = Fixture::new().await;
    f.take_and_hold().await;
    let delayed_poll = f.watchdog();
    f.clock.advance(3000);
    f.verifier
        .broker
        .lock()
        .unwrap()
        .as_mut()
        .unwrap()
        .checked_mono = 3000;
    let mut fresh = f.claims.clone();
    fresh.nonce = "renewed-nonce".into();
    fresh.proof_id = "renewed-id".into();
    fresh.issued_unix_ms += 3000;
    fresh.authoritative_checked_unix_ms += 3000;
    fresh.expires_unix_ms += 3000;
    f.register_challenge(&fresh);
    f.renew(fresh.clone()).await;
    f.clock.advance(500); // Original challenge expired, renewal still valid.
    assert!(!delayed_poll.await);
    assert!(f.native.held.load(Ordering::SeqCst));
    let verified = f
        .activity
        .authority()
        .verify_session(f.proof(&fresh))
        .unwrap();
    let guard = f
        .activity
        .announce_verified("synthetic-owner", &verified, 2)
        .acquire()
        .await
        .unwrap();
    guard.check_event().unwrap();
    drop(guard);
    f.clock.advance(3000);
    assert!(f.watchdog().await);
    assert!(!f.native.held.load(Ordering::SeqCst));
    assert_eq!(f.clock.now().monotonic_ms, 6500);
}

#[tokio::test]
async fn one_native_nonce_associates_only_one_broker_response_id() {
    let f = Fixture::new().await;
    let p = f.proof(&f.claims);
    f.verifier.verify_active(&p, f.clock.now().unix_ms).unwrap();
    f.verifier.verify_active(&p, f.clock.now().unix_ms).unwrap();
    let mut second = f.claims.clone();
    second.proof_id = "second-broker-issued-id".into();
    assert!(f
        .verifier
        .verify_active(&f.proof(&second), f.clock.now().unix_ms)
        .is_err());
}
