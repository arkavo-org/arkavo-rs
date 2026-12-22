//! `POST /moderation/v1/assessment-records`: Creator registers an assessment
//! record. Checks, in order: the bearer (a person's session CWT), the body,
//! the record, the record's `sub`, whether this exact record is already stored
//! (a replay), its configuration, the attestation token, the platform's
//! `publish` decision, then the store. See
//! `docs/assessment-records.md`.

use super::ConfigAllowlist;
use super::attestation::{AttestError, RecordAttestation};
use super::record::{self, Record, RecordError};
use super::store::{
    AssessmentStore, Inserted, OwnerWrite, State as RecordState, StoreError, StoredRecord,
    Supersede,
};
use crate::modules::authzen::cwt_subject::subject_id_bind;
use crate::modules::license::LicenseError;
use crate::modules::license::pdp::PlatformPdp;
use crate::modules::license::person_token::PersonTokenVerifier;
use async_trait::async_trait;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, post};
use axum::{Json, Router};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use nanotdf::{error, info, warn};
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::sync::Arc;

pub const PATH: &str = "/moderation/v1/assessment-records";
/// The paid creator gate: the platform must permit `publish` on this value
/// for the bearer's account. Which audiences the recording may reach stays
/// with the node's own publish decision.
pub const CREATOR_GATE_FQN: &str = "https://patreon.arkavo.com/attr/arkavo-creator/value/publish";
const MAX_BODY_BYTES: usize = 64 * 1024;
/// How far ahead of the server clock a record's `createdAt` may be.
const MAX_CLOCK_AHEAD_SECS: i64 = 300;
/// Re-reads after the owner item or a record to supersede changed under us.
const SUPERSEDE_ATTEMPTS: usize = 3;

/// The platform's answer to "may this account publish under this audience".
#[async_trait]
pub trait PublishDecider: Send + Sync {
    /// `Ok` only on permit. `Forbidden` for a deny or refusal, `Unavailable`
    /// when no decision could be had.
    async fn may_publish(
        &self,
        token: &str,
        resource_id: &str,
        fqns: &[String],
        rid: &str,
    ) -> Result<(), LicenseError>;
}

#[async_trait]
impl PublishDecider for PlatformPdp {
    async fn may_publish(
        &self,
        token: &str,
        resource_id: &str,
        fqns: &[String],
        rid: &str,
    ) -> Result<(), LicenseError> {
        self.decide_action("publish", token, resource_id, fqns, rid)
            .await
    }
}

pub struct AssessmentState {
    pub people: PersonTokenVerifier,
    pub attestation: Arc<dyn RecordAttestation>,
    pub publish: Arc<dyn PublishDecider>,
    pub store: Arc<dyn AssessmentStore>,
    pub configs: ConfigAllowlist,
    /// UTC seconds; a parameter so tests can fix the time.
    pub clock: fn() -> i64,
}

pub fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

pub fn router(state: Arc<AssessmentState>) -> Router {
    Router::new()
        .route(PATH, post(submit))
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .with_state(state)
}

/// With the intake off the route answers 503, as moderation's unconfigured
/// routes do, so Creator keeps the record queued.
pub fn unconfigured_router() -> Router {
    Router::new().route(
        PATH,
        any(|| async {
            fail(
                StatusCode::SERVICE_UNAVAILABLE,
                "service_unavailable",
                "assessment intake not configured",
            )
        }),
    )
}

fn fail(status: StatusCode, code: &str, message: &str) -> Response {
    (status, Json(json!({"error": code, "message": message}))).into_response()
}

fn bad_request(message: &str) -> Response {
    fail(StatusCode::BAD_REQUEST, "invalid_request", message)
}

fn license_fail(e: LicenseError) -> Response {
    fail(e.status(), e.error_code(), e.reason())
}

fn store_fail(e: StoreError) -> Response {
    let StoreError::Unavailable(detail) = e;
    error!("assessment intake: store unavailable: {detail}");
    fail(
        StatusCode::SERVICE_UNAVAILABLE,
        "service_unavailable",
        "record store unavailable",
    )
}

fn receipt(status: StatusCode, r: &StoredRecord) -> Response {
    (
        status,
        Json(json!({
            "policyUuid": r.policy_uuid,
            "assessmentId": r.assessment_id,
            "state": r.state.as_str(),
        })),
    )
        .into_response()
}

/// An account's subject for comparison: no `arkavo:` prefix, and a
/// hyphenated UUID in lowercase, as the moderation module keys accounts.
fn account_key(sub: &str) -> String {
    let key = subject_id_bind(sub);
    if key.len() == 36 && uuid::Uuid::parse_str(key).is_ok() {
        key.to_ascii_lowercase()
    } else {
        key.to_string()
    }
}

fn same_account(a: &str, b: &str) -> bool {
    let (a, b) = (account_key(a), account_key(b));
    !a.is_empty() && a == b
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Submission {
    /// base64url (no padding) of the record's canonical bytes.
    record: String,
    /// The record attestation token.
    token: String,
}

pub async fn submit(
    State(st): State<Arc<AssessmentState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    st.submit(&headers, &body).await
}

impl AssessmentState {
    pub async fn submit(&self, headers: &HeaderMap, body: &[u8]) -> Response {
        // The router's `DefaultBodyLimit` bounds the body too; this keeps the
        // bound next to the parse, whatever transport delivered it.
        if body.len() > MAX_BODY_BYTES {
            return fail(
                StatusCode::PAYLOAD_TOO_LARGE,
                "payload_too_large",
                "body is over 64 KiB",
            );
        }
        let now = (self.clock)();
        let person = match self.people.verify(headers, now).await {
            Ok(p) => p,
            Err(e) => return license_fail(e),
        };
        let Ok(submission) = serde_json::from_slice::<Submission>(body) else {
            return bad_request("body must be {\"record\", \"token\"}");
        };
        let Ok(bytes) = URL_SAFE_NO_PAD.decode(submission.record.as_bytes()) else {
            return bad_request("record is not base64url");
        };
        let rec = match record::parse(&bytes) {
            Ok(r) => r,
            Err(RecordError::Invalid(m)) => return bad_request(m),
            Err(RecordError::SchemaUnsupported) => {
                return fail(
                    StatusCode::BAD_REQUEST,
                    "schema_unsupported",
                    "record schema is not supported",
                );
            }
            Err(RecordError::CategoriesInvalid(m)) => {
                return fail(StatusCode::BAD_REQUEST, "categories_invalid", m);
            }
        };
        // Old dates are left alone; a date ahead of the clock is refused.
        if rec.created_at > now.saturating_add(MAX_CLOCK_AHEAD_SECS) {
            return bad_request("createdAt is in the future");
        }
        if !same_account(&rec.sub, &person.sub) {
            return fail(
                StatusCode::FORBIDDEN,
                "forbidden",
                "record is for another account",
            );
        }
        // Creator retries when the reply to an accepted record was lost. The
        // identical record passed every check below when it was stored, so it
        // gets its receipt even if its configuration was retired, its token
        // expired or the account stopped publishing since. The digest covers
        // `sub`, compared with the bearer's above. Anything else goes on.
        let digest = record::record_digest(&bytes);
        match self.store.get(&rec.policy_uuid, &rec.assessment_id).await {
            Ok(Some(existing)) if existing.record_digest == URL_SAFE_NO_PAD.encode(digest) => {
                return receipt(StatusCode::OK, &existing);
            }
            Ok(_) => {}
            Err(e) => return store_fail(e),
        }
        if !self.configs.accepts(&rec.config_digest) {
            return fail(
                StatusCode::UNPROCESSABLE_ENTITY,
                "config_retired",
                "assessment configuration is not accepted; assess again",
            );
        }
        let attested = match self
            .attestation
            .verify(&submission.token, &digest, now)
            .await
        {
            Ok(a) => a,
            Err(AttestError::Invalid(m)) => {
                return fail(StatusCode::UNAUTHORIZED, "invalid_token", m);
            }
            Err(AttestError::Unavailable) => {
                return fail(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "service_unavailable",
                    "identity keys unavailable",
                );
            }
        };
        let token_refusal = if !same_account(&attested.sub, &rec.sub) {
            Some("token is for another account")
        } else if attested.app_env != "production" {
            Some("token is not from a production app")
        } else {
            None
        };
        if let Some(m) = token_refusal {
            return fail(StatusCode::UNAUTHORIZED, "invalid_token", m);
        }
        let rid = uuid::Uuid::new_v4().to_string();
        match self
            .publish
            .may_publish(
                &person.token,
                &rec.policy_uuid,
                &[CREATOR_GATE_FQN.to_string()],
                &rid,
            )
            .await
        {
            Ok(()) => {}
            Err(LicenseError::Unavailable(m)) => {
                warn!("assessment intake: publish decision unavailable ({m}), rid={rid}");
                return fail(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "service_unavailable",
                    "platform decision unavailable",
                );
            }
            Err(_) => {
                return fail(
                    StatusCode::FORBIDDEN,
                    "not_publisher",
                    "this account may not publish",
                );
            }
        }
        self.store(&rec, &bytes, now).await
    }

    async fn store(&self, rec: &Record, bytes: &[u8], now: i64) -> Response {
        let stored = StoredRecord {
            policy_uuid: rec.policy_uuid.clone(),
            assessment_id: rec.assessment_id.clone(),
            record_digest: URL_SAFE_NO_PAD.encode(Sha256::digest(bytes)),
            policy_digest: rec.policy_digest.clone(),
            sub: rec.sub.clone(),
            categories: rec.categories_json(),
            config_digest: rec.config_digest.clone(),
            supersedes: rec.supersedes.clone(),
            key_id: rec.key_id.clone(),
            created_at: rec.created_at,
            accepted_at: now,
            coverage: rec.coverage.clone(),
            declined_uncertain: rec.declined_uncertain.clone(),
            creator_policy: rec.creator_policy,
            state: RecordState::Active,
        };
        for _ in 0..SUPERSEDE_ATTEMPTS {
            // A replay is answered from what is stored, before `supersedes` is
            // looked at again: the record it superseded has moved on since.
            match self
                .store
                .get(&stored.policy_uuid, &stored.assessment_id)
                .await
            {
                Ok(Some(existing)) => return replay(&stored, &existing),
                Ok(None) => {}
                Err(e) => return store_fail(e),
            }
            // A policy uuid's records belong to the account that filed the
            // first one, recorded in the owner item by that filing's
            // transaction. Every insert claims or checks it in its own
            // transaction, so a concurrent first filing cannot slip past.
            let owner = match self.store.owner_of(&stored.policy_uuid).await {
                Ok(Some(owner)) if !same_account(&owner, &stored.sub) => return other_owner(),
                Ok(owner) => owner,
                Err(e) => return store_fail(e),
            };
            let owner_write = match &owner {
                None => OwnerWrite::Claim,
                Some(stored_form) => OwnerWrite::Expect(stored_form),
            };
            let prior = match &stored.supersedes {
                None => None,
                Some(id) => match self.store.get(&stored.policy_uuid, id).await {
                    Ok(Some(p)) => Some(p),
                    Ok(None) => {
                        return bad_request("supersedes names no record of this policy");
                    }
                    Err(e) => return store_fail(e),
                },
            };
            // Implied by the owner check, and checked again here: only the
            // caller's own record is superseded.
            if let Some(p) = &prior
                && !same_account(&p.sub, &stored.sub)
            {
                return other_owner();
            }
            // Only an active record moves to superseded; one already superseded
            // or retired stays as it is. The write is conditioned on the sub
            // just checked, as stored.
            let supersede = prior
                .as_ref()
                .filter(|p| p.state.can_move_to(RecordState::Superseded))
                .map(|p| Supersede {
                    assessment_id: &p.assessment_id,
                    owner: &p.sub,
                });
            match self.store.insert(&stored, owner_write, supersede).await {
                Ok(Inserted::Created) => {
                    info!(
                        "assessment intake: record accepted{}",
                        if supersede.is_some() {
                            ", one superseded"
                        } else {
                            ""
                        }
                    );
                    return receipt(StatusCode::CREATED, &stored);
                }
                Ok(Inserted::Existing(existing)) => return replay(&stored, &existing),
                // Another filing recorded the owner first: read it again, and
                // refuse unless it is the caller.
                Ok(Inserted::PriorChanged | Inserted::OwnerChanged) => continue,
                Err(e) => return store_fail(e),
            }
        }
        store_fail(StoreError::Unavailable(
            "owner or superseded record kept changing".into(),
        ))
    }
}

/// The policy uuid's records belong to another account.
fn other_owner() -> Response {
    fail(
        StatusCode::FORBIDDEN,
        "forbidden",
        "policy belongs to another account",
    )
}

/// Same key: identical bytes are the same registration (200, the stored
/// receipt); anything else is a conflict.
fn replay(new: &StoredRecord, existing: &StoredRecord) -> Response {
    if existing.record_digest == new.record_digest {
        receipt(StatusCode::OK, existing)
    } else {
        fail(
            StatusCode::CONFLICT,
            "conflict",
            "another record is registered under this assessmentId",
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::modules::assessment::attestation::test_support::{
        AUD, ISS, KID, NOW, device_map, mint_typed, record_claims,
    };
    use crate::modules::assessment::attestation::{
        Attested, IdentityRecordToken, RECORD_TOKEN_CONTENT_TYPE,
    };
    use crate::modules::assessment::record::test_support::*;
    use crate::modules::assessment::store::memory::MemoryAssessmentStore;
    use crate::modules::authzen::cose_keys::CoseKeyCache;
    use crate::modules::authzen::cwt_verify::test_support::{keypair, mint_map};
    use axum::body::Body;
    use axum::http::Request;
    use ciborium::value::Value as Cbor;
    use serde_json::Value;
    use std::sync::Mutex;
    use tower::ServiceExt;

    const PLATFORM: &str = "https://platform.arkavo.net";

    /// Records each call; answers with the configured outcome.
    struct FakePdp {
        outcome: Mutex<Result<(), LicenseError>>,
        calls: Mutex<Vec<(String, String, Vec<String>)>>,
    }

    #[async_trait]
    impl PublishDecider for FakePdp {
        async fn may_publish(
            &self,
            token: &str,
            resource_id: &str,
            fqns: &[String],
            _rid: &str,
        ) -> Result<(), LicenseError> {
            self.calls
                .lock()
                .unwrap()
                .push((token.into(), resource_id.into(), fqns.to_vec()));
            self.outcome.lock().unwrap().clone()
        }
    }

    /// Answers `PriorChanged` to the first `n` superseding inserts.
    struct Racing {
        inner: Arc<dyn AssessmentStore>,
        n: Mutex<usize>,
    }

    #[async_trait]
    impl AssessmentStore for Racing {
        async fn get(&self, p: &str, a: &str) -> Result<Option<StoredRecord>, StoreError> {
            self.inner.get(p, a).await
        }
        async fn owner_of(&self, p: &str) -> Result<Option<String>, StoreError> {
            self.inner.owner_of(p).await
        }
        async fn insert(
            &self,
            r: &StoredRecord,
            owner: OwnerWrite<'_>,
            supersede: Option<Supersede<'_>>,
        ) -> Result<Inserted, StoreError> {
            {
                let mut n = self.n.lock().unwrap();
                if supersede.is_some() && *n > 0 {
                    *n -= 1;
                    return Ok(Inserted::PriorChanged);
                }
            }
            self.inner.insert(r, owner, supersede).await
        }
    }

    struct KeysDown;

    #[async_trait]
    impl RecordAttestation for KeysDown {
        async fn verify(&self, _: &str, _: &[u8; 32], _: i64) -> Result<Attested, AttestError> {
            Err(AttestError::Unavailable)
        }
    }

    struct Harness {
        st: Arc<AssessmentState>,
        sk: p256::ecdsa::SigningKey,
        pdp: Arc<FakePdp>,
        store: Arc<MemoryAssessmentStore>,
    }

    fn harness() -> Harness {
        harness_with(|a| a, |m| m)
    }

    /// `harness` with the attestation verifier and the store the state uses
    /// replaced (the memory store stays reachable through `Harness::store`).
    fn harness_with(
        attestation: impl FnOnce(Arc<dyn RecordAttestation>) -> Arc<dyn RecordAttestation>,
        wrap_store: impl FnOnce(Arc<dyn AssessmentStore>) -> Arc<dyn AssessmentStore>,
    ) -> Harness {
        let (sk, vk) = keypair();
        let keys = || CoseKeyCache::with_static_keys(vec![(KID.to_vec(), vk)]);
        let pdp = Arc::new(FakePdp {
            outcome: Mutex::new(Ok(())),
            calls: Mutex::new(vec![]),
        });
        let store = Arc::new(MemoryAssessmentStore::default());
        let configs = ConfigAllowlist::parse(&format!(
            "{CONFIG_DIGEST} accepted\n{POLICY_DIGEST} retired\n"
        ))
        .unwrap();
        let identity: Arc<dyn RecordAttestation> = Arc::new(IdentityRecordToken {
            keys: keys(),
            issuer: ISS.into(),
            audience: AUD.into(),
        });
        let st = Arc::new(AssessmentState {
            people: PersonTokenVerifier::new(keys(), ISS.into(), PLATFORM.into()),
            attestation: attestation(identity),
            publish: pdp.clone(),
            store: wrap_store(store.clone()),
            configs,
            clock: || NOW,
        });
        Harness { st, sk, pdp, store }
    }

    /// A passkey session token, as in `person_token`'s tests.
    fn session(h: &Harness, sub: &str) -> String {
        mint_map(
            &h.sk,
            KID,
            vec![
                (Cbor::Integer(1.into()), Cbor::Text(ISS.into())),
                (Cbor::Integer(2.into()), Cbor::Text(sub.into())),
                (
                    Cbor::Integer(3.into()),
                    Cbor::Array(vec![
                        Cbor::Text("arkavo".into()),
                        Cbor::Text(PLATFORM.into()),
                    ]),
                ),
                (Cbor::Integer(4.into()), Cbor::Integer((NOW + 3600).into())),
                (Cbor::Integer(6.into()), Cbor::Integer(NOW.into())),
                (Cbor::Integer(7.into()), Cbor::Bytes(vec![7u8; 16])),
            ],
        )
    }

    fn record_token_for(h: &Harness, digest: [u8; 32]) -> String {
        mint_typed(
            &h.sk,
            Some(RECORD_TOKEN_CONTENT_TYPE),
            record_claims(SUB, &digest, vec![]),
        )
    }

    fn record_token(h: &Harness, bytes: &[u8], extra: Vec<(Cbor, Cbor)>) -> String {
        mint_typed(
            &h.sk,
            Some(RECORD_TOKEN_CONTENT_TYPE),
            record_claims(SUB, &record::record_digest(bytes), extra),
        )
    }

    fn with(f: impl FnOnce(&mut serde_json::Map<String, Value>)) -> Vec<u8> {
        let mut v = record_value();
        f(v.as_object_mut().unwrap());
        canonical(&v)
    }

    fn headers(bearer: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert("authorization", format!("Bearer {bearer}").parse().unwrap());
        h
    }

    async fn post(h: &Harness, bearer: &str, body: Vec<u8>) -> (StatusCode, Value) {
        let res = h.st.submit(&headers(bearer), &body).await;
        let status = res.status();
        let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    fn body(record: &[u8], token: &str) -> Vec<u8> {
        serde_json::to_vec(&json!({"record": URL_SAFE_NO_PAD.encode(record), "token": token}))
            .unwrap()
    }

    /// Submits `record` signed in as SUB with a matching record token.
    async fn register(h: &Harness, record: &[u8]) -> (StatusCode, Value) {
        let t = record_token(h, record, vec![]);
        post(h, &session(h, SUB), body(record, &t)).await
    }

    #[tokio::test]
    async fn a_record_is_accepted_once_and_a_replay_gets_its_receipt() {
        let h = harness();
        let rec = canonical(&record_value());
        let (status, v) = register(&h, &rec).await;
        assert_eq!(status, StatusCode::CREATED, "{v}");
        assert_eq!(
            v,
            json!({"policyUuid": POLICY_UUID, "assessmentId": ASSESSMENT_ID, "state": "active"})
        );
        let stored = h
            .store
            .records
            .lock()
            .unwrap()
            .get(&(POLICY_UUID.to_string(), ASSESSMENT_ID.to_string()))
            .cloned()
            .unwrap();
        assert_eq!(stored.sub, SUB);
        assert_eq!(stored.accepted_at, NOW);
        assert_eq!(stored.creator_policy, 1);
        assert_eq!(stored.declined_uncertain, vec!["violence".to_string()]);
        assert_eq!(stored.state, RecordState::Active);
        // The platform was asked about the creator's own token and the gate.
        let calls = h.pdp.calls.lock().unwrap().clone();
        assert_eq!(
            calls,
            vec![(
                session(&h, SUB),
                POLICY_UUID.to_string(),
                vec![CREATOR_GATE_FQN.to_string()]
            )]
        );
        let (status, again) = register(&h, &rec).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(again, v);
    }

    #[tokio::test]
    async fn different_bytes_under_the_same_key_conflict() {
        let h = harness();
        register(&h, &canonical(&record_value())).await;
        let other = with(|m| {
            m.insert("createdAt".into(), json!(1_792_713_601));
        });
        let (status, v) = register(&h, &other).await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(v["error"], "conflict");
    }

    #[tokio::test]
    async fn a_new_record_supersedes_the_active_one_of_its_policy() {
        const NEXT: &str = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
        let h = harness();
        register(&h, &canonical(&record_value())).await;
        let next = with(|m| {
            m.insert("assessmentId".into(), json!(NEXT));
            m.insert("supersedes".into(), json!(ASSESSMENT_ID));
        });
        let (status, v) = register(&h, &next).await;
        assert_eq!(status, StatusCode::CREATED, "{v}");
        let state = |id: &str| {
            h.store
                .records
                .lock()
                .unwrap()
                .get(&(POLICY_UUID.to_string(), id.to_string()))
                .map(|r| r.state)
        };
        assert_eq!(state(ASSESSMENT_ID), Some(RecordState::Superseded));
        assert_eq!(state(NEXT), Some(RecordState::Active));
        // Replaying the superseding record is still a 200.
        let (status, _) = register(&h, &next).await;
        assert_eq!(status, StatusCode::OK);
        // A later record superseding the already-superseded one leaves it
        // superseded (states never move back) and is stored active.
        let third = with(|m| {
            m.insert(
                "assessmentId".into(),
                json!("bbbbbbbb-bbbb-4ccc-8ddd-eeeeeeeeeeee"),
            );
            m.insert("supersedes".into(), json!(ASSESSMENT_ID));
        });
        assert_eq!(register(&h, &third).await.0, StatusCode::CREATED);
        assert_eq!(state(ASSESSMENT_ID), Some(RecordState::Superseded));
        // A retired record is never superseded back.
        h.store
            .records
            .lock()
            .unwrap()
            .get_mut(&(POLICY_UUID.to_string(), NEXT.to_string()))
            .unwrap()
            .state = RecordState::Retired;
        let fourth = with(|m| {
            m.insert(
                "assessmentId".into(),
                json!("cccccccc-bbbb-4ccc-8ddd-eeeeeeeeeeee"),
            );
            m.insert("supersedes".into(), json!(NEXT));
        });
        assert_eq!(register(&h, &fourth).await.0, StatusCode::CREATED);
        assert_eq!(state(NEXT), Some(RecordState::Retired));
    }

    #[tokio::test]
    async fn superseding_another_policys_record_or_none_is_refused() {
        let h = harness();
        let other_policy = "11111111-2222-4333-8444-555555555555";
        let first = with(|m| {
            m.insert("policyUuid".into(), json!(other_policy));
        });
        assert_eq!(register(&h, &first).await.0, StatusCode::CREATED);
        // Names the other policy's record: not a record of this policy.
        let next = with(|m| {
            m.insert(
                "assessmentId".into(),
                json!("aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"),
            );
            m.insert("supersedes".into(), json!(ASSESSMENT_ID));
        });
        let (status, v) = register(&h, &next).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(v["error"], "invalid_request");
        // The other policy's record is untouched.
        assert_eq!(
            h.store
                .records
                .lock()
                .unwrap()
                .get(&(other_policy.to_string(), ASSESSMENT_ID.to_string()))
                .unwrap()
                .state,
            RecordState::Active
        );
    }

    #[tokio::test]
    async fn record_errors_have_their_codes() {
        let h = harness();
        let cases: Vec<(Vec<u8>, &str)> = vec![
            (
                with(|m| {
                    m.insert("schema".into(), json!("arkavo.creator.assessment-record/2"));
                }),
                "schema_unsupported",
            ),
            (
                with(|m| {
                    m.insert("nonce".into(), json!("n"));
                }),
                "invalid_request",
            ),
            (
                with(|m| {
                    m.insert(
                        "categories".into(),
                        json!([{"basis": "machine", "name": "hate"}]),
                    );
                }),
                "categories_invalid",
            ),
            (
                with(|m| {
                    m.insert(
                        "categories".into(),
                        json!([{"basis": "machine", "name": "nudity"},
                               {"basis": "both", "name": "nudity"}]),
                    );
                }),
                "categories_invalid",
            ),
            (
                format!(
                    "{} ",
                    String::from_utf8(canonical(&record_value())).unwrap()
                )
                .into_bytes(),
                "invalid_request",
            ),
        ];
        for (rec, code) in cases {
            let (status, v) = register(&h, &rec).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{code} {v}");
            assert_eq!(v["error"], code);
        }
        // Bodies that are not the submission shape.
        let session = session(&h, SUB);
        for b in [
            b"not json".to_vec(),
            serde_json::to_vec(&json!({"record": "x"})).unwrap(),
            serde_json::to_vec(&json!({"record": "x", "token": "t", "assertion": "a"})).unwrap(),
            serde_json::to_vec(&json!({"record": "not base64url!", "token": "t"})).unwrap(),
            // Standard base64 with padding is not base64url.
            serde_json::to_vec(&json!({"record": padded_record(), "token": "t"})).unwrap(),
        ] {
            let (status, v) = post(&h, &session, b).await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
            assert_eq!(v["error"], "invalid_request");
        }
        assert!(h.store.records.lock().unwrap().is_empty());
    }

    /// A record whose standard base64 ends in padding.
    fn padded_record() -> String {
        ["k", "kk", "kkk"]
            .iter()
            .map(|k| {
                base64::engine::general_purpose::STANDARD.encode(with(|m| {
                    m.insert("keyId".into(), json!(k));
                }))
            })
            .find(|b| b.ends_with('='))
            .unwrap()
    }

    #[tokio::test]
    async fn the_bearer_must_be_a_person_and_the_records_author() {
        let h = harness();
        let rec = canonical(&record_value());
        let t = record_token(&h, &rec, vec![]);
        let (status, _) = post(&h, "garbage", body(&rec, &t)).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        let res = h.st.submit(&HeaderMap::new(), &body(&rec, &t)).await;
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
        // A record token is not a session token.
        let (status, _) = post(&h, &t, body(&rec, &t)).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        // Another account's record.
        let (status, v) = post(
            &h,
            &session(&h, "arkavo:11111111-2222-4333-8444-555555555555"),
            body(&rec, &t),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(v["error"], "forbidden");
        // The `arkavo:` prefix and UUID case do not matter.
        let (status, _) = post(
            &h,
            &session(&h, &format!("arkavo:{}", SUB.to_uppercase())),
            body(&rec, &t),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);
    }

    #[tokio::test]
    async fn unknown_or_retired_configurations_are_422() {
        let h = harness();
        for digest in [POLICY_DIGEST, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"] {
            let rec = with(|m| {
                m.insert("configDigest".into(), json!(digest));
            });
            let (status, v) = register(&h, &rec).await;
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{digest}");
            assert_eq!(v["error"], "config_retired");
        }
    }

    /// `h` after an operator retired the test configuration and restarted.
    fn retire_config(h: Harness) -> Harness {
        let old = Arc::try_unwrap(h.st).ok().unwrap();
        let st = Arc::new(AssessmentState {
            configs: ConfigAllowlist::parse(&format!("{CONFIG_DIGEST} retired\n")).unwrap(),
            ..old
        });
        Harness { st, ..h }
    }

    #[tokio::test]
    async fn a_stored_record_replays_after_its_configuration_is_retired() {
        let h = harness();
        let rec = canonical(&record_value());
        let (status, first) = register(&h, &rec).await;
        assert_eq!(status, StatusCode::CREATED);
        let h = retire_config(h);
        let (status, again) = register(&h, &rec).await;
        assert_eq!(status, StatusCode::OK, "{again}");
        assert_eq!(again, first);
        // Other bytes under the stored key are not a replay.
        let other = with(|m| {
            m.insert("createdAt".into(), json!(1_792_713_601));
        });
        let (status, v) = register(&h, &other).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(v["error"], "config_retired");
        // Nor does another account's session get the receipt.
        let t = record_token(&h, &rec, vec![]);
        let (status, _) = post(&h, &session(&h, OTHER), body(&rec, &t)).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn a_stored_record_replays_after_the_account_stops_publishing() {
        let h = harness();
        let rec = canonical(&record_value());
        assert_eq!(register(&h, &rec).await.0, StatusCode::CREATED);
        *h.pdp.outcome.lock().unwrap() = Err(LicenseError::Forbidden("platform denied"));
        // The record token has expired too: the stored record was attested.
        let (status, v) = post(&h, &session(&h, SUB), body(&rec, "expired")).await;
        assert_eq!(status, StatusCode::OK, "{v}");
        assert_eq!(h.pdp.calls.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn the_token_must_attest_this_record() {
        let h = harness();
        let rec = canonical(&record_value());
        let session = session(&h, SUB);
        let other_rec = with(|m| {
            m.insert("createdAt".into(), json!(1_792_713_601));
        });
        let tokens = vec![
            // for other bytes
            record_token(&h, &other_rec, vec![]),
            // another account
            record_token(
                &h,
                &rec,
                vec![(
                    Cbor::Integer(2.into()),
                    Cbor::Text("11111111-2222-4333-8444-555555555555".into()),
                )],
            ),
            // a domain-prefixed digest (the old contract)
            record_token_for(&h, {
                let mut input = b"arkavo.assessment-record.v1".to_vec();
                input.push(0);
                input.extend_from_slice(&rec);
                Sha256::digest(&input).into()
            }),
            // a development build
            record_token(
                &h,
                &rec,
                vec![(
                    Cbor::Text("arkavo_device".into()),
                    device_map("development"),
                )],
            ),
            // untyped: a session token's shape
            mint_typed(
                &h.sk,
                None,
                record_claims(SUB, &record::record_digest(&rec), vec![]),
            ),
            // the bearer itself
            session.clone(),
        ];
        for t in tokens {
            let (status, v) = post(&h, &session, body(&rec, &t)).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED);
            assert_eq!(v["error"], "invalid_token");
        }
        assert!(h.pdp.calls.lock().unwrap().is_empty());
        assert!(h.store.records.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn the_platform_decides_who_publishes() {
        let rec = canonical(&record_value());
        for (outcome, want, code) in [
            (
                Err(LicenseError::Forbidden("platform denied")),
                StatusCode::FORBIDDEN,
                "not_publisher",
            ),
            (
                Err(LicenseError::Forbidden(
                    "platform refused the decision request",
                )),
                StatusCode::FORBIDDEN,
                "not_publisher",
            ),
            (
                Err(LicenseError::Unavailable("platform unreachable")),
                StatusCode::SERVICE_UNAVAILABLE,
                "service_unavailable",
            ),
        ] {
            let h = harness();
            *h.pdp.outcome.lock().unwrap() = outcome;
            let (status, v) = register(&h, &rec).await;
            assert_eq!(status, want);
            assert_eq!(v["error"], code);
            assert!(h.store.records.lock().unwrap().is_empty());
        }
    }

    async fn supersede_with_races(races: usize) -> (StatusCode, Harness) {
        let h = harness_with(
            |a| a,
            |m| {
                Arc::new(Racing {
                    inner: m,
                    n: Mutex::new(races),
                })
            },
        );
        register(&h, &canonical(&record_value())).await;
        let next = with(|m| {
            m.insert(
                "assessmentId".into(),
                json!("aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"),
            );
            m.insert("supersedes".into(), json!(ASSESSMENT_ID));
        });
        (register(&h, &next).await.0, h)
    }

    #[tokio::test]
    async fn a_raced_supersede_is_retried_then_gives_up() {
        let (status, h) = supersede_with_races(SUPERSEDE_ATTEMPTS - 1).await;
        assert_eq!(status, StatusCode::CREATED);
        assert_eq!(h.store.records.lock().unwrap().len(), 2);
        let (status, h) = supersede_with_races(SUPERSEDE_ATTEMPTS).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(h.store.records.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn unavailable_identity_keys_are_503() {
        let h = harness_with(|_| Arc::new(KeysDown), |m| m);
        let (status, v) = register(&h, &canonical(&record_value())).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(v["error"], "service_unavailable");
        assert!(h.pdp.calls.lock().unwrap().is_empty());
    }

    const OTHER: &str = "11111111-2222-4333-8444-555555555555";

    /// Submits `record` signed in as `sub`, with a record token for `sub`.
    async fn register_as(h: &Harness, sub: &str, record: &[u8]) -> (StatusCode, Value) {
        let t = record_token(
            h,
            record,
            vec![(Cbor::Integer(2.into()), Cbor::Text(sub.into()))],
        );
        post(h, &session(h, sub), body(record, &t)).await
    }

    fn state_of(h: &Harness, id: &str) -> Option<RecordState> {
        h.store
            .records
            .lock()
            .unwrap()
            .get(&(POLICY_UUID.to_string(), id.to_string()))
            .map(|r| r.state)
    }

    #[tokio::test]
    async fn a_policys_records_belong_to_the_account_that_filed_the_first() {
        let h = harness();
        assert_eq!(
            register(&h, &canonical(&record_value())).await.0,
            StatusCode::CREATED
        );
        // Another account, a new record under the same policy uuid.
        let other = with(|m| {
            m.insert("sub".into(), json!(OTHER));
            m.insert(
                "assessmentId".into(),
                json!("aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"),
            );
        });
        let (status, v) = register_as(&h, OTHER, &other).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(
            v,
            json!({"error": "forbidden", "message": "policy belongs to another account"})
        );
        // The same, naming the first record in `supersedes`: refused, and
        // the first record stays active.
        let superseding = with(|m| {
            m.insert("sub".into(), json!(OTHER));
            m.insert(
                "assessmentId".into(),
                json!("bbbbbbbb-bbbb-4ccc-8ddd-eeeeeeeeeeee"),
            );
            m.insert("supersedes".into(), json!(ASSESSMENT_ID));
        });
        let (status, v) = register_as(&h, OTHER, &superseding).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(v["message"], "policy belongs to another account");
        assert_eq!(state_of(&h, ASSESSMENT_ID), Some(RecordState::Active));
        assert_eq!(h.store.records.lock().unwrap().len(), 1);
        // The first account still files under its policy.
        let own = with(|m| {
            m.insert(
                "assessmentId".into(),
                json!("cccccccc-bbbb-4ccc-8ddd-eeeeeeeeeeee"),
            );
            m.insert("supersedes".into(), json!(ASSESSMENT_ID));
        });
        assert_eq!(register(&h, &own).await.0, StatusCode::CREATED);
        assert_eq!(state_of(&h, ASSESSMENT_ID), Some(RecordState::Superseded));
    }

    /// The supersede check holds on its own, even where the stored owner
    /// (the lowest assessmentId) is the caller.
    #[tokio::test]
    async fn only_the_callers_own_record_is_superseded() {
        let h = harness();
        let seed = |id: &str, sub: &str| {
            let mut r = h
                .store
                .records
                .lock()
                .unwrap()
                .values()
                .next()
                .cloned()
                .unwrap();
            r.assessment_id = id.into();
            r.sub = sub.into();
            r.record_digest = format!("seeded-{id}");
            h.store
                .records
                .lock()
                .unwrap()
                .insert((POLICY_UUID.to_string(), id.to_string()), r);
        };
        // One real record, then a lower-id one of the caller and a record of
        // another account in the same policy, placed directly in the store.
        register(&h, &canonical(&record_value())).await;
        let mine = "00000000-0000-4000-8000-000000000000";
        let theirs = "ffffffff-ffff-4fff-8fff-ffffffffffff";
        seed(mine, SUB);
        seed(theirs, OTHER);
        let rec = with(|m| {
            m.insert(
                "assessmentId".into(),
                json!("aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"),
            );
            m.insert("supersedes".into(), json!(theirs));
        });
        let (status, v) = register(&h, &rec).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(v["message"], "policy belongs to another account");
        assert_eq!(state_of(&h, theirs), Some(RecordState::Active));
        // Superseding the caller's own record still works.
        let rec = with(|m| {
            m.insert(
                "assessmentId".into(),
                json!("aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"),
            );
            m.insert("supersedes".into(), json!(mine));
        });
        assert_eq!(register(&h, &rec).await.0, StatusCode::CREATED);
        assert_eq!(state_of(&h, mine), Some(RecordState::Superseded));
    }

    /// Holds the first two `owner_of` reads at a barrier, so two filings both
    /// see "no owner" before either writes.
    struct Gate {
        inner: Arc<dyn AssessmentStore>,
        barrier: tokio::sync::Barrier,
        reads: std::sync::atomic::AtomicUsize,
    }

    #[async_trait]
    impl AssessmentStore for Gate {
        async fn get(&self, p: &str, a: &str) -> Result<Option<StoredRecord>, StoreError> {
            self.inner.get(p, a).await
        }
        async fn owner_of(&self, p: &str) -> Result<Option<String>, StoreError> {
            let owner = self.inner.owner_of(p).await;
            if self.reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst) < 2 {
                self.barrier.wait().await;
            }
            owner
        }
        async fn insert(
            &self,
            r: &StoredRecord,
            owner: OwnerWrite<'_>,
            supersede: Option<Supersede<'_>>,
        ) -> Result<Inserted, StoreError> {
            self.inner.insert(r, owner, supersede).await
        }
    }

    fn gated() -> Harness {
        harness_with(
            |a| a,
            |m| {
                Arc::new(Gate {
                    inner: m,
                    barrier: tokio::sync::Barrier::new(2),
                    reads: std::sync::atomic::AtomicUsize::new(0),
                })
            },
        )
    }

    #[tokio::test]
    async fn two_accounts_racing_the_first_filing_one_wins() {
        let h = gated();
        let mine = canonical(&record_value());
        let theirs = with(|m| {
            m.insert("sub".into(), json!(OTHER));
            m.insert(
                "assessmentId".into(),
                json!("aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"),
            );
        });
        let ((a, _), (b, vb)) = tokio::join!(register(&h, &mine), register_as(&h, OTHER, &theirs));
        let mut statuses = [a, b];
        statuses.sort();
        assert_eq!(
            statuses,
            [StatusCode::CREATED, StatusCode::FORBIDDEN],
            "{vb}"
        );
        let records = h.store.records.lock().unwrap().clone();
        assert_eq!(records.len(), 1);
        let owner = h.store.owners.lock().unwrap().get(POLICY_UUID).cloned();
        assert_eq!(owner.as_ref(), records.values().next().map(|r| &r.sub));
    }

    #[tokio::test]
    async fn one_accounts_concurrent_filings_both_succeed() {
        let h = gated();
        let first = canonical(&record_value());
        let second = with(|m| {
            m.insert(
                "assessmentId".into(),
                json!("aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"),
            );
        });
        let ((a, va), (b, vb)) = tokio::join!(register(&h, &first), register(&h, &second));
        assert_eq!(
            (a, b),
            (StatusCode::CREATED, StatusCode::CREATED),
            "{va} {vb}"
        );
        assert_eq!(h.store.records.lock().unwrap().len(), 2);
        assert_eq!(
            h.store
                .owners
                .lock()
                .unwrap()
                .get(POLICY_UUID)
                .map(String::as_str),
            Some(SUB)
        );
        // The owner item is never answered as a record, nor replayed.
        assert_eq!(
            h.store
                .get(POLICY_UUID, crate::modules::assessment::store::OWNER_SK)
                .await,
            Ok(None)
        );
    }

    #[tokio::test]
    async fn a_future_created_at_is_refused_and_old_dates_are_not() {
        let h = harness();
        let ahead = with(|m| {
            m.insert("createdAt".into(), json!(NOW + MAX_CLOCK_AHEAD_SECS + 1));
        });
        let (status, v) = register(&h, &ahead).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(v["error"], "invalid_request");
        assert_eq!(v["message"], "createdAt is in the future");
        let at_bound = with(|m| {
            m.insert("createdAt".into(), json!(NOW + MAX_CLOCK_AHEAD_SECS));
        });
        assert_eq!(register(&h, &at_bound).await.0, StatusCode::CREATED);
        let old = with(|m| {
            m.insert(
                "assessmentId".into(),
                json!("aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"),
            );
            m.insert("createdAt".into(), json!(1));
        });
        assert_eq!(register(&h, &old).await.0, StatusCode::CREATED);
    }

    #[tokio::test]
    async fn submit_refuses_a_body_over_64_kib_before_parsing() {
        let h = harness();
        let res =
            h.st.submit(
                &headers("not-even-checked"),
                &vec![b'{'; MAX_BODY_BYTES + 1],
            )
            .await;
        assert_eq!(res.status(), StatusCode::PAYLOAD_TOO_LARGE);
        // At the bound the body is parsed (and here refused as a bad bearer).
        let res =
            h.st.submit(&headers("not-even-checked"), &vec![b'{'; MAX_BODY_BYTES])
                .await;
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    }

    /// HTTP/3 (`h3.rs`) buffers the whole body (up to 2 MiB) and hands the
    /// router `Body::from(Bytes)`. The router's limit still refuses it, with
    /// or without a Content-Length.
    #[tokio::test]
    async fn a_fully_buffered_body_over_64_kib_is_refused_by_the_router() {
        let h = harness();
        let s = session(&h, SUB);
        for with_length in [false, true] {
            let big = axum::body::Bytes::from(vec![b' '; MAX_BODY_BYTES + 1]);
            let mut req = Request::builder()
                .method("POST")
                .uri(PATH)
                .header("authorization", format!("Bearer {s}"));
            if with_length {
                req = req.header("content-length", big.len());
            }
            let res = router(h.st.clone())
                .oneshot(req.body(Body::from(big)).unwrap())
                .await
                .unwrap();
            assert_eq!(res.status(), StatusCode::PAYLOAD_TOO_LARGE, "{with_length}");
        }
    }

    #[tokio::test]
    async fn a_store_outage_is_503() {
        let h = harness();
        *h.store.fail.lock().unwrap() = true;
        let (status, v) = register(&h, &canonical(&record_value())).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(v["error"], "service_unavailable");
    }

    async fn route(app: Router, body: Vec<u8>, bearer: &str) -> StatusCode {
        let req = Request::builder()
            .method("POST")
            .uri(PATH)
            .header("authorization", format!("Bearer {bearer}"))
            .body(Body::from(body))
            .unwrap();
        app.oneshot(req).await.unwrap().status()
    }

    #[tokio::test]
    async fn the_route_is_mounted_and_bounded() {
        let h = harness();
        let rec = canonical(&record_value());
        let t = record_token(&h, &rec, vec![]);
        let s = session(&h, SUB);
        assert_eq!(
            route(router(h.st.clone()), body(&rec, &t), &s).await,
            StatusCode::CREATED
        );
        let big = vec![b' '; MAX_BODY_BYTES + 1];
        assert_eq!(
            route(router(h.st.clone()), big, &s).await,
            StatusCode::PAYLOAD_TOO_LARGE
        );
    }

    #[tokio::test]
    async fn without_the_intake_the_route_is_503() {
        let req = Request::builder()
            .method("POST")
            .uri(PATH)
            .body(Body::empty())
            .unwrap();
        let res = unconfigured_router().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
        let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap();
        let v: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(v["error"], "service_unavailable");
    }
}
