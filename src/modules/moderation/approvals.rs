//! Publishing approvals: a moderator lets an account publish without a paid
//! membership, by the account's full handle, and takes it back.
//!
//! - `POST /moderation/v1/publishing-approvals/lookup`   an account's state
//! - `POST /moderation/v1/publishing-approvals/actions`  approve or revoke,
//!   signed with the moderator's passkey
//! - `GET  /moderation/v1/publishing-approvals`  who did what, newest first
//!
//! Identity holds the approval and derives the entitlement from it (authnz-rs
//! `docs/creator-publishing-entitlement.md`). It sees only this service, so
//! arks checks the moderator and keeps the record of which one acted. The
//! record is written before identity is asked, so no approval exists that
//! arks has no record of.

use super::api::{
    LIMITER_TIMEOUT, ModerationState, account_id, decode_cursor, encode_cursor, rfc3339,
};
use super::auth::AuthError;
use super::document;
use super::passkey::{PasskeyError, PasskeySignature};
use super::store::{Cursor, StoreError, unavailable};
use super::takedown::strict_uuid;
use crate::modules::owner_kas::identity::{RelayClient, RelayClientConfig};
use async_trait::async_trait;
use aws_sdk_dynamodb::types::AttributeValue;
use axum::Json;
use axum::body::Bytes;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use nanotdf::{error, info, warn};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use uuid::Uuid;

/// Audit records are kept two years from the action, or until the account is
/// deleted ([`super::erasure`]).
pub const AUDIT_RETENTION_SECS: i64 = 730 * 86_400;
/// Approvals per moderator per hour. An approval is refused when the counter
/// can't be read; a lookup or revocation is not.
pub const APPROVALS_PER_HOUR: u64 = 20;
/// Lookups per moderator per hour.
pub const LOOKUPS_PER_HOUR: u64 = 120;
pub const ACTION_SCHEMA: &str = "arkavo.publishing-approval/1";
/// A signed action is accepted this long after its `timestamp`.
const ACTION_LIFETIME_SECS: i64 = 300;
const ACTION_SKEW_SECS: i64 = 60;
const MAX_TICKET_LEN: usize = 64;
const MAX_HANDLE_LEN: usize = 253;
const DEFAULT_PAGE: usize = 50;
const MAX_PAGE: usize = 100;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Act {
    Approve,
    Revoke,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Outcome {
    /// Identity was about to be asked. A record that stays like this was cut
    /// short: identity may or may not have applied it.
    Pending,
    Approved,
    AlreadyApproved,
    Revoked,
    NotApproved,
    /// Identity refused; nothing changed.
    Refused,
    /// Identity gave no usable answer; it may have applied the change.
    Unknown,
}

impl Outcome {
    /// Identity answered that the account is as the action wanted it.
    fn is_applied(self) -> bool {
        matches!(
            self,
            Self::Approved | Self::AlreadyApproved | Self::Revoked | Self::NotApproved
        )
    }
}

/// One moderator action, as stored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditRecord {
    pub id: String,
    pub action: Act,
    pub moderator: String,
    /// The account approved or revoked.
    #[serde(rename = "subject")]
    pub account_id: String,
    pub handle: String,
    pub ticket: String,
    /// The moderator confirmed the person is 18 or older; approvals only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub adult_confirmed: Option<bool>,
    pub at: i64,
    pub outcome: Outcome,
    /// The record's exact text and its passkey signature: the proof of who acted.
    pub signed: Signed,
}

/// The request body, kept as received.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Signed {
    /// The action's JSON text.
    pub record: String,
    /// As a signed report's `binding.signature`.
    pub signature: String,
}

impl AuditRecord {
    fn view(&self) -> Value {
        let mut v = json!(self);
        if let Some(o) = v.as_object_mut() {
            o.remove("signed");
        }
        v["at"] = json!(rfc3339(self.at));
        v
    }
}

#[async_trait]
pub trait AuditStore: Send + Sync {
    /// Store a new record. `false`, and nothing written, when its id is taken.
    async fn create(&self, record: &AuditRecord) -> Result<bool, StoreError>;
    /// Replace the record with its result.
    async fn put(&self, record: &AuditRecord) -> Result<(), StoreError>;
    async fn delete(&self, id: &str) -> Result<(), StoreError>;
    async fn get(&self, id: &str) -> Result<Option<AuditRecord>, StoreError>;
    /// Newest first.
    async fn list(
        &self,
        limit: usize,
        after: Option<Cursor>,
    ) -> Result<(Vec<AuditRecord>, Option<Cursor>), StoreError>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthorityError {
    /// No such handle, or no live account.
    NotFound,
    /// Identity refused the values, or the account changed meanwhile.
    Refused(u16),
    /// Identity doesn't let this service approve.
    NotAllowed,
    /// No usable answer. A change may have been applied.
    Unavailable,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Approval {
    pub reason: String,
    pub granted_at: i64,
    pub removed_at: Option<i64>,
    pub removal_reason: Option<String>,
}

/// Identity's view of an account.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct AccountView {
    pub user_id: Uuid,
    pub handle: String,
    pub approved: bool,
    pub record: Option<Approval>,
    /// Whether each source grants now; `None` when it couldn't be checked.
    pub sources: BTreeMap<String, Option<bool>>,
    pub suspended: bool,
    pub publishing: Option<bool>,
}

/// Identity's publishing-approval routes.
#[async_trait]
pub trait Authority: Send + Sync {
    async fn resolve(&self, handle: &str) -> Result<Uuid, AuthorityError>;
    async fn show(&self, account: Uuid) -> Result<AccountView, AuthorityError>;
    /// `true` when this made the approval, `false` when there was one already.
    async fn approve(
        &self,
        account: Uuid,
        handle: &str,
        ticket: &str,
    ) -> Result<(bool, AccountView), AuthorityError>;
    async fn revoke(&self, account: Uuid, ticket: &str) -> Result<AccountView, AuthorityError>;
    /// When identity suspended the account; `None` when it can't say.
    async fn suspended_since(&self, account: Uuid) -> Option<i64>;
}

#[derive(Clone)]
pub struct Approvals {
    pub authority: Arc<dyn Authority>,
    pub audit: Arc<dyn AuditStore>,
}

pub struct IdentityAuthority {
    client: RelayClient,
    base: String,
}

impl IdentityAuthority {
    pub fn new(client: RelayClientConfig, issuer: &str) -> Self {
        Self {
            client: RelayClient::new(client),
            base: issuer.trim_end_matches('/').to_string(),
        }
    }

    fn account_url(&self, account: Uuid) -> String {
        format!("{}/admin/users/{account}/publishing-approval", self.base)
    }

    async fn call<T: serde::de::DeserializeOwned>(
        &self,
        what: &str,
        request: impl Fn(&reqwest::Client) -> reqwest::RequestBuilder,
    ) -> Result<(u16, T), AuthorityError> {
        let res = self
            .client
            .send(what, request)
            .await
            .ok_or(AuthorityError::Unavailable)?;
        match res.status().as_u16() {
            code @ (200 | 201) => {
                let body = res.json().await.map_err(|_| {
                    warn!("{what}: answer unparseable");
                    AuthorityError::Unavailable
                })?;
                Ok((code, body))
            }
            404 => Err(AuthorityError::NotFound),
            code @ (400 | 409) => Err(AuthorityError::Refused(code)),
            code @ (401 | 403) => {
                error!("{what} not allowed: HTTP {code}");
                Err(AuthorityError::NotAllowed)
            }
            code => {
                warn!("{what} failed: HTTP {code}");
                Err(AuthorityError::Unavailable)
            }
        }
    }
}

#[async_trait]
impl Authority for IdentityAuthority {
    async fn resolve(&self, handle: &str) -> Result<Uuid, AuthorityError> {
        #[derive(Deserialize)]
        struct Owner {
            user_id: Uuid,
        }
        let url = format!("{}/admin/handles/{handle}", self.base);
        let (_, owner): (_, Owner) = self
            .call("moderation: handle lookup", |http| http.get(&url))
            .await?;
        Ok(owner.user_id)
    }

    async fn show(&self, account: Uuid) -> Result<AccountView, AuthorityError> {
        let url = self.account_url(account);
        let what = "moderation: approval read";
        Ok(self.call(what, |http| http.get(&url)).await?.1)
    }

    async fn approve(
        &self,
        account: Uuid,
        handle: &str,
        ticket: &str,
    ) -> Result<(bool, AccountView), AuthorityError> {
        let url = self.account_url(account);
        let body = json!({"handle": handle, "reason": ticket, "adult_confirmed": true});
        let (code, view) = self
            .call("moderation: approval", |http| http.put(&url).json(&body))
            .await?;
        Ok((code == 201, view))
    }

    async fn revoke(&self, account: Uuid, ticket: &str) -> Result<AccountView, AuthorityError> {
        let url = self.account_url(account);
        let body = json!({ "reason": ticket });
        let what = "moderation: revocation";
        Ok(self
            .call(what, |http| http.delete(&url).json(&body))
            .await?
            .1)
    }

    async fn suspended_since(&self, account: Uuid) -> Option<i64> {
        let url = format!("{}/admin/users/{account}/publishing-suspension", self.base);
        let (_, v): (_, Value) = self
            .call("moderation: suspension read", |http| http.get(&url))
            .await
            .ok()?;
        v["suspension"]["suspended_at"].as_i64()
    }
}

/// Suspensions read beside identity's view: arks's own (which the platform
/// enforces) and the date of identity's.
#[derive(Debug, Clone, Copy, Default)]
struct Suspended {
    here: Option<i64>,
    identity: Option<i64>,
}

/// An account's state as the moderator's app gets it.
struct AccountState {
    view: AccountView,
    suspended: Suspended,
}

impl AccountState {
    fn is_suspended(&self) -> bool {
        self.view.suspended || self.suspended.here.is_some()
    }

    /// Changes when the approval or a suspension does. A membership's state is
    /// left out: it moves on its own, and "unknown" comes and goes.
    fn version(&self) -> String {
        let v = &self.view;
        let of = json!([
            v.user_id,
            v.handle,
            v.approved,
            v.record.as_ref().map(|r| (r.granted_at, r.removed_at)),
            v.suspended,
            self.suspended.here,
        ]);
        hex::encode(&Sha256::digest(of.to_string())[..16])
    }

    fn json(&self) -> Value {
        let v = &self.view;
        let approved_at = v.record.as_ref().map(|r| rfc3339(r.granted_at));
        let mut approval = json!({ "approved": v.approved });
        if let Some(r) = &v.record {
            approval["ticket"] = json!(r.reason);
            approval["approvedAt"] = json!(approved_at);
            if let Some(at) = r.removed_at {
                approval["revokedAt"] = json!(rfc3339(at));
                approval["revocationTicket"] = json!(r.removal_reason);
            }
        }
        let sources: Vec<Value> = v
            .sources
            .iter()
            .map(|(source, grants)| {
                let state = match grants {
                    Some(true) => "granting",
                    Some(false) => "notGranting",
                    None => "unknown",
                };
                // identity dates its approval only.
                let since = (source == "approval" && *grants == Some(true))
                    .then_some(&approved_at)
                    .cloned()
                    .flatten();
                json!({ "source": source, "state": state, "since": since })
            })
            .collect();
        let mut suspension = json!({ "suspended": self.is_suspended() });
        if self.is_suspended() {
            let since = [self.suspended.here, self.suspended.identity];
            suspension["since"] = json!(since.into_iter().flatten().min().map(rfc3339));
            let held = [
                ("moderation", self.suspended.here.is_some()),
                ("identity", v.suspended),
            ];
            let held = held.iter().filter(|(_, on)| *on).map(|(by, _)| by);
            suspension["heldBy"] = json!(held.collect::<Vec<_>>());
        }
        json!({
            "handle": v.handle,
            "subject": v.user_id,
            "stateVersion": self.version(),
            "approval": approval,
            "sources": sources,
            "suspension": suspension,
            "canPublish": if self.is_suspended() { Some(false) } else { v.publishing },
        })
    }
}

type Refusal = Box<Response>;

/// Every refusal carries a `code`, which never changes; the message may.
fn refuse(status: StatusCode, code: &str, message: &str) -> Refusal {
    Box::new((status, Json(json!({ "error": message, "code": code }))).into_response())
}

fn invalid(message: &str) -> Refusal {
    refuse(StatusCode::BAD_REQUEST, "invalid_request", message)
}

fn conflict(code: &str, message: &str) -> Refusal {
    refuse(StatusCode::CONFLICT, code, message)
}

fn identity_unavailable() -> Refusal {
    refuse(
        StatusCode::SERVICE_UNAVAILABLE,
        "identity_unavailable",
        "identity can't be reached; nothing changed",
    )
}

fn store_unavailable(e: StoreError) -> Refusal {
    error!("moderation approvals: store: {e:?}");
    refuse(
        StatusCode::SERVICE_UNAVAILABLE,
        "store_unavailable",
        "the moderation store can't be reached; nothing changed",
    )
}

fn unknown_handle() -> Refusal {
    refuse(
        StatusCode::NOT_FOUND,
        "unknown_handle",
        "no account has this handle",
    )
}

fn changed() -> Refusal {
    conflict("changed", "the account changed; look it up again")
}

fn handle_moved() -> Refusal {
    conflict("handle_moved", "the handle is no longer this account's")
}

fn outcome_unknown() -> Refusal {
    refuse(
        StatusCode::SERVICE_UNAVAILABLE,
        "outcome_unknown",
        "the action may or may not have been applied; look the account up again",
    )
}

fn approvals_off() -> Refusal {
    refuse(
        StatusCode::SERVICE_UNAVAILABLE,
        "approvals_off",
        "publishing approvals are off",
    )
}

/// A failed read at identity.
fn read_failed(e: AuthorityError) -> Refusal {
    match e {
        AuthorityError::NotFound | AuthorityError::Refused(_) => unknown_handle(),
        AuthorityError::NotAllowed => approvals_off(),
        AuthorityError::Unavailable => identity_unavailable(),
    }
}

/// The moderator behind the request, and the approvals setup.
async fn caller<'a>(
    state: &'a ModerationState,
    headers: &HeaderMap,
) -> Result<(String, &'a Approvals), Refusal> {
    let moderator = state.moderator(headers).await.map_err(|e| match e {
        AuthError::Unauthenticated => refuse(
            StatusCode::UNAUTHORIZED,
            "sign_in_required",
            "sign in required",
        ),
        AuthError::Forbidden => refuse(StatusCode::FORBIDDEN, "not_moderator", "not a moderator"),
        AuthError::KeySet => identity_unavailable(),
    })?;
    let approvals = state.approvals.as_ref().ok_or_else(approvals_off)?;
    Ok((moderator, approvals))
}

/// Count one `what` by `moderator` this hour. `strict`: refuse when the
/// counter can't be read.
async fn limit(
    state: &ModerationState,
    what: &str,
    moderator: &str,
    max: u64,
    strict: bool,
) -> Result<(), Refusal> {
    let now = chrono::Utc::now().timestamp() as u64;
    let key = format!("moderation:approvals:{what}:{moderator}:{}", now / 3_600);
    match tokio::time::timeout(LIMITER_TIMEOUT, state.limiter.hit(&key, 3_600)).await {
        Ok(Ok(n)) if n <= max => Ok(()),
        Ok(Ok(_)) => {
            let mut res = refuse(
                StatusCode::TOO_MANY_REQUESTS,
                "too_many_requests",
                "too many requests",
            );
            let wait = HeaderValue::from(3_600 - now % 3_600);
            res.headers_mut().insert(header::RETRY_AFTER, wait);
            Err(res)
        }
        _ if strict => Err(store_unavailable(StoreError::Unavailable(
            "rate limiter".into(),
        ))),
        _ => {
            warn!("moderation approvals: rate limiter unavailable, allowing {what}");
            Ok(())
        }
    }
}

/// The account's state now. Not knowing whether arks suspended it is an error.
async fn read_state(
    state: &ModerationState,
    approvals: &Approvals,
    account: Uuid,
) -> Result<AccountState, Refusal> {
    let here = state
        .suspensions
        .get(&account.to_string())
        .await
        .map_err(store_unavailable)?
        .filter(|s| s.is_active())
        .map(|s| s.since);
    let view = approvals
        .authority
        .show(account)
        .await
        .map_err(read_failed)?;
    let identity = if view.suspended {
        approvals.authority.suspended_since(account).await
    } else {
        None
    };
    Ok(AccountState {
        view,
        suspended: Suspended { here, identity },
    })
}

/// A full handle in identity's form: a DNS name in lowercase. It becomes part
/// of a path at identity, so nothing else passes.
fn is_handle(h: &str) -> bool {
    h.len() <= MAX_HANDLE_LEN
        && h.split('.').all(|label| {
            !label.is_empty()
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

/// Identity's rule for a ticket reference: no address or sentence passes.
fn is_ticket(t: &str) -> bool {
    (1..=MAX_TICKET_LEN).contains(&t.len())
        && t.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._:#/-".contains(&b))
}

/// `POST …/lookup` `{"handle"}`: the one account with this full handle. The
/// handle is in the body so no log of URLs holds it.
pub async fn lookup(
    State(state): State<Arc<ModerationState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Lookup {
        handle: String,
    }
    let run = async {
        let (moderator, approvals) = caller(&state, &headers).await?;
        let handle = document::object::<Lookup>(&body)
            .map(|l| l.handle.trim().to_ascii_lowercase())
            .filter(|h| is_handle(h))
            .ok_or_else(|| invalid("a lookup needs a full handle"))?;
        limit(&state, "lookup", &moderator, LOOKUPS_PER_HOUR, false).await?;
        let account = approvals
            .authority
            .resolve(&handle)
            .await
            .map_err(read_failed)?;
        let found = read_state(&state, approvals, account).await?;
        // The app signs the handle it asked for: never answer with another.
        if found.view.handle != handle {
            warn!("moderation approvals: identity gives the account another handle");
            return Err(unknown_handle());
        }
        Ok(found)
    };
    match run.await {
        Ok(s) => Json(s.json()).into_response(),
        Err(refusal) => *refusal,
    }
}

/// The signed action. An absent value is left out: `null` is refused.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Action {
    schema: String,
    id: String,
    kind: Act,
    moderator: String,
    subject: String,
    handle: String,
    state_version: String,
    ticket: String,
    #[serde(default, deserialize_with = "document::present")]
    adult_confirmed: Option<bool>,
    timestamp: String,
}

impl Action {
    /// The action, its account and its time.
    fn parse(record: &str) -> Result<(Self, Uuid, i64), Refusal> {
        let a: Self = document::object(record.as_bytes())
            .ok_or_else(|| invalid("the action record is malformed"))?;
        if a.schema != ACTION_SCHEMA {
            return Err(invalid("unknown action schema"));
        }
        if strict_uuid(&a.id).is_none() {
            return Err(invalid("id must be a lowercase UUID"));
        }
        let account = strict_uuid(&a.subject)
            .and_then(|s| Uuid::parse_str(&s).ok())
            .ok_or_else(|| invalid("subject must be a lowercase UUID"))?;
        if !is_handle(&a.handle) {
            return Err(invalid("handle must be the account's full handle"));
        }
        if !is_ticket(&a.ticket) {
            return Err(invalid(
                "ticket must be a reference: 1 to 64 letters, digits or . _ : # / -",
            ));
        }
        let confirmed = match a.kind {
            Act::Approve => a.adult_confirmed == Some(true),
            Act::Revoke => a.adult_confirmed.is_none(),
        };
        if !confirmed {
            return Err(invalid(
                "adultConfirmed must be true on an approval, and only there",
            ));
        }
        let at = chrono::DateTime::parse_from_rfc3339(&a.timestamp)
            .ok()
            .filter(|_| !a.timestamp.contains('.'))
            .ok_or_else(|| invalid("timestamp must be RFC 3339 in whole seconds"))?
            .timestamp();
        Ok((a, account, at))
    }
}

/// `POST …/actions` `{"record", "signature"}`: approve or revoke. 201 for a
/// new approval, else 200, with the account's new state.
pub async fn act(
    State(state): State<Arc<ModerationState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    match apply(&state, &headers, &body).await {
        Ok((status, s)) => (status, Json(s.json())).into_response(),
        Err(refusal) => *refusal,
    }
}

async fn apply(
    state: &ModerationState,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<(StatusCode, AccountState), Refusal> {
    let (moderator, approvals) = caller(state, headers).await?;
    let signed: Signed = document::object(body)
        .ok_or_else(|| invalid("the body must be a record and its signature"))?;
    let (action, account, at) = Action::parse(&signed.record)?;
    let signature: PasskeySignature = URL_SAFE_NO_PAD
        .decode(&signed.signature)
        .ok()
        .and_then(|b| document::object(&b))
        .ok_or_else(|| invalid("the signature is malformed"))?;
    if action.moderator != moderator {
        return Err(refuse(
            StatusCode::FORBIDDEN,
            "passkey_refused",
            "signed by another account",
        ));
    }
    if account_id(&moderator) == Some(account.to_string()) {
        return Err(refuse(
            StatusCode::FORBIDDEN,
            "own_account",
            "a moderator can't approve or revoke their own account",
        ));
    }
    // A recorded action is never applied again, whatever became of it: an old
    // approval can't undo a later revocation.
    let stored = approvals
        .audit
        .get(&action.id)
        .await
        .map_err(store_unavailable)?;
    match stored {
        Some(r) if r.signed.record != signed.record => {
            return Err(conflict("action_used", "this action id was already used"));
        }
        Some(r) if r.outcome.is_applied() => {
            return Ok((StatusCode::OK, read_state(state, approvals, account).await?));
        }
        Some(r) if r.outcome == Outcome::Refused => return Err(changed()),
        // Still running, cut short, or without an answer from identity.
        Some(_) => return Err(outcome_unknown()),
        None => {}
    }
    let now = chrono::Utc::now().timestamp();
    if at < now - ACTION_LIFETIME_SECS || at > now + ACTION_SKEW_SECS {
        return Err(conflict(
            "expired",
            "the signed action is too old; sign it again",
        ));
    }
    state
        .passkeys
        .verify(
            signed.record.as_bytes(),
            &signature,
            &moderator,
            &state.verifier.keys,
            now,
        )
        .await
        .map_err(|e| match e {
            PasskeyError::Invalid(why) => {
                info!("moderation approval action refused: {why}");
                refuse(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "signature_invalid",
                    "the passkey signature does not verify",
                )
            }
            PasskeyError::Refused(why) => refuse(StatusCode::FORBIDDEN, "passkey_refused", why),
            PasskeyError::Unavailable(why) => {
                error!("moderation approval action not checked: {why}");
                identity_unavailable()
            }
        })?;
    if action.kind == Act::Approve {
        limit(state, "approve", &moderator, APPROVALS_PER_HOUR, true).await?;
    }
    let owner = approvals
        .authority
        .resolve(&action.handle)
        .await
        .map_err(read_failed)?;
    if owner != account {
        return Err(handle_moved());
    }
    let before = read_state(state, approvals, account).await?;
    if before.view.handle != action.handle {
        return Err(handle_moved());
    }
    if action.kind == Act::Approve && before.is_suspended() {
        return Err(conflict(
            "suspended",
            "the account is suspended from publishing",
        ));
    }
    if before.version() != action.state_version {
        return Err(changed());
    }

    // The record first: identity never holds an approval arks has none of. Of
    // two copies of an action only the one that creates the record goes on.
    let mut record = AuditRecord {
        id: action.id,
        action: action.kind,
        moderator,
        account_id: account.to_string(),
        handle: action.handle,
        ticket: action.ticket,
        adult_confirmed: action.adult_confirmed,
        at: now,
        outcome: Outcome::Pending,
        signed,
    };
    if !approvals
        .audit
        .create(&record)
        .await
        .map_err(store_unavailable)?
    {
        return Err(outcome_unknown());
    }
    let authority = &approvals.authority;
    let answer =
        match action.kind {
            Act::Approve => authority
                .approve(account, &record.handle, &record.ticket)
                .await
                .map(|(new, view)| match new {
                    true => (Outcome::Approved, view),
                    false => (Outcome::AlreadyApproved, view),
                }),
            Act::Revoke => authority
                .revoke(account, &record.ticket)
                .await
                .map(|view| match before.view.approved {
                    true => (Outcome::Revoked, view),
                    false => (Outcome::NotApproved, view),
                }),
        };
    record.outcome = match &answer {
        Ok((outcome, _)) => *outcome,
        Err(AuthorityError::Unavailable) => Outcome::Unknown,
        Err(_) => Outcome::Refused,
    };
    if let Err(e) = approvals.audit.put(&record).await {
        error!(
            "moderation approval action {}: result {:?} not stored, the record stays pending: {e:?}",
            record.id, record.outcome
        );
    }
    info!(
        "moderation approval action {}: {:?} {:?}",
        record.id, record.action, record.outcome
    );
    let (outcome, view) = answer.map_err(|e| match e {
        AuthorityError::NotFound => unknown_handle(),
        AuthorityError::Refused(400) => handle_moved(),
        AuthorityError::Refused(_) => changed(),
        AuthorityError::NotAllowed => approvals_off(),
        AuthorityError::Unavailable => outcome_unknown(),
    })?;
    let status = match outcome {
        Outcome::Approved => StatusCode::CREATED,
        _ => StatusCode::OK,
    };
    let suspended = before.suspended;
    Ok((status, AccountState { view, suspended }))
}

/// `GET …?limit&cursor`: moderators' actions, newest first.
pub async fn list(
    State(state): State<Arc<ModerationState>>,
    headers: HeaderMap,
    Query(params): Query<ListParams>,
) -> Response {
    let run = async {
        let (_, approvals) = caller(&state, &headers).await?;
        let limit = params.limit.unwrap_or(DEFAULT_PAGE).clamp(1, MAX_PAGE);
        let after = match params.cursor.as_deref() {
            None => None,
            Some(c) => Some(decode_cursor(c).ok_or_else(|| invalid("invalid cursor"))?),
        };
        approvals
            .audit
            .list(limit, after)
            .await
            .map_err(store_unavailable)
    };
    match run.await {
        Ok((records, next)) => Json(json!({
            "entries": records.iter().map(AuditRecord::view).collect::<Vec<_>>(),
            "nextCursor": next.as_ref().map(encode_cursor),
        }))
        .into_response(),
        Err(refusal) => *refusal,
    }
}

#[derive(Debug, Deserialize)]
pub struct ListParams {
    limit: Option<usize>,
    cursor: Option<String>,
}

/// The stored item's key for a record, which no report ID (a UUID) can take.
fn item_key(id: &str) -> String {
    format!("{AUDIT_STATUS}#{id}")
}

/// The `status` of an audit item in the queue index: no report has it.
const AUDIT_STATUS: &str = "publishing-approval";

fn item(r: &AuditRecord) -> Result<HashMap<String, AttributeValue>, StoreError> {
    let json =
        serde_json::to_string(r).map_err(|e| StoreError::Unavailable(format!("encode: {e}")))?;
    let expires = r.at + AUDIT_RETENTION_SECS;
    Ok(HashMap::from([
        ("report_id".into(), AttributeValue::S(item_key(&r.id))),
        ("status".into(), AttributeValue::S(AUDIT_STATUS.into())),
        ("received_at".into(), AttributeValue::N(r.at.to_string())),
        ("expires_at".into(), AttributeValue::N(expires.to_string())),
        ("record".into(), AttributeValue::S(json)),
    ]))
}

/// Shares the reports table and its queue index.
pub struct DynamoAuditStore {
    client: aws_sdk_dynamodb::Client,
    table: String,
    status_index: String,
}

impl DynamoAuditStore {
    pub fn new(client: aws_sdk_dynamodb::Client, table: String, status_index: String) -> Self {
        Self {
            client,
            table,
            status_index,
        }
    }
}

#[async_trait]
impl AuditStore for DynamoAuditStore {
    async fn create(&self, record: &AuditRecord) -> Result<bool, StoreError> {
        let put = self
            .client
            .put_item()
            .table_name(&self.table)
            .set_item(Some(item(record)?))
            .condition_expression("attribute_not_exists(report_id)")
            .send()
            .await;
        match put {
            Ok(_) => Ok(true),
            Err(e)
                if e.as_service_error()
                    .is_some_and(|s| s.is_conditional_check_failed_exception()) =>
            {
                Ok(false)
            }
            Err(e) => Err(unavailable(aws_sdk_dynamodb::error::DisplayErrorContext(e))),
        }
    }

    async fn delete(&self, id: &str) -> Result<(), StoreError> {
        self.client
            .delete_item()
            .table_name(&self.table)
            .key("report_id", AttributeValue::S(item_key(id)))
            .send()
            .await
            .map(drop)
            .map_err(|e| {
                let e = aws_sdk_dynamodb::error::DisplayErrorContext(e);
                unavailable(format!("dynamodb:DeleteItem on the reports table: {e}"))
            })
    }

    async fn put(&self, record: &AuditRecord) -> Result<(), StoreError> {
        self.client
            .put_item()
            .table_name(&self.table)
            .set_item(Some(item(record)?))
            .send()
            .await
            .map(drop)
            .map_err(|e| unavailable(aws_sdk_dynamodb::error::DisplayErrorContext(e)))
    }

    async fn get(&self, id: &str) -> Result<Option<AuditRecord>, StoreError> {
        let out = self
            .client
            .get_item()
            .table_name(&self.table)
            .key("report_id", AttributeValue::S(item_key(id)))
            .consistent_read(true)
            .send()
            .await
            .map_err(|e| unavailable(aws_sdk_dynamodb::error::DisplayErrorContext(e)))?;
        out.item().map(from_item).transpose()
    }

    async fn list(
        &self,
        limit: usize,
        after: Option<Cursor>,
    ) -> Result<(Vec<AuditRecord>, Option<Cursor>), StoreError> {
        let start = after.map(|c| {
            HashMap::from([
                ("report_id".into(), AttributeValue::S(item_key(&c.id))),
                ("status".into(), AttributeValue::S(AUDIT_STATUS.into())),
                (
                    "received_at".into(),
                    AttributeValue::N(c.received_at.to_string()),
                ),
            ])
        });
        let out = self
            .client
            .query()
            .table_name(&self.table)
            .index_name(&self.status_index)
            .key_condition_expression("#s = :s")
            .expression_attribute_names("#s", "status")
            .expression_attribute_values(":s", AttributeValue::S(AUDIT_STATUS.into()))
            .scan_index_forward(false)
            .limit(i32::try_from(limit).unwrap_or(i32::MAX))
            .set_exclusive_start_key(start)
            .send()
            .await
            .map_err(|e| unavailable(aws_sdk_dynamodb::error::DisplayErrorContext(e)))?;
        let records = out
            .items()
            .iter()
            .map(from_item)
            .collect::<Result<Vec<_>, _>>()?;
        let next = out
            .last_evaluated_key()
            .and(records.last())
            .map(|r| Cursor {
                id: r.id.clone(),
                received_at: r.at,
            });
        Ok((records, next))
    }
}

fn from_item(item: &HashMap<String, AttributeValue>) -> Result<AuditRecord, StoreError> {
    let json = item
        .get("record")
        .and_then(|v| v.as_s().ok())
        .ok_or_else(|| StoreError::Unavailable("item has no record".into()))?;
    serde_json::from_str(json).map_err(|e| StoreError::Unavailable(format!("decode: {e}")))
}

#[cfg(test)]
pub mod memory {
    use super::*;
    use std::sync::Mutex;

    /// Keeps every write, so a test sees a record before and after.
    #[derive(Default)]
    pub struct MemoryAudit {
        pub writes: Mutex<Vec<AuditRecord>>,
        /// Fail every write from this one on.
        pub fail_from: Mutex<Option<usize>>,
        /// Another copy creates each record first.
        pub taken: Mutex<bool>,
        /// Refuse every delete, as a missing grant does.
        pub no_delete: Mutex<bool>,
    }

    impl MemoryAudit {
        pub fn latest(&self) -> Vec<AuditRecord> {
            let mut out: Vec<AuditRecord> = Vec::new();
            for w in self.writes.lock().unwrap().iter() {
                match out.iter_mut().find(|r| r.id == w.id) {
                    Some(r) => *r = w.clone(),
                    None => out.push(w.clone()),
                }
            }
            out
        }
    }

    #[async_trait]
    impl AuditStore for MemoryAudit {
        async fn create(&self, record: &AuditRecord) -> Result<bool, StoreError> {
            if *self.taken.lock().unwrap() || self.get(&record.id).await?.is_some() {
                return Ok(false);
            }
            self.put(record).await.map(|()| true)
        }

        async fn delete(&self, id: &str) -> Result<(), StoreError> {
            if *self.no_delete.lock().unwrap() {
                return Err(StoreError::Unavailable("refused".into()));
            }
            self.writes.lock().unwrap().retain(|r| r.id != id);
            Ok(())
        }

        async fn put(&self, record: &AuditRecord) -> Result<(), StoreError> {
            let mut w = self.writes.lock().unwrap();
            if self.fail_from.lock().unwrap().is_some_and(|n| w.len() >= n) {
                return Err(StoreError::Unavailable("down".into()));
            }
            w.push(record.clone());
            Ok(())
        }

        async fn get(&self, id: &str) -> Result<Option<AuditRecord>, StoreError> {
            Ok(self.latest().into_iter().find(|r| r.id == id))
        }

        async fn list(
            &self,
            limit: usize,
            after: Option<Cursor>,
        ) -> Result<(Vec<AuditRecord>, Option<Cursor>), StoreError> {
            let mut all = self.latest();
            all.reverse();
            let from = after.map_or(0, |c| {
                all.iter().position(|r| r.id == c.id).map_or(0, |i| i + 1)
            });
            let page: Vec<_> = all.iter().skip(from).take(limit).cloned().collect();
            let next = (from + page.len() < all.len()).then(|| Cursor {
                id: page.last().unwrap().id.clone(),
                received_at: page.last().unwrap().at,
            });
            Ok((page, next))
        }
    }

    /// Identity holding one account, `fan.example`.
    pub struct FakeAuthority {
        pub account: Uuid,
        pub view: Mutex<AccountView>,
        /// The answer to the next change instead of making it.
        pub fail: Mutex<Option<AuthorityError>>,
        /// Fail every `show`.
        pub fail_show: Mutex<bool>,
        /// The handle's owner, when it is no longer `account`.
        pub moved_to: Mutex<Option<Uuid>>,
        pub calls: Mutex<Vec<String>>,
    }

    impl FakeAuthority {
        pub fn new(account: &str) -> Self {
            let account = Uuid::parse_str(account).unwrap();
            Self {
                account,
                view: Mutex::new(AccountView {
                    user_id: account,
                    handle: "fan.example".into(),
                    approved: false,
                    record: None,
                    sources: ["approval", "app_store", "market", "patreon"]
                        .map(|k| (k.to_string(), Some(false)))
                        .into(),
                    suspended: false,
                    publishing: Some(false),
                }),
                fail: Mutex::default(),
                fail_show: Mutex::default(),
                moved_to: Mutex::default(),
                calls: Mutex::default(),
            }
        }
    }

    #[async_trait]
    impl Authority for FakeAuthority {
        async fn resolve(&self, handle: &str) -> Result<Uuid, AuthorityError> {
            self.calls.lock().unwrap().push(format!("resolve {handle}"));
            if handle == "fan.example" {
                Ok(self.moved_to.lock().unwrap().unwrap_or(self.account))
            } else {
                Err(AuthorityError::NotFound)
            }
        }

        async fn show(&self, _: Uuid) -> Result<AccountView, AuthorityError> {
            if *self.fail_show.lock().unwrap() {
                return Err(AuthorityError::Unavailable);
            }
            Ok(self.view.lock().unwrap().clone())
        }

        async fn approve(
            &self,
            account: Uuid,
            handle: &str,
            ticket: &str,
        ) -> Result<(bool, AccountView), AuthorityError> {
            let call = format!("approve {account} {handle} {ticket}");
            self.calls.lock().unwrap().push(call);
            if let Some(e) = self.fail.lock().unwrap().take() {
                return Err(e);
            }
            let mut v = self.view.lock().unwrap();
            let new = !v.approved;
            if new {
                v.approved = true;
                v.publishing = Some(!v.suspended);
                v.sources.insert("approval".into(), Some(true));
                v.record = Some(Approval {
                    reason: ticket.into(),
                    granted_at: 1_800_000_000,
                    removed_at: None,
                    removal_reason: None,
                });
            }
            Ok((new, v.clone()))
        }

        async fn revoke(&self, account: Uuid, ticket: &str) -> Result<AccountView, AuthorityError> {
            let call = format!("revoke {account} {ticket}");
            self.calls.lock().unwrap().push(call);
            if let Some(e) = self.fail.lock().unwrap().take() {
                return Err(e);
            }
            let mut v = self.view.lock().unwrap();
            if v.approved {
                v.approved = false;
                v.sources.insert("approval".into(), Some(false));
                v.publishing = Some(v.sources.values().any(|s| *s == Some(true)));
                let r = v.record.as_mut().unwrap();
                r.removed_at = Some(1_800_000_100);
                r.removal_reason = Some(ticket.into());
            }
            Ok(v.clone())
        }

        async fn suspended_since(&self, _: Uuid) -> Option<i64> {
            Some(1_700_000_000)
        }
    }
}

#[cfg(test)]
#[path = "approvals_identity_tests.rs"]
mod identity_tests;
