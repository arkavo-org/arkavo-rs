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

use super::api::{LIMITER_TIMEOUT, ModerationState, account_id, encode_cursor, rfc3339};
use super::auth::AuthError;
use super::document;
use super::passkey::{PasskeyError, PasskeySignature};
use super::store::{Cursor, StoreError, unavailable};
use super::takedown::strict_uuid;
use crate::modules::http_client;
use crate::modules::owner_kas::identity::{RelayClient, RelayClientConfig};
use async_trait::async_trait;
use aws_sdk_dynamodb::types::AttributeValue;
use axum::Json;
use axum::body::Bytes;
use axum::extract::rejection::QueryRejection;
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
/// Approvals recorded per moderator per hour. One is refused when the counter
/// can't be read; nothing else is.
pub const APPROVALS_PER_HOUR: u64 = 20;
/// Lookups per moderator per hour.
pub const LOOKUPS_PER_HOUR: u64 = 120;
/// Approvals and repeated actions sent per moderator per hour, refused ones
/// included. A new revocation neither counts nor is ever refused for it.
pub const SENDS_PER_HOUR: u64 = 300;
/// Actions sent per moderator per hour whose signature didn't verify. Counted
/// apart, so they take nothing from those that do.
pub const UNVERIFIED_PER_HOUR: u64 = 300;
pub const ACTION_SCHEMA: &str = "arkavo.publishing-approval/1";
/// A signed action is accepted this long after its `timestamp`.
const ACTION_LIFETIME_SECS: i64 = 300;
const ACTION_SKEW_SECS: i64 = 60;
/// How often one signed action can be sent in an hour, whatever comes of it.
pub const SENDS_PER_ACTION: u64 = 10;
/// How long an action waits for another one on the same account.
const TURN_WAIT: std::time::Duration = std::time::Duration::from_secs(15);
const MAX_TICKET_LEN: usize = 64;
const MAX_HANDLE_LEN: usize = 253;
const DEFAULT_PAGE: usize = 50;
const MAX_PAGE: usize = 100;
/// The most of an identity answer that is read.
const MAX_ANSWER: usize = 256 * 1024;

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
    /// Refused by identity, or by the last check before it; nothing changed.
    Refused,
    /// The last check couldn't be made, so identity wasn't asked.
    NotSent,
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
    /// Newest first. A record that can't be read is logged and left out.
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
    /// Approvals before `record`, each revoked.
    #[serde(default)]
    pub history: Vec<Approval>,
    /// Whether each source grants now; `None` when it couldn't be checked.
    pub sources: BTreeMap<String, Option<bool>>,
    pub suspended: bool,
    pub publishing: Option<bool>,
}

impl AccountView {
    fn approvals(&self) -> impl Iterator<Item = &Approval> {
        self.history.iter().chain(&self.record)
    }

    /// Whether an approval with this ticket was made since `before`.
    fn approved_since(&self, before: &Self, ticket: &str) -> bool {
        self.approvals().any(|a| {
            a.reason == ticket
                && !before
                    .approvals()
                    .any(|b| (b.granted_at, &b.reason) == (a.granted_at, &a.reason))
        })
    }

    /// Whether an approval was taken back with this ticket since `before`.
    fn revoked_since(&self, before: &Self, ticket: &str) -> bool {
        self.approvals().any(|a| {
            a.removed_at.is_some()
                && a.removal_reason.as_deref() == Some(ticket)
                && !before.approvals().any(|b| b == a)
        })
    }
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
    pub turns: Turns,
}

/// One action at a time on an account, so an action's last check sees every
/// earlier one. Actions on different accounts don't wait for each other.
#[derive(Clone, Default)]
pub struct Turns(Arc<std::sync::Mutex<Running>>);

#[derive(Default)]
struct Running {
    turns: HashMap<Uuid, Turn>,
    /// Set at shutdown: nothing starts any more.
    closed: bool,
}

type Turn = Arc<tokio::sync::Mutex<()>>;

impl Turns {
    /// The account's turn, to wait for; `None` when arks is stopping.
    pub(super) fn register(&self, account: Uuid) -> Option<Arc<tokio::sync::Mutex<()>>> {
        let mut running = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if running.closed {
            return None;
        }
        // Whoever holds a turn or waits for one has a reference to it.
        running.turns.retain(|_, t| Arc::strong_count(t) > 1);
        Some(running.turns.entry(account).or_default().clone())
    }

    /// Wait for the account's turn; it lasts until the guard is dropped. `None`
    /// when it didn't come within [`TURN_WAIT`], or arks is stopping.
    pub(super) async fn take(&self, account: Uuid) -> Option<tokio::sync::OwnedMutexGuard<()>> {
        let turn = self.register(account)?;
        tokio::time::timeout(TURN_WAIT, turn.lock_owned())
            .await
            .ok()
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.0.lock().unwrap().turns.len()
    }

    /// At shutdown: wait for the actions being carried out, also those whose
    /// client has left. No other one starts from here on, over HTTP/3 either,
    /// which isn't stopped. `false` when `until` came first.
    pub async fn settled(&self, until: tokio::time::Instant) -> bool {
        let turns: Vec<Turn> = {
            let mut running = self.0.lock().unwrap_or_else(|e| e.into_inner());
            running.closed = true;
            running.turns.values().cloned().collect()
        };
        let all = async {
            for t in &turns {
                // The map and `turns` hold two; anyone else has or wants a turn.
                while Arc::strong_count(t) > 2 {
                    drop(t.lock().await);
                    tokio::task::yield_now().await;
                }
            }
        };
        tokio::time::timeout_at(until, all).await.is_ok()
    }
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
                let body = http_client::body_up_to(res, MAX_ANSWER).await;
                let body = body.and_then(|b| serde_json::from_slice(&b).ok());
                match body {
                    Some(body) => Ok((code, body)),
                    None => {
                        warn!("{what}: answer unusable");
                        Err(AuthorityError::Unavailable)
                    }
                }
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

    /// A call answered with the state of `account`, and of no other.
    async fn account_call(
        &self,
        what: &str,
        account: Uuid,
        request: impl Fn(&reqwest::Client) -> reqwest::RequestBuilder,
    ) -> Result<(u16, AccountView), AuthorityError> {
        let (code, view): (_, AccountView) = self.call(what, request).await?;
        if view.user_id != account {
            error!("{what}: identity answered for another account");
            return Err(AuthorityError::Unavailable);
        }
        Ok((code, view))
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
        let read = self.account_call(what, account, |http| http.get(&url));
        Ok(read.await?.1)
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
            .account_call("moderation: approval", account, |http| {
                http.put(&url).json(&body)
            })
            .await?;
        Ok((code == 201, view))
    }

    async fn revoke(&self, account: Uuid, ticket: &str) -> Result<AccountView, AuthorityError> {
        let url = self.account_url(account);
        let body = json!({ "reason": ticket });
        let what = "moderation: revocation";
        Ok(self
            .account_call(what, account, |http| http.delete(&url).json(&body))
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
        "identity can't be reached; this request changed nothing",
    )
}

fn store_unavailable(e: StoreError) -> Refusal {
    error!("moderation approvals: store: {e:?}");
    refuse(
        StatusCode::SERVICE_UNAVAILABLE,
        "store_unavailable",
        "the moderation store can't be reached; this request changed nothing",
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
    #[serde(deserialize_with = "kind")]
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

/// A plain string: serde also reads an enum from `{"approve": null}`.
fn kind<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Act, D::Error> {
    match String::deserialize(d)?.as_str() {
        "approve" => Ok(Act::Approve),
        "revoke" => Ok(Act::Revoke),
        _ => Err(serde::de::Error::custom("unknown kind")),
    }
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
    state: &Arc<ModerationState>,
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
    // First what costs nothing but this check: a send that fails it reaches
    // neither the store nor identity.
    let signed_with = state
        .passkeys
        .signed(
            signed.record.as_bytes(),
            &signature,
            &moderator,
            &state.verifier.keys,
            chrono::Utc::now().timestamp(),
        )
        .await;
    let credential = match signed_with {
        Ok(credential) => credential,
        Err(e) => {
            limit(state, "unverified", &moderator, UNVERIFIED_PER_HOUR, false).await?;
            // Without identity's keys nobody is shown to have signed this, so
            // the answer is the same whether or not the action is recorded.
            return Err(match e {
                PasskeyError::Unavailable(why) => {
                    error!("moderation approval action not checked: {why}");
                    outcome_unknown()
                }
                e => not_signed(e),
            });
        }
    };
    let this_action = format!("action:{}", action.id);
    limit(state, &this_action, &moderator, SENDS_PER_ACTION, false).await?;
    let stored = approvals.audit.get(&action.id).await;
    if matches!(stored, Ok(None)) && !is_current(at) {
        return Err(expired());
    }
    // A repeat is checked like the first. When identity can't be asked, all a
    // repeat is told is that its outcome isn't known.
    let held = state.passkeys.held(&credential, &moderator).await;
    if held.is_err() {
        limit(state, "unverified", &moderator, UNVERIFIED_PER_HOUR, false).await?;
    } else if action.kind == Act::Approve || matches!(stored, Ok(Some(_))) {
        limit(state, "send", &moderator, SENDS_PER_HOUR, false).await?;
    }
    let unchecked = match held {
        Ok(()) => false,
        Err(PasskeyError::Unavailable(why)) => {
            error!("moderation approval action not checked: {why}");
            true
        }
        Err(e) => return Err(not_signed(e)),
    };
    // A recorded action is never applied again, whatever became of it: a
    // repeated approval can't undo a later revocation.
    let stored = stored.map_err(|e| {
        // An earlier copy may have been applied.
        error!("moderation approvals: store: {e:?}");
        outcome_unknown()
    })?;
    match stored {
        Some(r) if r.signed.record != signed.record => {
            return Err(match unchecked {
                true => identity_unavailable(),
                false => conflict("action_used", "this action id was already used"),
            });
        }
        Some(_) if unchecked => return Err(outcome_unknown()),
        Some(r) if r.outcome.is_applied() => {
            let now = read_state(state, approvals, account).await;
            return now.map(|s| (StatusCode::OK, s)).map_err(|e| {
                // The 503s say that nothing changed, and this action did.
                match e.status() {
                    StatusCode::SERVICE_UNAVAILABLE => outcome_unknown(),
                    _ => e,
                }
            });
        }
        Some(r) if r.outcome == Outcome::Refused => return Err(changed()),
        Some(r) if r.outcome == Outcome::NotSent => {
            return Err(conflict(
                "expired",
                "the action was not sent on; sign it again",
            ));
        }
        // Still running, cut short, or without an answer from identity.
        Some(_) => return Err(outcome_unknown()),
        None if unchecked => return Err(identity_unavailable()),
        None => {}
    }
    let owner = approvals
        .authority
        .resolve(&action.handle)
        .await
        .map_err(read_failed)?;
    if owner != account {
        return Err(handle_moved());
    }
    current(state, approvals, account, &action).await?;
    let Some(turn) = approvals.turns.take(account).await else {
        return Err(refuse(
            StatusCode::SERVICE_UNAVAILABLE,
            "identity_unavailable",
            "another action on this account is still running, or arks is stopping; \
             this request changed nothing",
        ));
    };
    // The wait may have outlasted it.
    if !is_current(at) {
        return Err(expired());
    }
    // Only an approval that goes on to be recorded counts.
    if action.kind == Act::Approve {
        limit(state, "approve", &moderator, APPROVALS_PER_HOUR, true).await?;
    }
    let now = chrono::Utc::now().timestamp();
    // On its own task: it ends with a recorded result when the client goes away.
    let (state, approvals) = (state.clone(), approvals.clone());
    let run = async move {
        let done = carry_out(&state, &approvals, account, action, signed, now).await;
        drop(turn);
        done
    };
    tokio::spawn(run).await.unwrap_or_else(|e| {
        error!("moderation approval action cut short: {e}");
        Err(outcome_unknown())
    })
}

/// Whether an action signed at `at` is still accepted.
fn is_current(at: i64) -> bool {
    let now = chrono::Utc::now().timestamp();
    (now - ACTION_LIFETIME_SECS..=now + ACTION_SKEW_SECS).contains(&at)
}

fn expired() -> Refusal {
    conflict("expired", "the signed action is too old; sign it again")
}

/// The refusal for a signature that isn't the moderator's.
fn not_signed(e: PasskeyError) -> Refusal {
    match e {
        PasskeyError::Invalid(why) => {
            info!("moderation approval action refused: {why}");
            refuse(
                StatusCode::UNPROCESSABLE_ENTITY,
                "signature_invalid",
                "the passkey signature does not verify",
            )
        }
        PasskeyError::Refused(why) => refuse(StatusCode::FORBIDDEN, "passkey_refused", why),
        PasskeyError::Unavailable(_) => identity_unavailable(),
    }
}

/// The account's state, if it is still the one the action was signed for.
async fn current(
    state: &ModerationState,
    approvals: &Approvals,
    account: Uuid,
    action: &Action,
) -> Result<AccountState, Refusal> {
    let now = read_state(state, approvals, account).await?;
    if now.view.handle != action.handle {
        return Err(handle_moved());
    }
    if action.kind == Act::Approve && now.is_suspended() {
        return Err(conflict(
            "suspended",
            "the account is suspended from publishing",
        ));
    }
    if now.version() != action.state_version {
        return Err(changed());
    }
    Ok(now)
}

/// Record a checked action, ask identity, and record what came of it.
async fn carry_out(
    state: &ModerationState,
    approvals: &Approvals,
    account: Uuid,
    action: Action,
    signed: Signed,
    at: i64,
) -> Result<(StatusCode, AccountState), Refusal> {
    // The record first: identity never holds an approval arks has none of. Of
    // two copies of an action only the one that creates the record goes on.
    let mut record = AuditRecord {
        id: action.id.clone(),
        action: action.kind,
        moderator: action.moderator.clone(),
        account_id: account.to_string(),
        handle: action.handle.clone(),
        ticket: action.ticket.clone(),
        adult_confirmed: action.adult_confirmed,
        at,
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
    // Once more, right before the change. Actions here on one account take
    // turns, but identity's routes take no expected state, so a change made
    // there by someone else can still land after this read.
    let answer = match current(state, approvals, account, &action).await {
        Ok(before) => {
            change(approvals, account, &action, &before.view)
                .await
                .map(|(outcome, view)| {
                    let suspended = before.suspended;
                    (outcome, AccountState { view, suspended })
                })
        }
        Err(refusal) => Err(match refusal.status() {
            StatusCode::SERVICE_UNAVAILABLE => (Outcome::NotSent, refusal),
            _ => (Outcome::Refused, refusal),
        }),
    };
    record.outcome = match &answer {
        Ok((outcome, _)) | Err((outcome, _)) => *outcome,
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
    let (outcome, now) = answer.map_err(|(_, refusal)| refusal)?;
    let status = match outcome {
        Outcome::Approved => StatusCode::CREATED,
        _ => StatusCode::OK,
    };
    Ok((status, now))
}

/// Ask identity for the change. The outcome comes from the account's state
/// after it, which identity answers with, compared with the one `before`.
async fn change(
    approvals: &Approvals,
    account: Uuid,
    action: &Action,
    before: &AccountView,
) -> Result<(Outcome, AccountView), (Outcome, Refusal)> {
    let (authority, ticket) = (&approvals.authority, action.ticket.as_str());
    let answer = match action.kind {
        Act::Approve => authority.approve(account, &action.handle, ticket).await,
        Act::Revoke => authority.revoke(account, ticket).await.map(|v| (false, v)),
    };
    let made = |after: &AccountView| match action.kind {
        Act::Approve => after.approved_since(before, ticket),
        Act::Revoke => after.revoked_since(before, ticket),
    };
    let (refused, unknown) = (Outcome::Refused, Outcome::Unknown);
    let (made, view) = match answer {
        Ok((new, view)) => (new || made(&view), view),
        // Also what identity answers when its own store lost the reply to a
        // change that it made: look.
        Err(AuthorityError::Refused(409)) => match authority.show(account).await {
            Ok(view) if made(&view) => (true, view),
            Ok(_) => return Err((refused, changed())),
            Err(_) => return Err((unknown, outcome_unknown())),
        },
        Err(AuthorityError::NotFound) => return Err((refused, unknown_handle())),
        Err(AuthorityError::Refused(400)) => return Err((refused, handle_moved())),
        Err(AuthorityError::Refused(_)) => return Err((refused, changed())),
        Err(AuthorityError::NotAllowed) => return Err((refused, approvals_off())),
        Err(AuthorityError::Unavailable) => return Err((unknown, outcome_unknown())),
    };
    let outcome = match (action.kind, made) {
        (Act::Approve, true) => Outcome::Approved,
        (Act::Approve, false) => Outcome::AlreadyApproved,
        (Act::Revoke, true) => Outcome::Revoked,
        (Act::Revoke, false) => Outcome::NotApproved,
    };
    Ok((outcome, view))
}

/// `GET …?limit&cursor`: moderators' actions, newest first.
pub async fn list(
    State(state): State<Arc<ModerationState>>,
    headers: HeaderMap,
    params: Result<Query<ListParams>, QueryRejection>,
) -> Response {
    let run = async {
        let (_, approvals) = caller(&state, &headers).await?;
        let Query(params) = params.map_err(|_| invalid("invalid limit or cursor"))?;
        let limit = params.limit.unwrap_or(DEFAULT_PAGE).clamp(1, MAX_PAGE);
        let after = match params.cursor.as_deref() {
            None => None,
            Some(c) => Some(parse_cursor(c).ok_or_else(|| invalid("invalid cursor"))?),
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

/// A cursor as [`encode_cursor`] wrote it. Its id is whatever key the store
/// gave, which for an item arks didn't write may be no UUID.
fn parse_cursor(s: &str) -> Option<Cursor> {
    let c: Cursor = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(s).ok()?).ok()?;
    (!c.id.is_empty() && c.received_at >= 0).then_some(c)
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
        let mut records = Vec::new();
        for i in out.items() {
            match from_item(i) {
                Ok(r) => records.push(r),
                Err(_) => error!(
                    "moderation approvals: item {:?} can't be read; left out and kept",
                    i.get("report_id").and_then(|v| v.as_s().ok())
                ),
            }
        }
        let next = out.last_evaluated_key().map(cursor_of).transpose()?;
        Ok((records, next))
    }
}

/// Where the next page starts, from the store's own key.
fn cursor_of(key: &HashMap<String, AttributeValue>) -> Result<Cursor, StoreError> {
    let id = key.get("report_id").and_then(|v| v.as_s().ok());
    let at = key.get("received_at").and_then(|v| v.as_n().ok());
    id.and_then(|id| id.strip_prefix(AUDIT_STATUS)?.strip_prefix('#'))
        .zip(at.and_then(|n| n.parse().ok()))
        .map(|(id, received_at)| Cursor {
            id: id.into(),
            received_at,
        })
        .ok_or_else(|| StoreError::Unavailable("the next page's key is unreadable".into()))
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

    /// A DynamoDB client that talks to `server`.
    pub fn client_at(server: &wiremock::MockServer) -> aws_sdk_dynamodb::Client {
        let conf = aws_sdk_dynamodb::Config::builder()
            .behavior_version(aws_sdk_dynamodb::config::BehaviorVersion::latest())
            .region(aws_sdk_dynamodb::config::Region::new("us-east-1"))
            .credentials_provider(aws_sdk_dynamodb::config::Credentials::new(
                "local", "local", None, None, "test",
            ))
            .endpoint_url(server.uri())
            .build();
        aws_sdk_dynamodb::Client::from_conf(conf)
    }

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
        /// Fail every `get`.
        pub fail_get: Mutex<bool>,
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
            let mut w = self.writes.lock().unwrap();
            if *self.taken.lock().unwrap() || w.iter().any(|r| r.id == record.id) {
                return Ok(false);
            }
            if self.fail_from.lock().unwrap().is_some_and(|n| w.len() >= n) {
                return Err(StoreError::Unavailable("down".into()));
            }
            w.push(record.clone());
            Ok(true)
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
            if *self.fail_get.lock().unwrap() {
                return Err(StoreError::Unavailable("down".into()));
            }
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
        /// Make the next change, but answer 409: identity's store lost the
        /// first reply and its retry found the change made.
        pub lost_reply: Mutex<bool>,
        /// Fail the n-th next `show`.
        pub fail_at_show: Mutex<Option<usize>>,
        /// The account's view from the n-th next `show` on.
        pub change_at_show: Mutex<Option<(usize, AccountView)>>,
        /// The account's view when the next change arrives.
        pub change_at_write: Mutex<Option<AccountView>>,
        /// The next reads wait for each other here, each with what it read.
        pub together: Mutex<Option<Arc<tokio::sync::Barrier>>>,
        /// A change waits here, once identity has it, for a permit.
        pub hold: Mutex<Option<Arc<tokio::sync::Semaphore>>>,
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
                    history: Vec::new(),
                    sources: ["approval", "app_store", "market", "patreon"]
                        .map(|k| (k.to_string(), Some(false)))
                        .into(),
                    suspended: false,
                    publishing: Some(false),
                }),
                fail: Mutex::default(),
                fail_show: Mutex::default(),
                lost_reply: Mutex::default(),
                fail_at_show: Mutex::default(),
                change_at_show: Mutex::default(),
                change_at_write: Mutex::default(),
                together: Mutex::default(),
                hold: Mutex::default(),
                moved_to: Mutex::default(),
                calls: Mutex::default(),
            }
        }

        /// Before a change: what the test arranged.
        async fn arrive(&self, call: String) -> Result<(), AuthorityError> {
            self.calls.lock().unwrap().push(call);
            let hold = self.hold.lock().unwrap().clone();
            if let Some(s) = hold {
                s.acquire().await.unwrap().forget();
            }
            if let Some(v) = self.change_at_write.lock().unwrap().take() {
                *self.view.lock().unwrap() = v;
            }
            self.fail.lock().unwrap().take().map_or(Ok(()), Err)
        }

        fn answer<T>(&self, v: T) -> Result<T, AuthorityError> {
            match std::mem::take(&mut *self.lost_reply.lock().unwrap()) {
                true => Err(AuthorityError::Refused(409)),
                false => Ok(v),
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
            let fail = self.fail_at_show.lock().unwrap().take();
            if fail == Some(1) {
                return Err(AuthorityError::Unavailable);
            }
            *self.fail_at_show.lock().unwrap() = fail.map(|n| n - 1);
            let change = self.change_at_show.lock().unwrap().take();
            if let Some((n, v)) = change {
                match n {
                    1 => *self.view.lock().unwrap() = v,
                    _ => *self.change_at_show.lock().unwrap() = Some((n - 1, v)),
                }
            }
            let view = self.view.lock().unwrap().clone();
            let together = self.together.lock().unwrap().clone();
            if let Some(b) = together {
                b.wait().await;
                *self.together.lock().unwrap() = None;
            }
            Ok(view)
        }

        async fn approve(
            &self,
            account: Uuid,
            handle: &str,
            ticket: &str,
        ) -> Result<(bool, AccountView), AuthorityError> {
            self.arrive(format!("approve {account} {handle} {ticket}"))
                .await?;
            let mut v = self.view.lock().unwrap();
            let new = !v.approved;
            if new {
                v.approved = true;
                v.publishing = Some(!v.suspended);
                v.sources.insert("approval".into(), Some(true));
                let old = v.record.take();
                v.history.extend(old);
                v.record = Some(Approval {
                    reason: ticket.into(),
                    granted_at: 1_800_000_000,
                    removed_at: None,
                    removal_reason: None,
                });
            }
            self.answer((new, v.clone()))
        }

        async fn revoke(&self, account: Uuid, ticket: &str) -> Result<AccountView, AuthorityError> {
            self.arrive(format!("revoke {account} {ticket}")).await?;
            let mut v = self.view.lock().unwrap();
            if v.approved {
                v.approved = false;
                v.sources.insert("approval".into(), Some(false));
                v.publishing = Some(v.sources.values().any(|s| *s == Some(true)));
                let r = v.record.as_mut().unwrap();
                r.removed_at = Some(1_800_000_100);
                r.removal_reason = Some(ticket.into());
            }
            self.answer(v.clone())
        }

        async fn suspended_since(&self, _: Uuid) -> Option<i64> {
            Some(1_700_000_000)
        }
    }
}

#[cfg(test)]
#[path = "approvals_identity_tests.rs"]
mod identity_tests;
