//! HTTP surface: the viewer's report intake and the moderators' queue.
//!
//! - `POST  /moderation/v1/reports`      a signed-in viewer files a report
//! - `GET   /moderation/v1/reports`      moderators list a status queue
//! - `GET   /moderation/v1/reports/:id`  moderators read one report
//! - `PATCH /moderation/v1/reports/:id`  moderators record a response
//! - `GET    /moderation/v1/review-access`  the platform reads which
//!   attribute values are under review (same service clients as suspensions)
//! - `GET    /moderation/v1/suspensions/:subject`  the platform reads an
//!   account's publishing suspension (service CWT, arkavo-rs#93)
//! - `DELETE /moderation/v1/suspensions/:subject`  moderators lift it, with a
//!   reason; the lift is recorded, not deleted
//! - `PUT    /moderation/v1/takedowns/:policy_uuid`  moderators take a TDF
//!   policy uuid down; key release refuses it (with `MODERATION_TAKEDOWNS_TABLE`)
//! - `DELETE /moderation/v1/takedowns/:policy_uuid`  moderators lift it
//! - `GET    /moderation/v1/takedowns?state=active|lifted`  moderators list them;
//!   listed service clients (the catalog node) read the complete active list
//! - `/moderation/v1/publishing-approvals…`  moderators approve an account to
//!   publish: see [`super::approvals`]

use super::alerts::Alerts;
use super::approvals::{self, Approvals};
use super::auth::{AuthError, SessionVerifier};
use super::document;
use super::passkey::{PasskeyError, PasskeyVerifier};
use super::report::{
    Action, InvalidReport, ReportRecord, Status, StatusUpdate, VerifiedTarget, identifier,
    normalised_note,
};
use super::store::{Cursor, Inserted, Lift, ReportStore, StoreError, Suspension, SuspensionStore};
use super::takedown::{self, LiftOutcome, TakedownList, TakedownStore};
use crate::modules::authzen::cwt_subject::subject_id_bind;
use async_trait::async_trait;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get, post, put};
use axum::{Json, Router};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use nanotdf::{error, info, warn};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::HashSet;
use std::sync::Arc;
use uuid::Uuid;

/// The note is bounded in grapheme clusters, not bytes: 1,000 ZWJ family
/// emoji are about 25 KB. This leaves room for any note the viewer accepts.
const MAX_BODY_BYTES: usize = 64 * 1024;
const DEFAULT_PAGE: usize = 50;
const MAX_PAGE: usize = 100;
const NOTIFY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);
/// Longest suspension reason: identity's publishing-suspension API refuses a
/// longer `reason`, and #93's identity call sends the stored reason unchanged.
const MAX_SUSPENSION_REASON_LEN: usize = 1_024;
/// A limiter slower than this is treated as unavailable, so the report goes through.
pub(super) const LIMITER_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(500);

/// Where moderator notifications and action events go (NATS in production).
#[async_trait]
pub trait Notifier: Send + Sync {
    async fn publish(&self, subject: String, payload: Vec<u8>) -> Result<(), String>;
}

/// Counts hits on `key` in a window that starts at the first hit.
#[async_trait]
pub trait RateLimiter: Send + Sync {
    async fn hit(&self, key: &str, window_secs: u64) -> Result<u64, String>;
}

pub struct RedisRateLimiter {
    client: redis::Client,
    /// One multiplexed connection shared by all reports; dropped on error so
    /// the next report reconnects.
    conn: tokio::sync::Mutex<Option<redis::aio::MultiplexedConnection>>,
}

impl RedisRateLimiter {
    pub fn new(client: redis::Client) -> Self {
        Self {
            client,
            conn: tokio::sync::Mutex::new(None),
        }
    }

    async fn connection(&self) -> Result<redis::aio::MultiplexedConnection, String> {
        let mut cached = self.conn.lock().await;
        if let Some(c) = cached.as_ref() {
            return Ok(c.clone());
        }
        let c = self
            .client
            .get_multiplexed_async_connection()
            .await
            .map_err(|e| e.to_string())?;
        *cached = Some(c.clone());
        Ok(c)
    }
}

#[async_trait]
impl RateLimiter for RedisRateLimiter {
    async fn hit(&self, key: &str, window_secs: u64) -> Result<u64, String> {
        let mut conn = self.connection().await?;
        // SET NX EX then INCR, atomically: the key always carries an expiry.
        let result: redis::RedisResult<(u64,)> = redis::pipe()
            .atomic()
            .cmd("SET")
            .arg(key)
            .arg(0)
            .arg("EX")
            .arg(window_secs)
            .arg("NX")
            .ignore()
            .incr(key, 1)
            .query_async(&mut conn)
            .await;
        match result {
            Ok((count,)) => Ok(count),
            Err(e) => {
                *self.conn.lock().await = None;
                Err(e.to_string())
            }
        }
    }
}

pub struct ModerationState {
    pub store: Arc<dyn ReportStore>,
    pub suspensions: Arc<dyn SuspensionStore>,
    pub verifier: SessionVerifier,
    /// Checks a report's passkey signature, with `verifier`'s key set.
    pub passkeys: PasskeyVerifier,
    /// Takedowns may name one recording.
    pub recording_takedowns: bool,
    /// Where a report's note may be sealed, normalised.
    pub kas_urls: Vec<String>,
    /// Service clients that may read suspensions.
    pub suspension_readers: HashSet<String>,
    /// Required in a suspension or takedown reader's token `aud` (this server).
    pub suspension_reader_audience: String,
    /// Service clients that may list active takedowns.
    pub takedown_readers: HashSet<String>,
    pub limiter: Arc<dyn RateLimiter>,
    pub notifier: Arc<dyn Notifier>,
    /// Kept this long after a report is resolved.
    pub retention_secs: i64,
    /// Reports per account per hour; 0 disables.
    pub hourly_limit: u64,
    /// Reports per account per day; 0 disables.
    pub daily_limit: u64,
    /// NATS subject prefix, e.g. `moderation`.
    pub subject_prefix: String,
    /// `None` when `MODERATION_TAKEDOWNS_TABLE` is unset: no takedown routes,
    /// and a report's `policyId` is not taken down.
    pub takedowns: Option<Takedowns>,
    /// `None` unless `MODERATION_ALERTS=on`: no pushes.
    pub alerts: Option<Arc<Alerts>>,
    /// `None` unless `MODERATION_PUBLISHING_APPROVALS=on`: the routes are 503.
    pub approvals: Option<Approvals>,
}

/// The takedown table and this instance's in-memory list of active ones,
/// which key release reads.
#[derive(Clone)]
pub struct Takedowns {
    pub store: Arc<dyn TakedownStore>,
    pub list: Arc<TakedownList>,
    pub reader_limits: ReaderLimits,
}

/// Most items in a takedown reader's list. The catalog node treats a larger
/// answer as a failed read, so arks never sends one.
pub const MAX_READER_ITEMS: usize = 20_000;
/// Most bytes in a takedown reader's serialised answer (4 MiB), for the same reason.
pub const MAX_READER_BYTES: usize = 4 * 1024 * 1024;

/// The reader bound: over either limit the answer is a 503, never truncated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReaderLimits {
    pub max_items: usize,
    pub max_bytes: usize,
}

impl Default for ReaderLimits {
    fn default() -> Self {
        Self {
            max_items: MAX_READER_ITEMS,
            max_bytes: MAX_READER_BYTES,
        }
    }
}

pub fn router(state: Arc<ModerationState>) -> Router {
    let mut r = Router::new();
    if state.takedowns.is_some() {
        r = r
            .route("/moderation/v1/takedowns", get(list_takedowns))
            .route(
                "/moderation/v1/takedowns/:policy_uuid",
                put(put_takedown).delete(lift_takedown),
            );
    }
    r.route(
        "/moderation/v1/reports",
        post(submit_report).get(list_reports),
    )
    .route(
        "/moderation/v1/reports/:id",
        get(get_report).patch(update_report),
    )
    .route("/moderation/v1/review-access", get(review_access))
    .route("/moderation/v1/publishing-approvals", get(approvals::list))
    .route(
        "/moderation/v1/publishing-approvals/lookup",
        post(approvals::lookup),
    )
    .route(
        "/moderation/v1/publishing-approvals/actions",
        post(approvals::act),
    )
    .route(
        "/moderation/v1/suspensions/:subject",
        get(get_suspension).delete(lift_suspension),
    )
    .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
    .with_state(state)
}

/// With the intake off, the suspension route answers 503 (any method) rather
/// than 404, so a reader can tell "not configured" from "not suspended" (it
/// fails closed on both).
pub fn unconfigured_router() -> Router {
    Router::new().route(
        "/moderation/v1/suspensions/:subject",
        any(|| async { err_json(StatusCode::SERVICE_UNAVAILABLE, "moderation not configured") }),
    )
}

fn err_json(status: StatusCode, message: &str) -> Response {
    (status, Json(json!({ "error": message }))).into_response()
}

/// A 403 a moderator's app tells apart by `code`, which never changes; the
/// message may.
fn forbidden(code: &str, message: &str) -> Response {
    (
        StatusCode::FORBIDDEN,
        Json(json!({ "error": message, "code": code })),
    )
        .into_response()
}

fn auth_fail(e: AuthError) -> Response {
    match e {
        AuthError::Unauthenticated => err_json(StatusCode::UNAUTHORIZED, "sign in required"),
        AuthError::Forbidden => forbidden("not_moderator", "not a moderator"),
        AuthError::KeySet => err_json(StatusCode::SERVICE_UNAVAILABLE, "key set unavailable"),
    }
}

fn invalid(e: InvalidReport) -> Response {
    err_json(StatusCode::BAD_REQUEST, e.0)
}

fn store_fail(e: StoreError) -> Response {
    store_error(
        e,
        "report changed; read it again",
        "report store unavailable",
    )
}

fn store_error(e: StoreError, changed: &str, unavailable: &str) -> Response {
    let (status, message) = store_status(e, changed, unavailable);
    err_json(status, message)
}

/// The status and message for a store failure; an outage is logged.
fn store_status<'a>(
    e: StoreError,
    changed: &'a str,
    unavailable: &'a str,
) -> (StatusCode, &'a str) {
    match e {
        StoreError::StatusChanged => (StatusCode::CONFLICT, changed),
        StoreError::Unavailable(detail) => {
            error!("moderation {unavailable}: {detail}");
            (StatusCode::SERVICE_UNAVAILABLE, unavailable)
        }
    }
}

pub(super) fn rfc3339(ts: i64) -> String {
    chrono::DateTime::from_timestamp(ts, 0)
        .map(|d| d.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
        .unwrap_or_default()
}

/// What the viewer gets back: enough to show "sent", nothing more.
fn receipt(r: &ReportRecord) -> Value {
    json!({ "id": r.id, "status": r.status, "receivedAt": rfc3339(r.received_at) })
}

impl ModerationState {
    /// `Err(retry_after_secs)` when the reporter is over a limit. A limiter
    /// that cannot be reached lets the report through: losing a report is
    /// worse than accepting one more.
    async fn within_limits(&self, reporter: &str, now: i64) -> Result<(), u64> {
        for (window, limit) in [(3_600u64, self.hourly_limit), (86_400, self.daily_limit)] {
            if limit == 0 {
                continue;
            }
            let bucket = now as u64 / window;
            let key = format!("moderation:rl:{window}:{reporter}:{bucket}");
            match tokio::time::timeout(LIMITER_TIMEOUT, self.limiter.hit(&key, window)).await {
                Ok(Ok(n)) if n > limit => return Err(window - (now as u64 % window)),
                Ok(Ok(_)) => {}
                Ok(Err(e)) => warn!("moderation rate limiter unavailable, allowing: {e}"),
                Err(_) => warn!("moderation rate limiter timed out, allowing"),
            }
        }
        Ok(())
    }

    /// Publish within `NOTIFY_TIMEOUT`, so a stalled bus cannot hold the reply.
    async fn try_publish(&self, suffix: &str, payload: Value) -> Result<(), String> {
        let subject = format!("{}.{}", self.subject_prefix, suffix);
        let publish = self
            .notifier
            .publish(subject.clone(), payload.to_string().into_bytes());
        match tokio::time::timeout(NOTIFY_TIMEOUT, publish).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => Err(format!("notify to {subject} failed: {e}")),
            Err(_) => Err(format!("notify to {subject} timed out")),
        }
    }

    /// For alerts about a report that is already stored: a failure is logged,
    /// and the report stays in the `received` queue.
    async fn publish(&self, suffix: &str, payload: Value) {
        if let Err(e) = self.try_publish(suffix, payload).await {
            error!("moderation {e}");
        }
    }

    /// The moderator alert. It names the report and its target but carries
    /// neither the note nor the reporter; moderators read those from the store.
    async fn notify_received(&self, r: &ReportRecord) {
        self.publish(
            "reports.received",
            json!({
                "type": "report.received",
                "id": r.id,
                "reasons": r.reasons,
                "creatorSubject": r.creator_subject,
                "contentId": r.content_id,
                "payloadHash": r.payload_hash,
                "policyId": r.policy_id,
                // Unverified: the reporter names the creator.
                "fromCreator": r.from_creator,
                "receivedAt": rfc3339(r.received_at),
            }),
        )
        .await;
    }

    /// One event per action, for the services that enforce it
    /// (tdf-iroh-s3#17 takedown and suspension, authnz-rs#91 entitlement).
    /// Sent before the report is stored as actioned: if delivery fails the
    /// report is unchanged and the moderator can retry. A retry after a
    /// partial failure sends an action again, so enforcers must be idempotent.
    async fn deliver_actions(
        &self,
        r: &ReportRecord,
        target: Option<&TakedownTarget>,
    ) -> Result<(), String> {
        for action in &r.actions {
            self.try_publish(
                &format!("actions.{}", action.as_str()),
                json!({
                    "type": "report.action",
                    "action": action,
                    "reportId": r.id,
                    "creatorSubject": r.creator_subject,
                    // The account key, as in the lift event and the stored
                    // suspension: enforcers pair a suspend with its lift on it.
                    "account": r.creator_subject.as_deref().and_then(account_id),
                    "contentId": r.content_id,
                    "payloadHash": r.payload_hash,
                    "policyId": target.map(|t| &t.policy).or(r.policy_id.as_ref()),
                    "moderator": r.moderator_subject,
                    // The moderator's note, which is a suspend's reason
                    "reason": r.resolution_note,
                    "at": r.resolved_at.map(rfc3339),
                }),
            )
            .await?;
        }
        Ok(())
    }

    pub(super) async fn moderator(&self, headers: &HeaderMap) -> Result<String, AuthError> {
        self.verifier.moderator(headers).await
    }

    /// A moderator, or a listed takedown reader. A service token is checked
    /// exactly as a suspension reader's (same verifier, audience and client
    /// id rules); any other token must be a moderator's.
    async fn takedown_caller(&self, headers: &HeaderMap) -> Result<TakedownCaller, AuthError> {
        match self
            .verifier
            .service_client(
                headers,
                &self.takedown_readers,
                &self.suspension_reader_audience,
            )
            .await
        {
            Ok(_) => Ok(TakedownCaller::Reader),
            // A verified service client that is not listed.
            Err(AuthError::Forbidden) => Err(AuthError::Forbidden),
            Err(AuthError::KeySet) => Err(AuthError::KeySet),
            Err(AuthError::Unauthenticated) => {
                self.moderator(headers).await.map(TakedownCaller::Moderator)
            }
        }
    }
}

enum TakedownCaller {
    Moderator(String),
    /// A listed service client: it may only list active takedowns.
    Reader,
}

/// A takedown caller that must be a moderator: a takedown reader gets 403.
async fn takedown_moderator(
    state: &ModerationState,
    headers: &HeaderMap,
) -> Result<String, Option<AuthError>> {
    match state.takedown_caller(headers).await {
        Ok(TakedownCaller::Moderator(m)) => Ok(m),
        Ok(TakedownCaller::Reader) => Err(None),
        Err(e) => Err(Some(e)),
    }
}

/// The refusal for [`takedown_moderator`]: `None` is a takedown reader.
fn takedown_denied(e: Option<AuthError>) -> Response {
    match e {
        None => err_json(
            StatusCode::FORBIDDEN,
            "a takedown reader may only list active takedowns",
        ),
        Some(e) => auth_fail(e),
    }
}

pub async fn submit_report(
    State(state): State<Arc<ModerationState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let reporter = match state.verifier.person(&headers).await {
        Ok(s) => s,
        Err(e) => return auth_fail(e),
    };
    let document::Document {
        report,
        record: signed,
        signature,
        ..
    } = match document::parse(&body, &state.kas_urls) {
        Ok(d) if d.reporter == reporter => d,
        Ok(_) => return err_json(StatusCode::FORBIDDEN, "signed by another account"),
        Err(e) => return err_json(StatusCode::UNPROCESSABLE_ENTITY, e.0),
    };
    let now = chrono::Utc::now().timestamp();
    let record = ReportRecord::new(report, reporter, now);
    // A retry of a stored report is answered before the rate limit, so it
    // neither uses quota nor gets 429. A store outage fails here, before any
    // quota is used.
    match state.store.get(&record.id).await {
        Ok(Some(existing)) if existing.same_submission(&record) => {
            return (StatusCode::OK, Json(receipt(&existing))).into_response();
        }
        Ok(Some(_)) => return err_json(StatusCode::CONFLICT, "report id already used"),
        Ok(None) => {}
        Err(e) => return store_fail(e),
    }
    if let Err(e) = state
        .passkeys
        .verify(
            &signed,
            &signature,
            &record.reporter_subject,
            &state.verifier.keys,
            now,
        )
        .await
    {
        return match e {
            PasskeyError::Invalid(why) => {
                info!("moderation report refused: {why}");
                err_json(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "the passkey signature does not verify",
                )
            }
            PasskeyError::Refused(why) => err_json(StatusCode::FORBIDDEN, why),
            PasskeyError::Unavailable(why) => {
                error!("moderation report not checked: {why}");
                err_json(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "passkey check unavailable; try again",
                )
            }
        };
    }
    if let Err(retry_after) = state.within_limits(&record.reporter_subject, now).await {
        let mut res = err_json(StatusCode::TOO_MANY_REQUESTS, "too many reports");
        res.headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from(retry_after));
        return res;
    }
    match state.store.insert(&record).await {
        Ok(Inserted::Created) => {
            info!("moderation report received: {}", record.id);
            if let Some(alerts) = &state.alerts {
                alerts.report_received();
            }
            state.notify_received(&record).await;
            (StatusCode::CREATED, Json(receipt(&record))).into_response()
        }
        // A retry of the same report by the same reporter is acknowledged again.
        Ok(Inserted::Existing(existing)) if existing.same_submission(&record) => {
            (StatusCode::OK, Json(receipt(&existing))).into_response()
        }
        Ok(Inserted::Existing(_)) => err_json(StatusCode::CONFLICT, "report id already used"),
        Err(e) => store_fail(e),
    }
}

#[derive(Debug, Deserialize)]
pub struct ListParams {
    status: Option<String>,
    limit: Option<usize>,
    cursor: Option<String>,
    /// Only reports whose (unverified) `fromCreator` matches.
    #[serde(rename = "fromCreator")]
    from_creator: Option<bool>,
}

pub(super) fn encode_cursor(c: &Cursor) -> String {
    URL_SAFE_NO_PAD.encode(serde_json::to_vec(c).unwrap_or_default())
}

/// A cursor is only ever one this server issued: a stored report ID (the
/// canonical UUID) and a receive time. Anything else is the client's error,
/// not the store's.
pub(super) fn decode_cursor(s: &str) -> Option<Cursor> {
    let bytes = URL_SAFE_NO_PAD.decode(s).ok()?;
    let c: Cursor = serde_json::from_slice(&bytes).ok()?;
    let canonical = report_key(&c.id)?;
    (canonical == c.id && c.received_at >= 0).then_some(c)
}

pub async fn list_reports(
    State(state): State<Arc<ModerationState>>,
    headers: HeaderMap,
    Query(params): Query<ListParams>,
) -> Response {
    if let Err(e) = state.moderator(&headers).await {
        return auth_fail(e);
    }
    let status = match params.status.as_deref() {
        None => Status::Received,
        Some(s) => match Status::parse(s) {
            Some(st) => st,
            None => return err_json(StatusCode::BAD_REQUEST, "unknown status"),
        },
    };
    let limit = params.limit.unwrap_or(DEFAULT_PAGE).clamp(1, MAX_PAGE);
    let after = match params.cursor.as_deref() {
        None => None,
        Some(c) => match decode_cursor(c) {
            Some(c) => Some(c),
            None => return err_json(StatusCode::BAD_REQUEST, "invalid cursor"),
        },
    };
    match state
        .store
        .list(status, limit, after, params.from_creator)
        .await
    {
        Ok((reports, next)) => Json(json!({
            "reports": reports.iter().map(ReportRecord::moderator_view).collect::<Vec<_>>(),
            "nextCursor": next.as_ref().map(encode_cursor),
        }))
        .into_response(),
        Err(e) => store_fail(e),
    }
}

/// Report IDs are stored in the UUID's lowercase hyphenated form.
fn report_key(id: &str) -> Option<String> {
    Uuid::parse_str(id).ok().map(|u| u.to_string())
}

pub async fn get_report(
    State(state): State<Arc<ModerationState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    if let Err(e) = state.moderator(&headers).await {
        return auth_fail(e);
    }
    let Some(key) = report_key(&id) else {
        return err_json(StatusCode::NOT_FOUND, "no such report");
    };
    match state.store.get(&key).await {
        Ok(Some(r)) => Json(r.moderator_view()).into_response(),
        Ok(None) => err_json(StatusCode::NOT_FOUND, "no such report"),
        Err(e) => store_fail(e),
    }
}

pub async fn update_report(
    State(state): State<Arc<ModerationState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let moderator = match state.moderator(&headers).await {
        Ok(m) => m,
        Err(e) => return auth_fail(e),
    };
    let Some(key) = report_key(&id) else {
        return err_json(StatusCode::NOT_FOUND, "no such report");
    };
    let update: StatusUpdate = match serde_json::from_slice(&body) {
        Ok(u) => u,
        Err(_) => return err_json(StatusCode::BAD_REQUEST, "invalid update"),
    };
    let current = match state.store.get(&key).await {
        Ok(Some(r)) => r,
        Ok(None) => return err_json(StatusCode::NOT_FOUND, "no such report"),
        Err(e) => return store_fail(e),
    };
    // A moderator never decides a report they filed, or one about their own
    // account, whatever the response.
    let me = account_id(&moderator).unwrap_or_else(|| moderator.clone());
    let reporter = account_id(&current.reporter_subject);
    let creator = current.creator_subject.as_deref().and_then(account_id);
    if reporter.as_deref() == Some(me.as_str()) {
        return forbidden(
            "own_report",
            "a moderator can't respond to their own report",
        );
    }
    if creator.as_deref() == Some(me.as_str()) {
        return forbidden(
            "own_account",
            "a moderator can't respond to a report about their own account",
        );
    }
    // A suspend carries its own reason in this request; a note left by an
    // earlier response doesn't count.
    // Only an actioned response takes actions; `apply` reports any other misuse.
    let suspending = update.status == Status::Actioned && update.actions.contains(&Action::Suspend);
    let reason = update
        .note
        .as_deref()
        .map(normalised_note)
        .filter(|n| !n.is_empty());
    if suspending {
        match &reason {
            None => return err_json(StatusCode::BAD_REQUEST, "suspend requires a note"),
            Some(r) if r.chars().count() > MAX_SUSPENSION_REASON_LEN => {
                return err_json(
                    StatusCode::BAD_REQUEST,
                    "a suspend note is at most 1024 characters",
                );
            }
            Some(_) => {}
        }
    }
    let now = chrono::Utc::now().timestamp();
    let verified = update.verified_target.clone();
    let mut next = match update.apply(&current, &moderator, now) {
        Ok(n) => n,
        Err(e) if current.status.is_terminal() => return err_json(StatusCode::CONFLICT, e.0),
        Err(e) => return invalid(e),
    };
    if next.status.is_terminal() {
        next.expires_at = Some(now.saturating_add(state.retention_secs));
    }
    // A suspension is stored in the same atomic write as the actioned report,
    // after the action events are delivered: an account is never suspended by
    // a report that wasn't actioned, and a failed or raced PATCH changes nothing.
    let suspension = if suspending {
        // `apply` already requires a creator; a subject that is only the
        // `arkavo:` prefix names no account, and suspending nothing must not pass.
        let Some(subject) = creator else {
            return err_json(
                StatusCode::BAD_REQUEST,
                "suspend requires a usable creator subject",
            );
        };
        Some(Suspension {
            subject,
            since: now,
            report_id: next.id.clone(),
            moderator: moderator.clone(),
            reason: reason.unwrap_or_default(),
            lifted: None,
        })
    } else {
        None
    };
    let target = if next.actions.contains(&Action::Takedown) {
        match takedown_target(&state, &next, verified).await {
            Ok(t) => t,
            Err(refusal) => return *refusal,
        }
    } else {
        None
    };
    if let Err(e) = state.deliver_actions(&next, target.as_ref()).await {
        error!("moderation report {}: {e}; report left unchanged", next.id);
        return err_json(
            StatusCode::SERVICE_UNAVAILABLE,
            "action not delivered; the report is unchanged, try again",
        );
    }
    // The takedown is recorded before the report is stored as actioned: if it fails the report is unchanged
    // and the moderator retries. A write that ran out of time may still have been stored. A retry for the same report leaves an active
    // takedown as it is (no second history entry).
    let mut recorded: Option<String> = None;
    if let Some(TakedownTarget { policy, recording }) = target {
        let policy = policy.as_str();
        match &state.takedowns {
            Some(t) => {
                let reason = next
                    .resolution_note
                    .as_deref()
                    .map(|n| n.chars().take(takedown::MAX_REASON_LEN).collect())
                    .unwrap_or_else(|| format!("report {}", next.id));
                let origin = takedown::Origin {
                    report_id: Some(next.id.clone()),
                    payload_hash: next.payload_hash.clone(),
                    report_reasons: Some(next.reasons.clone()),
                    recording,
                };
                match takedown::take_down_by(
                    t.store.as_ref(),
                    policy,
                    &moderator,
                    now,
                    &reason,
                    &origin,
                )
                .await
                {
                    Ok(item) => {
                        t.list.apply(&item);
                        recorded = Some(policy.to_string());
                        info!(
                            "moderation takedown policy={policy} recorded (report {})",
                            next.id
                        );
                    }
                    Err(e) => {
                        error!(
                            "moderation report {}: takedown policy={policy} may not have been recorded: {e:?}; report left unchanged",
                            next.id
                        );
                        return err_json(
                            StatusCode::SERVICE_UNAVAILABLE,
                            "the takedown may not have been recorded; the report is unchanged, try again",
                        );
                    }
                }
            }
            None => warn!(
                "moderation report {}: takedowns are off; policy={policy} not taken down",
                next.id
            ),
        }
    }
    let stored = match &suspension {
        Some(s) => state
            .suspensions
            .suspend_with_report(s, &next, (&current).into())
            .await
            .map(Some),
        None => state
            .store
            .update(&next, (&current).into())
            .await
            .map(|_| None),
    };
    match stored {
        Ok(Some(created)) => info!(
            "moderation suspension (report {}): {}",
            next.id,
            if created {
                "recorded"
            } else {
                "already suspended"
            }
        ),
        Ok(None) => {}
        Err(e) => {
            let Some(policy) = recorded else {
                return store_fail(e);
            };
            // The takedown stands even though the report did not change: say
            // so, so the moderator does not think the content is still up.
            let (status, message) = store_status(
                e,
                "report changed; read it again",
                "report store unavailable",
            );
            warn!(
                "report {}: takedown recorded but report update failed ({})",
                next.id,
                status.as_u16()
            );
            return (
                status,
                Json(json!({
                    "error": message,
                    "takedown": "recorded",
                    "policyId": policy,
                })),
            )
                .into_response();
        }
    }
    info!(
        "moderation report {} {} -> {}",
        next.id,
        current.status.as_str(),
        next.status.as_str()
    );
    Json(next.moderator_view()).into_response()
}

const UNVERIFIED_TARGET: &str = "takedown requires a verified target; the report is unchanged";

/// What an actioned `takedown` takes down.
struct TakedownTarget {
    policy: String,
    /// `None`: the whole policy uuid.
    recording: Option<takedown::Recording>,
}

/// The takedown a response asks for. What a report says about its content is
/// the reporter's word, so a takedown needs either the recording the moderator
/// opened (`verifiedTarget`, matching the report) or a policy uuid a moderator
/// already took down as a whole. `None`: takedowns are off and the report names
/// no policy uuid; the action event is all there is.
async fn takedown_target(
    state: &ModerationState,
    report: &ReportRecord,
    verified: Option<VerifiedTarget>,
) -> Result<Option<TakedownTarget>, Box<Response>> {
    let refuse = |status, why| Box::new(err_json(status, why));
    let conflict = || refuse(StatusCode::CONFLICT, UNVERIFIED_TARGET);
    if let Some(v) = verified {
        if !state.recording_takedowns {
            return Err(refuse(
                StatusCode::CONFLICT,
                "takedowns of one recording are off; the report is unchanged",
            ));
        }
        let Some(policy) = crate::modules::license::tdf_policy::hyphenated_uuid(&v.policy_id)
        else {
            return Err(refuse(StatusCode::BAD_REQUEST, "invalid policyId"));
        };
        let bindings: Option<Vec<String>> = v
            .policy_bindings
            .iter()
            .map(|b| takedown::binding_bytes(b).map(|b| STANDARD.encode(b)))
            .collect();
        let policy_bindings = match bindings {
            Some(b) if (1..=takedown::MAX_POLICY_BINDINGS).contains(&b.len()) => b,
            _ => return Err(refuse(StatusCode::BAD_REQUEST, "invalid policyBindings")),
        };
        if report.payload_hash.as_deref() != Some(v.payload_hash.as_str())
            || report
                .policy_id
                .as_deref()
                .is_some_and(|p| !p.eq_ignore_ascii_case(&policy))
        {
            return Err(conflict());
        }
        return Ok(Some(TakedownTarget {
            policy,
            recording: Some(takedown::Recording {
                payload_hash: v.payload_hash,
                policy_bindings,
            }),
        }));
    }
    let Some(t) = &state.takedowns else {
        return Ok(report.policy_id.clone().map(|policy| TakedownTarget {
            policy,
            recording: None,
        }));
    };
    let Some(policy) = report.policy_id.clone() else {
        return Err(conflict());
    };
    match t.store.get(&policy).await {
        Ok(Some((item, _))) if item.is_active() && item.scope == takedown::SCOPE_ALL => {
            Ok(Some(TakedownTarget {
                policy,
                recording: None,
            }))
        }
        Ok(_) => Err(conflict()),
        Err(e) => Err(Box::new(takedown_fail(e))),
    }
}

/// Most values `GET /moderation/v1/review-access` answers with; the platform
/// refuses a longer list.
const MAX_REVIEW_ACCESS: usize = 4_096;

/// `GET /moderation/v1/review-access`, for the platform's `moderator-review`
/// source: the attribute values that reports in `reviewing` name, each with
/// one such report. Complete or a 503, never partial.
pub async fn review_access(
    State(state): State<Arc<ModerationState>>,
    headers: HeaderMap,
) -> Response {
    if let Err(refusal) = suspension_reader(&state, &headers).await {
        return *refusal;
    }
    let mut seen = HashSet::new();
    let mut attributes = Vec::new();
    let mut after = None;
    loop {
        let (reports, next) = match state
            .store
            .list(Status::Reviewing, MAX_PAGE, after, None)
            .await
        {
            Ok(page) => page,
            Err(e) => return store_fail(e),
        };
        for r in &reports {
            for fqn in &r.review_attributes {
                if seen.insert(fqn.clone()) {
                    attributes.push(json!({ "fqn": fqn, "reportId": r.id }));
                }
            }
        }
        if attributes.len() > MAX_REVIEW_ACCESS {
            error!("moderation review access: over {MAX_REVIEW_ACCESS} values");
            return err_json(StatusCode::SERVICE_UNAVAILABLE, "too many open reviews");
        }
        match next {
            Some(c) => after = Some(c),
            None => return Json(json!({ "attributes": attributes })).into_response(),
        }
    }
}

/// The key for an account: its token `sub` without the `arkavo:` prefix, and a
/// UUID in its lowercase hyphenated form, so `arkavo:<UUID>` and `<uuid>` name
/// the same account. `None` when the subject fails the report identifier rules
/// (empty, over 256 bytes, whitespace or control characters) or is only the
/// prefix.
pub(super) fn account_id(subject: &str) -> Option<String> {
    let subject = identifier(Some(subject.to_string()), "invalid subject")
        .ok()
        .flatten()?;
    let key = subject_id_bind(&subject);
    if key.is_empty() {
        return None;
    }
    // Only the hyphenated form folds case; braced, URN and simple spellings stay
    // as they are, distinct from the account they resemble.
    let hyphenated = key.len() == 36 && Uuid::parse_str(key).is_ok();
    Some(if hyphenated {
        key.to_ascii_lowercase()
    } else {
        key.to_string()
    })
}

fn suspension_fail(e: StoreError) -> Response {
    store_error(
        e,
        "suspension changed; try again",
        "suspension store unavailable",
    )
}

/// The platform: a listed suspension reader's service token.
async fn suspension_reader(
    state: &ModerationState,
    headers: &HeaderMap,
) -> Result<(), Box<Response>> {
    let refuse = |status, why| Box::new(err_json(status, why));
    match state
        .verifier
        .service_client(
            headers,
            &state.suspension_readers,
            &state.suspension_reader_audience,
        )
        .await
    {
        Ok(_) => Ok(()),
        Err(AuthError::Unauthenticated) => Err(refuse(
            StatusCode::UNAUTHORIZED,
            "service credential required",
        )),
        Err(AuthError::Forbidden) => Err(refuse(StatusCode::FORBIDDEN, "not a suspension reader")),
        Err(e) => Err(Box::new(auth_fail(e))),
    }
}

/// `GET /moderation/v1/suspensions/:subject`, for the platform's
/// `constraints.publishing_status` (opentdf-platform#59). Not suspended is a
/// 200 with `suspended: false`, never a 404.
pub async fn get_suspension(
    State(state): State<Arc<ModerationState>>,
    headers: HeaderMap,
    Path(subject): Path<String>,
) -> Response {
    if let Err(refusal) = suspension_reader(&state, &headers).await {
        return *refusal;
    }
    let Some(key) = account_id(&subject) else {
        return err_json(StatusCode::BAD_REQUEST, "invalid subject");
    };
    match state.suspensions.get(&key).await {
        Ok(Some(s)) if s.is_active() => Json(json!({
            "subject": subject,
            "suspended": true,
            "since": rfc3339(s.since),
            "reportId": s.report_id,
        }))
        .into_response(),
        Ok(_) => Json(json!({ "subject": subject, "suspended": false })).into_response(),
        Err(e) => suspension_fail(e),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LiftRequest {
    reason: String,
}

/// `DELETE /moderation/v1/suspensions/:subject` with `{"reason"}`: a moderator
/// lifts an account's suspension. The lift is recorded on the suspension, not
/// deleted. Idempotent; `lifted` says whether there was an active one.
pub async fn lift_suspension(
    State(state): State<Arc<ModerationState>>,
    headers: HeaderMap,
    Path(subject): Path<String>,
    body: Bytes,
) -> Response {
    let moderator = match state.moderator(&headers).await {
        Ok(m) => m,
        Err(e) => return auth_fail(e),
    };
    let Some(account) = account_id(&subject) else {
        return err_json(StatusCode::BAD_REQUEST, "invalid subject");
    };
    if Some(account.as_str()) == account_id(&moderator).as_deref() {
        return forbidden("own_account", "a moderator can't lift their own suspension");
    }
    let reason = match serde_json::from_slice::<LiftRequest>(&body) {
        Ok(r) => normalised_note(&r.reason),
        Err(_) => return err_json(StatusCode::BAD_REQUEST, "lift requires a reason"),
    };
    if reason.is_empty() || reason.chars().count() > MAX_SUSPENSION_REASON_LEN {
        return err_json(StatusCode::BAD_REQUEST, "lift requires a reason");
    }
    let lift = Lift {
        at: chrono::Utc::now().timestamp(),
        moderator: moderator.clone(),
        reason,
    };
    // The lift event always goes out first, even with nothing stored to lift, so
    // a suspension an enforcer holds without an arks record (a suspend whose
    // store write failed) can still be undone. The stored lift then applies only
    // to the suspension version read here: if another moderator changed it in
    // between, 409, and a retry announces again.
    let current = match state.suspensions.history(&account).await {
        Ok(h) => h.filter(|(h, _)| h.current.is_active()),
        Err(e) => return suspension_fail(e),
    };
    let event = json!({
        "type": "suspension.lift",
        "action": "lift",
        "creatorSubject": subject,
        "account": account,
        "reportId": current.as_ref().map(|(h, _)| h.current.report_id.clone()),
        "moderator": moderator,
        "reason": lift.reason,
        "at": rfc3339(lift.at),
    });
    if let Err(e) = state.try_publish("actions.lift", event).await {
        error!("moderation lift not delivered: {e}; suspension unchanged");
        return err_json(
            StatusCode::SERVICE_UNAVAILABLE,
            "lift not delivered; the suspension is unchanged, try again",
        );
    }
    let Some((history, version)) = current else {
        return Json(json!({ "subject": subject, "suspended": false, "lifted": false }))
            .into_response();
    };
    // The lift itself (who, when, why) is the stored record; the log names the
    // suspension by its report.
    let report_id = history.current.report_id.clone();
    if let Err(e) = state.suspensions.lift(history, version, &lift).await {
        return suspension_fail(e);
    }
    info!("moderation suspension from report {report_id} lifted");
    Json(json!({ "subject": subject, "suspended": false, "lifted": true })).into_response()
}

fn takedown_fail(e: StoreError) -> Response {
    store_error(
        e,
        "takedown changed; try again",
        "takedown store unavailable",
    )
}

#[derive(Debug, Deserialize)]
pub struct TakedownListParams {
    state: Option<String>,
}

/// The takedown routes are mounted only with takedowns configured.
fn takedowns(state: &ModerationState) -> &Takedowns {
    state
        .takedowns
        .as_ref()
        .expect("takedown routes are mounted only with takedowns on")
}

/// A takedown or lift reason: required, normalised like a note, at most
/// 1,024 characters.
fn takedown_reason(raw: &str) -> Option<String> {
    let r = normalised_note(raw);
    (!r.is_empty() && r.chars().count() <= takedown::MAX_REASON_LEN).then_some(r)
}

/// `GET /moderation/v1/takedowns?state=active|lifted` (default `active`).
pub async fn list_takedowns(
    State(state): State<Arc<ModerationState>>,
    headers: HeaderMap,
    Query(params): Query<TakedownListParams>,
) -> Response {
    let caller = match state.takedown_caller(&headers).await {
        Ok(c) => c,
        Err(e) => return auth_fail(e),
    };
    let wanted = match params.state.as_deref() {
        None => takedown::State::Active,
        Some(s) => match takedown::State::parse(s) {
            Some(st) => st,
            None => return err_json(StatusCode::BAD_REQUEST, "unknown state"),
        },
    };
    if let TakedownCaller::Reader = caller {
        if wanted != takedown::State::Active {
            return err_json(
                StatusCode::FORBIDDEN,
                "a takedown reader may only list active takedowns",
            );
        }
        let t = takedowns(&state);
        return reader_list(t.store.as_ref(), t.reader_limits).await;
    }
    match takedowns(&state).store.scan(Some(wanted)).await {
        Ok(items) => Json(json!({ "takedowns": items })).into_response(),
        Err(e) => takedown_fail(e),
    }
}

/// The reader's view: the complete active list from a fresh scan, never the
/// in-memory map, sorted by policy uuid. Only what an enforcer needs: no
/// history, no moderator, no free-text reason. A scan that cannot finish is
/// a 503, never a partial list, because the reader treats absence as a lift.
/// A `recording` takedown is left out: the reader blocks whole uuids.
async fn reader_list(store: &dyn TakedownStore, limits: ReaderLimits) -> Response {
    let mut items = match takedown::scan_active(store).await {
        Ok(items) => items,
        Err(e) => return takedown_fail(e),
    };
    items.sort_by(|a, b| a.policy_uuid.cmp(&b.policy_uuid));
    let takedowns: Vec<Value> = items
        .iter()
        .filter(|t| t.is_active() && t.scope != takedown::SCOPE_RECORDING)
        .map(|t| {
            let mut v = json!({ "policyId": t.policy_uuid, "decidedAt": t.since });
            if let Some(r) = &t.report_id {
                v["reportId"] = json!(r);
            }
            if let Some(h) = &t.payload_hash {
                v["payloadHash"] = json!(h);
            }
            if let Some(r) = &t.report_reasons {
                v["reportReasons"] = json!(r);
            }
            v
        })
        .collect();
    let count = takedowns.len();
    let body = json!({ "complete": true, "takedowns": takedowns }).to_string();
    // Over the bound the reader would reject the answer anyway; a 503 keeps
    // its previous list, where a truncated one would read as lifts.
    if count > limits.max_items || body.len() > limits.max_bytes {
        error!(
            "takedown reader list exceeds the reader bound ({count} items, {} bytes)",
            body.len()
        );
        return takedown_fail(StoreError::Unavailable(
            "takedown reader list exceeds the reader bound".into(),
        ));
    }
    (
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        )],
        body,
    )
        .into_response()
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TakedownRequest {
    reason: String,
    #[serde(default)]
    report_id: Option<String>,
}

/// `PUT /moderation/v1/takedowns/:policy_uuid` with `{reason, reportId?}`.
/// 200 with the item; taking down an active uuid again appends its history.
pub async fn put_takedown(
    State(state): State<Arc<ModerationState>>,
    headers: HeaderMap,
    Path(policy_uuid): Path<String>,
    body: Bytes,
) -> Response {
    let moderator = match takedown_moderator(&state, &headers).await {
        Ok(m) => m,
        Err(e) => return takedown_denied(e),
    };
    let Some(policy) = takedown::strict_uuid(&policy_uuid) else {
        return err_json(StatusCode::BAD_REQUEST, "invalid policy uuid");
    };
    let req = match serde_json::from_slice::<TakedownRequest>(&body) {
        Ok(r) => r,
        Err(_) => return err_json(StatusCode::BAD_REQUEST, "takedown requires a reason"),
    };
    let Some(reason) = takedown_reason(&req.reason) else {
        return err_json(StatusCode::BAD_REQUEST, "takedown requires a reason");
    };
    let report_id = match req.report_id.as_deref() {
        None => None,
        Some(r) => match report_key(r) {
            Some(k) => Some(k),
            None => return err_json(StatusCode::BAD_REQUEST, "invalid reportId"),
        },
    };
    let t = takedowns(&state);
    let now = chrono::Utc::now().timestamp();
    match takedown::take_down(
        t.store.as_ref(),
        &policy,
        &moderator,
        now,
        &reason,
        report_id.as_deref(),
    )
    .await
    {
        Ok(item) => {
            t.list.apply(&item);
            info!("moderation takedown policy={policy} recorded");
            Json(item).into_response()
        }
        Err(e) => takedown_fail(e),
    }
}

/// `DELETE /moderation/v1/takedowns/:policy_uuid` with `{"reason"}`: the lift
/// is recorded on the item, never deleted. 404 when the uuid was never taken
/// down; an already lifted item is returned unchanged.
pub async fn lift_takedown(
    State(state): State<Arc<ModerationState>>,
    headers: HeaderMap,
    Path(policy_uuid): Path<String>,
    body: Bytes,
) -> Response {
    let moderator = match takedown_moderator(&state, &headers).await {
        Ok(m) => m,
        Err(e) => return takedown_denied(e),
    };
    let Some(policy) = takedown::strict_uuid(&policy_uuid) else {
        return err_json(StatusCode::BAD_REQUEST, "invalid policy uuid");
    };
    let reason = match serde_json::from_slice::<LiftRequest>(&body) {
        Ok(r) => takedown_reason(&r.reason),
        Err(_) => None,
    };
    let Some(reason) = reason else {
        return err_json(StatusCode::BAD_REQUEST, "lift requires a reason");
    };
    let t = takedowns(&state);
    let now = chrono::Utc::now().timestamp();
    match takedown::lift(t.store.as_ref(), &policy, &moderator, now, &reason).await {
        Ok(LiftOutcome::NotFound) => err_json(StatusCode::NOT_FOUND, "no such takedown"),
        Ok(LiftOutcome::AlreadyLifted(item)) => {
            t.list.apply(&item);
            Json(item).into_response()
        }
        Ok(LiftOutcome::Lifted(item)) => {
            t.list.apply(&item);
            info!("moderation takedown policy={policy} lifted");
            Json(item).into_response()
        }
        Err(e) => takedown_fail(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::modules::authzen::cose_keys::CoseKeyCache;
    use crate::modules::authzen::cwt_verify::test_support::{keypair, mint, mint_map};
    use crate::modules::moderation::alerts::memory::{MemoryPhones, RecordingPusher};
    use crate::modules::moderation::approvals::Turns;
    use crate::modules::moderation::approvals::memory::{FakeAuthority, MemoryAudit};
    use crate::modules::moderation::document::test_support::{KAS, policy, record, seal};
    use crate::modules::moderation::passkey::Status as PasskeyStatus;
    use crate::modules::moderation::passkey::test_support::{FakeStatus, encode, sign};
    use crate::modules::moderation::store::memory::{MemoryReportStore, MemorySuspensionStore};
    use crate::modules::moderation::takedown::memory::MemoryTakedownStore;
    use axum::body::Body;
    use axum::http::Request;
    use ciborium::value::Value as Cbor;
    use std::collections::HashMap;
    use std::sync::Mutex;
    use tower::ServiceExt;

    const ISS: &str = "https://identity.arkavo.net";
    const KID: &[u8] = b"kid-1";
    const VIEWER: &str = "11111111-1111-1111-1111-111111111111";
    const MODERATOR: &str = "22222222-2222-2222-2222-222222222222";
    const PAYLOAD_HASH: &str = "4f8a0c1e2b3d4f5a6b7c8d9e0f1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c";
    const REPORT_ID: &str = "6F9619FF-8B86-D011-B42D-00C04FC964FF";

    /// Published events, and whether the bus is down.
    #[derive(Default)]
    struct Recorder(Mutex<Vec<(String, Value)>>, Mutex<bool>);

    #[async_trait]
    impl Notifier for Recorder {
        async fn publish(&self, subject: String, payload: Vec<u8>) -> Result<(), String> {
            if *self.1.lock().unwrap() {
                return Err("bus down".into());
            }
            let v = serde_json::from_slice(&payload).unwrap();
            self.0.lock().unwrap().push((subject, v));
            Ok(())
        }
    }

    #[derive(Default)]
    struct Counter(Mutex<HashMap<String, u64>>, Mutex<bool>, Mutex<bool>);

    #[async_trait]
    impl RateLimiter for Counter {
        async fn hit(&self, key: &str, _window: u64) -> Result<u64, String> {
            if *self.1.lock().unwrap() {
                return Err("down".into());
            }
            if *self.2.lock().unwrap() {
                std::future::pending::<()>().await;
            }
            let mut m = self.0.lock().unwrap();
            let n = m.entry(key.to_string()).or_default();
            *n += 1;
            Ok(*n)
        }
    }

    struct Harness {
        app: Router,
        store: Arc<MemoryReportStore>,
        suspensions: Arc<MemorySuspensionStore>,
        notes: Arc<Recorder>,
        limiter: Arc<Counter>,
        takedown_store: Arc<MemoryTakedownStore>,
        takedown_list: Arc<TakedownList>,
        phones: Arc<MemoryPhones>,
        pusher: Arc<RecordingPusher>,
        alerts: Arc<Alerts>,
        passkey_status: FakeStatus,
        authority: Arc<FakeAuthority>,
        audit: Arc<MemoryAudit>,
        turns: Turns,
    }

    const READER: &str = "opentdf-platform";
    const NODE: &str = "catalog-node";
    const PLATFORM_AUD: &str = "https://platform.arkavo.net";

    fn harness(hourly: u64) -> Harness {
        harness_with(hourly, true)
    }

    fn harness_with(hourly: u64, with_takedowns: bool) -> Harness {
        harness_limited(hourly, with_takedowns, ReaderLimits::default())
    }

    fn harness_limited(hourly: u64, with_takedowns: bool, reader_limits: ReaderLimits) -> Harness {
        let passkey_status = FakeStatus::held(VIEWER);
        let authority = Arc::new(FakeAuthority::new(CREATOR));
        let audit = Arc::new(MemoryAudit::default());
        let turns = Turns::default();
        let (_, vk) = keypair();
        let takedown_store = Arc::new(MemoryTakedownStore::default());
        let takedown_list = Arc::new(TakedownList::default());
        let store = Arc::new(MemoryReportStore::default());
        let notes = Arc::new(Recorder::default());
        let limiter = Arc::new(Counter::default());
        let suspensions = Arc::new(MemorySuspensionStore::with_reports(store.clone()));
        let phones = Arc::new(MemoryPhones::default());
        let pusher = Arc::new(RecordingPusher::default());
        let alerts = Arc::new(Alerts::new(store.clone(), phones.clone(), pusher.clone()));
        let state = Arc::new(ModerationState {
            store: store.clone(),
            suspensions: suspensions.clone(),
            passkeys: PasskeyVerifier::new(ISS, Box::new(passkey_status.clone())).unwrap(),
            recording_takedowns: true,
            kas_urls: vec![KAS.into()],
            suspension_readers: HashSet::from([READER.to_string()]),
            suspension_reader_audience: PLATFORM_AUD.into(),
            takedown_readers: HashSet::from([NODE.to_string()]),
            verifier: SessionVerifier {
                issuer: ISS.into(),
                audience: "arkavo".into(),
                platform_audience: PLATFORM_AUD.into(),
                keys: CoseKeyCache::offline_with(vec![(KID.to_vec(), vk)]),
            },
            limiter: limiter.clone(),
            notifier: notes.clone(),
            retention_secs: 365 * 86_400,
            hourly_limit: hourly,
            daily_limit: 100,
            subject_prefix: "moderation".into(),
            takedowns: with_takedowns.then(|| Takedowns {
                store: takedown_store.clone(),
                list: takedown_list.clone(),
                reader_limits,
            }),
            alerts: Some(alerts.clone()),
            approvals: Some(Approvals {
                authority: authority.clone(),
                audit: audit.clone(),
                turns: turns.clone(),
            }),
        });
        Harness {
            app: router(state),
            store,
            suspensions,
            notes,
            limiter,
            takedown_store,
            takedown_list,
            phones,
            pusher,
            alerts,
            passkey_status,
            authority,
            audit,
            turns,
        }
    }

    // ---- Signed reports ----

    const SIGNED_ID: &str = "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d";
    const CREATOR: &str = "33333333-3333-3333-3333-333333333333";

    fn signed(sub: &str) -> Value {
        let mut r = record(sub, SIGNED_ID);
        r["creator"] = json!(CREATOR);
        seal(sub, r, &policy(SIGNED_ID))
    }

    impl Harness {
        /// Another state over the same stores, to change a setting.
        fn state(&self) -> ModerationState {
            let (_, vk) = keypair();
            ModerationState {
                store: self.store.clone(),
                suspensions: self.suspensions.clone(),
                verifier: SessionVerifier {
                    issuer: ISS.into(),
                    audience: "arkavo".into(),
                    platform_audience: PLATFORM_AUD.into(),
                    keys: CoseKeyCache::with_static_keys(vec![(KID.to_vec(), vk)]),
                },
                passkeys: PasskeyVerifier::new(ISS, Box::new(self.passkey_status.clone())).unwrap(),
                recording_takedowns: true,
                kas_urls: vec![KAS.into()],
                suspension_readers: HashSet::from([READER.to_string()]),
                suspension_reader_audience: PLATFORM_AUD.into(),
                takedown_readers: HashSet::from([NODE.to_string()]),
                limiter: self.limiter.clone(),
                notifier: self.notes.clone(),
                retention_secs: 365 * 86_400,
                hourly_limit: 20,
                daily_limit: 100,
                subject_prefix: "moderation".into(),
                takedowns: Some(Takedowns {
                    store: self.takedown_store.clone(),
                    list: self.takedown_list.clone(),
                    reader_limits: ReaderLimits::default(),
                }),
                alerts: None,
                approvals: None,
            }
        }
    }

    async fn post(h: &Harness, sub: &str, body: Value) -> (StatusCode, Value) {
        let uri = "/moderation/v1/reports";
        let (status, _, v) = call(&h.app, "POST", uri, Some(&token(sub)), Some(body)).await;
        (status, v)
    }

    async fn patch(h: &Harness, body: Value) -> (StatusCode, Value) {
        let uri = format!("/moderation/v1/reports/{SIGNED_ID}");
        let (status, _, v) = call(&h.app, "PATCH", &uri, Some(&token(MODERATOR)), Some(body)).await;
        (status, v)
    }

    #[tokio::test]
    async fn a_signed_report_is_kept_whole_and_shown_without_the_reporter() {
        let h = harness(20);
        let doc = signed(VIEWER);
        assert_eq!(post(&h, VIEWER, doc.clone()).await.0, StatusCode::CREATED);
        // The same bytes again: the stored receipt, even with identity down.
        h.passkey_status.set(Err("down".into()));
        assert_eq!(post(&h, VIEWER, doc.clone()).await.0, StatusCode::OK);
        let stored = h.store.records.lock().unwrap()[SIGNED_ID].clone();
        assert_eq!(stored.signed.unwrap().document, doc.to_string());
        assert_eq!(stored.reporter_subject, VIEWER);

        let one = format!("/moderation/v1/reports/{SIGNED_ID}");
        let t = token(MODERATOR);
        let shown = call(&h.app, "GET", &one, Some(&t), None).await.2;
        let listed = call(&h.app, "GET", "/moderation/v1/reports", Some(&t), None)
            .await
            .2;
        assert_eq!(listed["reports"][0], shown);
        assert_eq!(shown["kind"], "recording");
        assert_eq!(shown["document"]["payload"], doc["payload"]);
        assert_eq!(
            shown["document"]["manifest"]["encryptionInformation"],
            doc["manifest"]["encryptionInformation"]
        );
        assert!(!shown.to_string().contains(VIEWER));
        assert!(shown["document"]["manifest"].get("assertions").is_none());
        // Nor in the answer to a response.
        let (status, v) = patch(&h, json!({"status": "reviewing"})).await;
        assert_eq!(status, StatusCode::OK);
        assert!(!v.to_string().contains(VIEWER));

        // Another record under the same id is a conflict.
        let mut r = record(VIEWER, SIGNED_ID);
        r["reasons"] = json!(["spam"]);
        let changed = seal(VIEWER, r, &policy(SIGNED_ID));
        assert_eq!(post(&h, VIEWER, changed).await.0, StatusCode::CONFLICT);
        // Not a document: a bare JSON report, and no JSON at all.
        let plain = json!({"id": REPORT_ID, "reasons": ["spam"], "blockUser": false,
            "timestamp": "2026-10-02T12:00:00Z"});
        for body in [plain, json!("x")] {
            let status = post(&h, VIEWER, body).await.0;
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        }
    }

    #[tokio::test]
    async fn a_report_whose_signature_does_not_hold_is_not_stored() {
        let h = harness(1);
        // Someone else's signed report under my session.
        assert_eq!(
            post(&h, VIEWER, signed(CREATOR)).await.0,
            StatusCode::FORBIDDEN
        );
        // My record under someone else's passkey.
        let mut theirs = signed(VIEWER);
        let value = theirs["manifest"]["assertions"][0]["statement"]["value"].clone();
        let sig = encode(&sign(CREATOR, value.as_str().unwrap().as_bytes()));
        theirs["manifest"]["assertions"][0]["binding"]["signature"] = json!(sig);
        assert_eq!(post(&h, VIEWER, theirs).await.0, StatusCode::FORBIDDEN);
        // A record changed after signing.
        let mut edited = signed(VIEWER);
        let value = &mut edited["manifest"]["assertions"][0]["statement"]["value"];
        *value = json!(value.as_str().unwrap().replace("harassment", "spam"));
        assert_eq!(
            post(&h, VIEWER, edited).await.0,
            StatusCode::UNPROCESSABLE_ENTITY
        );
        h.passkey_status.set(Ok(PasskeyStatus::Gone));
        assert_eq!(
            post(&h, VIEWER, signed(VIEWER)).await.0,
            StatusCode::FORBIDDEN
        );
        h.passkey_status.set(Err("HTTP 429".into()));
        assert_eq!(
            post(&h, VIEWER, signed(VIEWER)).await.0,
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert!(h.store.records.lock().unwrap().is_empty());
        // None of them used the one report an hour.
        h.passkey_status.set(Ok(PasskeyStatus::Held(VIEWER.into())));
        assert_eq!(
            post(&h, VIEWER, signed(VIEWER)).await.0,
            StatusCode::CREATED
        );
    }

    async fn review_list(h: &Harness, bearer: &str) -> (StatusCode, Value) {
        let uri = "/moderation/v1/review-access";
        let (status, _, v) = call(&h.app, "GET", uri, Some(bearer), None).await;
        (status, v)
    }

    #[tokio::test]
    async fn access_is_open_only_while_a_report_is_in_review() {
        let h = harness(20);
        post(&h, VIEWER, signed(VIEWER)).await;
        let platform = service_token(READER);
        let none = json!({"attributes": []});
        assert_eq!(
            review_list(&h, &platform).await,
            (StatusCode::OK, none.clone())
        );
        let (campaign, own) = (
            "https://patreon.arkavo.com/attr/campaign-tier/value/7_Gold",
            format!("https://arkavo.net/attr/purchase/value/{CREATOR}"),
        );
        for bad in [
            format!("https://arkavo.net/attr/purchase/value/{VIEWER}"),
            "https://arkavo.net/attr/moderation/value/report".into(),
            "https://patreon.arkavo.com/attr/arkavo-creator/value/publish".into(),
            "https://patreon.arkavo.com/attr/campaign/value/x".into(),
        ] {
            let body = json!({"status": "reviewing", "reviewAttributes": [bad]});
            assert_eq!(patch(&h, body).await.0, StatusCode::BAD_REQUEST, "{bad}");
        }
        assert_eq!(
            patch(&h, json!({"status": "reviewing"})).await.0,
            StatusCode::OK
        );
        // Named after the first look.
        let body = json!({"status": "reviewing", "reviewAttributes": [campaign, own]});
        assert_eq!(patch(&h, body).await.0, StatusCode::OK);
        assert_eq!(
            review_list(&h, &platform).await.1,
            json!({"attributes": [
                {"fqn": campaign.to_lowercase(), "reportId": SIGNED_ID},
                {"fqn": own, "reportId": SIGNED_ID},
            ]})
        );
        // A later list adds to it; what was opened stays on record, closed too.
        let more = "https://patreon.arkavo.com/attr/campaign/value/7";
        for list in [json!([more]), json!([])] {
            let body = json!({"status": "reviewing", "reviewAttributes": list});
            let (status, v) = patch(&h, body).await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(
                v["reviewAttributes"],
                json!([campaign.to_lowercase(), own, more])
            );
        }
        for bearer in [token(MODERATOR), service_token(NODE)] {
            assert_ne!(review_list(&h, &bearer).await.0, StatusCode::OK);
        }
        let (status, v) = patch(&h, json!({"status": "dismissed"})).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(v["reviewAttributes"].as_array().unwrap().len(), 3);
        assert_eq!(review_list(&h, &platform).await.1, none);
    }

    #[tokio::test]
    async fn a_takedown_covers_the_recording_the_moderator_checked() {
        let h = harness(20);
        post(&h, VIEWER, signed(VIEWER)).await;
        let binding = [5u8; 32];
        let target = |hash: &str, binding: String| {
            json!({"status": "actioned", "actions": ["takedown"], "verifiedTarget": {
                "payloadHash": hash,
                "policyId": POLICY.to_uppercase(),
                "policyBindings": [binding],
            }})
        };
        let (hash, good) = ("4f".repeat(32), STANDARD.encode(binding));
        let unnamed = json!({"status": "actioned", "actions": ["takedown"]});
        for (body, want) in [
            (unnamed, StatusCode::CONFLICT),
            (target(&"aa".repeat(32), good.clone()), StatusCode::CONFLICT),
            (target(&hash, "AAAA".into()), StatusCode::BAD_REQUEST),
        ] {
            assert_eq!(patch(&h, body).await.0, want);
        }
        assert_eq!(h.takedown_list.active_count(), 0);
        let stored = h.store.records.lock().unwrap()[SIGNED_ID].status;
        assert_eq!(stored, Status::Received);

        // The manifest may write its binding as base64 of hex.
        let hex_form = STANDARD.encode(hex::encode(binding));
        assert_eq!(patch(&h, target(&hash, hex_form)).await.0, StatusCode::OK);
        assert!(h.takedown_list.refuses(POLICY, &[binding]));
        assert!(!h.takedown_list.refuses(POLICY, &[[6; 32]]));
        let (item, _) = h.takedown_store.get(POLICY).await.unwrap().unwrap();
        assert_eq!(item.recordings[0].policy_bindings, [good]);
        assert_eq!(item.recordings[0].payload_hash, hash);
        assert_eq!(item.report_id.as_deref(), Some(SIGNED_ID));
        // The node's list names whole uuids only.
        let uri = "/moderation/v1/takedowns?state=active";
        let (_, _, v) = call(&h.app, "GET", uri, Some(&service_token(NODE)), None).await;
        assert_eq!(v["takedowns"], json!([]));
    }

    #[tokio::test(start_paused = true)]
    async fn a_stored_report_alerts_moderators_once() {
        let h = harness(20);
        h.phones.set(&["ab"]);
        tokio::spawn(h.alerts.clone().run());
        // The second is a retry of the same report: 200, no new alert.
        assert_eq!(submit(&h, VIEWER, REPORT_ID).await.0, StatusCode::CREATED);
        assert_eq!(submit(&h, VIEWER, REPORT_ID).await.0, StatusCode::OK);
        tokio::time::sleep(std::time::Duration::from_secs(600)).await;
        let sent = h.pusher.sent.lock().unwrap().clone();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].0, "A new report is waiting for review.");
    }

    #[tokio::test(start_paused = true)]
    async fn a_failing_alert_never_fails_the_report() {
        let h = harness(20);
        tokio::spawn(h.alerts.clone().run());
        assert_eq!(submit(&h, VIEWER, REPORT_ID).await.0, StatusCode::CREATED);
        tokio::time::sleep(std::time::Duration::from_secs(600)).await;
        assert!(h.pusher.sent.lock().unwrap().is_empty());
    }

    /// A `client_credentials` token for `client_id`, as identity mints it for
    /// this server.
    fn service_token(client_id: &str) -> String {
        service_token_for(client_id, &[client_id, PLATFORM_AUD])
    }

    fn service_token_for(client_id: &str, aud: &[&str]) -> String {
        let (sk, _) = keypair();
        let now = chrono::Utc::now().timestamp();
        mint_map(
            &sk,
            KID,
            vec![
                (Cbor::Integer(1.into()), Cbor::Text(ISS.into())),
                (
                    Cbor::Integer(2.into()),
                    Cbor::Text(format!("client:{client_id}")),
                ),
                (
                    Cbor::Integer(3.into()),
                    Cbor::Array(aud.iter().map(|a| Cbor::Text((*a).into())).collect()),
                ),
                (Cbor::Integer(4.into()), Cbor::Integer((now + 3_600).into())),
                (Cbor::Integer(6.into()), Cbor::Integer(now.into())),
                (Cbor::Integer(7.into()), Cbor::Bytes(vec![9u8; 16])),
                (
                    Cbor::Text("arkavo_roles".into()),
                    Cbor::Array(vec![Cbor::Text("service-account".into())]),
                ),
            ],
        )
    }

    /// Submit the standard report (creator `creator-a`) and action it.
    async fn suspend_creator(h: &Harness, report_id: &str) -> StatusCode {
        submit(h, VIEWER, report_id).await;
        call(
            &h.app,
            "PATCH",
            &format!("/moderation/v1/reports/{}", report_id.to_lowercase()),
            Some(&token(MODERATOR)),
            Some(json!({"status": "actioned", "actions": ["suspend"], "note": "harassment"})),
        )
        .await
        .0
    }

    async fn read_suspension(h: &Harness, subject: &str) -> (StatusCode, Value) {
        let (status, _, body) = call(
            &h.app,
            "GET",
            &format!("/moderation/v1/suspensions/{subject}"),
            Some(&service_token(READER)),
            None,
        )
        .await;
        (status, body)
    }

    /// A passkey session token for `sub`. [`MODERATOR`]'s carries the
    /// moderator role, as identity mints it (authnz-rs#182).
    fn token(sub: &str) -> String {
        if sub == MODERATOR {
            return token_with(sub, &["user", "moderator"], &[]);
        }
        let now = chrono::Utc::now().timestamp();
        session(sub, both_audiences(), now, vec![])
    }

    /// The `aud` of a session token.
    fn both_audiences() -> Cbor {
        Cbor::Array(vec![
            Cbor::Text("arkavo".into()),
            Cbor::Text(PLATFORM_AUD.into()),
        ])
    }

    /// An hour-long token issued at `iat`.
    fn session(sub: &str, aud: Cbor, iat: i64, extra: Vec<(Cbor, Cbor)>) -> String {
        let (sk, _) = keypair();
        let mut claims = vec![
            (Cbor::Integer(1.into()), Cbor::Text(ISS.into())),
            (Cbor::Integer(2.into()), Cbor::Text(sub.into())),
            (Cbor::Integer(3.into()), aud),
            (Cbor::Integer(4.into()), Cbor::Integer((iat + 3_600).into())),
            (Cbor::Integer(6.into()), Cbor::Integer(iat.into())),
            (
                Cbor::Integer(7.into()),
                Cbor::Bytes(sub.as_bytes().to_vec()),
            ),
        ];
        claims.extend(extra);
        mint_map(&sk, KID, claims)
    }

    /// A passkey session token with `arkavo_roles` and any extra claims.
    fn token_with(sub: &str, roles: &[&str], extra: &[(&str, Cbor)]) -> String {
        let mut claims = vec![(
            Cbor::Text("arkavo_roles".into()),
            Cbor::Array(roles.iter().map(|r| Cbor::Text(r.to_string())).collect()),
        )];
        for (k, v) in extra {
            claims.push((Cbor::Text(k.to_string()), v.clone()));
        }
        let now = chrono::Utc::now().timestamp();
        session(sub, both_audiences(), now, claims)
    }

    /// The record of VIEWER's standard report. `call` seals and signs a record
    /// as the account it names.
    fn payload(id: &str) -> Value {
        let mut r = record(VIEWER, &id.to_lowercase());
        r["payloadHash"] = json!(PAYLOAD_HASH);
        r["appVersion"] = json!("App: Arkavo 3.0 (112)");
        r
    }

    async fn call(
        app: &Router,
        method: &str,
        uri: &str,
        bearer: Option<&str>,
        body: Option<Value>,
    ) -> (StatusCode, HeaderMap, Value) {
        let mut req = Request::builder().method(method).uri(uri);
        if let Some(t) = bearer {
            req = req.header("authorization", format!("Bearer {t}"));
        }
        let body = body.map(|b| match (b["reporter"].as_str(), b["id"].as_str()) {
            (Some(sub), Some(id)) => seal(sub, b.clone(), &policy(id)),
            _ => b,
        });
        let body = body.map_or(Body::empty(), |b| Body::from(b.to_string()));
        let res = app.clone().oneshot(req.body(body).unwrap()).await.unwrap();
        let status = res.status();
        let headers = res.headers().clone();
        let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap();
        let v = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, headers, v)
    }

    async fn submit(h: &Harness, sub: &str, id: &str) -> (StatusCode, HeaderMap, Value) {
        h.passkey_status.set(Ok(PasskeyStatus::Held(sub.into())));
        let mut p = payload(id);
        p["reporter"] = json!(sub);
        let uri = "/moderation/v1/reports";
        call(&h.app, "POST", uri, Some(&token(sub)), Some(p)).await
    }

    #[tokio::test]
    async fn a_signed_in_report_is_stored_once_and_moderators_are_told() {
        let h = harness(20);
        let (status, _, body) = submit(&h, VIEWER, REPORT_ID).await;
        assert_eq!(status, StatusCode::CREATED);
        let id = REPORT_ID.to_lowercase();
        assert_eq!(body["id"], id);
        assert_eq!(body["status"], "received");

        let stored = h.store.records.lock().unwrap().get(&id).cloned().unwrap();
        assert_eq!(stored.reporter_subject, VIEWER);
        assert_eq!(stored.app_version.as_deref(), Some("App: Arkavo 3.0 (112)"));

        let notes = h.notes.0.lock().unwrap().clone();
        assert_eq!(notes.len(), 1);
        assert_eq!(notes[0].0, "moderation.reports.received");
        assert_eq!(notes[0].1["id"], id);
        assert_eq!(notes[0].1["contentId"], "content-1");
        assert_eq!(notes[0].1["payloadHash"], PAYLOAD_HASH);
        // The alert does not carry the reporter.
        let alert = notes[0].1.to_string();
        assert!(!alert.contains(VIEWER));
    }

    #[tokio::test]
    async fn reports_about_the_same_recording_do_not_overwrite() {
        let h = harness(20);
        let a = Uuid::new_v4().to_string();
        let b = Uuid::new_v4().to_string();
        assert_eq!(submit(&h, VIEWER, &a).await.0, StatusCode::CREATED);
        assert_eq!(submit(&h, MODERATOR, &b).await.0, StatusCode::CREATED);
        assert_eq!(h.store.records.lock().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn a_retry_is_acknowledged_and_a_reused_id_is_refused() {
        let h = harness(20);
        assert_eq!(submit(&h, VIEWER, REPORT_ID).await.0, StatusCode::CREATED);
        assert_eq!(submit(&h, VIEWER, REPORT_ID).await.0, StatusCode::OK);
        assert_eq!(
            submit(&h, MODERATOR, REPORT_ID).await.0,
            StatusCode::CONFLICT
        );
        assert_eq!(h.notes.0.lock().unwrap().len(), 1);
        let stored = h
            .store
            .records
            .lock()
            .unwrap()
            .values()
            .next()
            .cloned()
            .unwrap();
        assert_eq!(stored.reporter_subject, VIEWER);
    }

    #[tokio::test]
    async fn signed_out_and_non_person_tokens_are_refused() {
        let h = harness(20);
        let uri = "/moderation/v1/reports";
        let p = Some(payload(REPORT_ID));
        assert_eq!(
            call(&h.app, "POST", uri, None, p.clone()).await.0,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            call(&h.app, "POST", uri, Some("garbage"), p.clone())
                .await
                .0,
            StatusCode::UNAUTHORIZED
        );
        let now = chrono::Utc::now().timestamp();
        let text = |t: &str| Cbor::Text(t.into());
        for (why, refused) in [
            (
                "expired",
                session(VIEWER, both_audiences(), now - 7_200, vec![]),
            ),
            (
                "another audience",
                session(VIEWER, text("other"), now, vec![]),
            ),
            // Identity's registration token, which lives for decades.
            (
                "no platform audience",
                session(VIEWER, text("arkavo"), now, vec![]),
            ),
            (
                "platform audience alone",
                session(VIEWER, text(PLATFORM_AUD), now, vec![]),
            ),
            ("a service", token("client:catalog-node")),
            (
                "an OIDC access token",
                session(
                    VIEWER,
                    both_audiences(),
                    now,
                    vec![(text("scope"), text("openid"))],
                ),
            ),
            // An agent's token, marked by `arkavo_npe` with no `agent` role.
            (
                "an agent",
                session(
                    VIEWER,
                    both_audiences(),
                    now,
                    vec![(text("arkavo_npe"), Cbor::Bool(true))],
                ),
            ),
        ] {
            assert_eq!(
                call(&h.app, "POST", uri, Some(&refused), p.clone()).await.0,
                StatusCode::UNAUTHORIZED,
                "{why}"
            );
        }
        assert!(h.store.records.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn bad_payloads_are_refused() {
        let h = harness(20);
        let mut p = payload(REPORT_ID);
        p["note"] = json!("in the clear");
        let (status, _, _) = call(
            &h.app,
            "POST",
            "/moderation/v1/reports",
            Some(&token(VIEWER)),
            Some(p),
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        let mut p = payload(REPORT_ID);
        p["reasons"] = json!(["nope"]);
        let (status, _, body) = call(
            &h.app,
            "POST",
            "/moderation/v1/reports",
            Some(&token(VIEWER)),
            Some(p),
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(body["error"], "unknown reason");
    }

    #[tokio::test]
    async fn oversized_bodies_are_refused() {
        let h = harness(20);
        let mut p = payload(REPORT_ID);
        p["appVersion"] = json!("a".repeat(MAX_BODY_BYTES));
        let (status, _, _) = call(
            &h.app,
            "POST",
            "/moderation/v1/reports",
            Some(&token(VIEWER)),
            Some(p),
        )
        .await;
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    }

    #[tokio::test]
    async fn reporters_are_rate_limited_per_account() {
        let h = harness(2);
        for _ in 0..2 {
            let id = Uuid::new_v4().to_string();
            assert_eq!(submit(&h, VIEWER, &id).await.0, StatusCode::CREATED);
        }
        let (status, headers, _) = submit(&h, VIEWER, &Uuid::new_v4().to_string()).await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
        let retry: u64 = headers[header::RETRY_AFTER]
            .to_str()
            .unwrap()
            .parse()
            .unwrap();
        assert!((1..=3_600).contains(&retry));
        // Another account is unaffected.
        let id = Uuid::new_v4().to_string();
        assert_eq!(submit(&h, MODERATOR, &id).await.0, StatusCode::CREATED);
    }

    #[tokio::test]
    async fn an_unreachable_limiter_lets_reports_through() {
        let h = harness(1);
        *h.limiter.1.lock().unwrap() = true;
        for _ in 0..3 {
            let id = Uuid::new_v4().to_string();
            assert_eq!(submit(&h, VIEWER, &id).await.0, StatusCode::CREATED);
        }
    }

    #[tokio::test]
    async fn a_hung_limiter_lets_reports_through_in_bounded_time() {
        let h = harness(1);
        *h.limiter.2.lock().unwrap() = true;
        let started = std::time::Instant::now();
        assert_eq!(submit(&h, VIEWER, REPORT_ID).await.0, StatusCode::CREATED);
        // Two windows, each bounded by LIMITER_TIMEOUT.
        assert!(started.elapsed() < LIMITER_TIMEOUT * 3);
    }

    #[tokio::test]
    async fn a_store_outage_is_a_failure_not_a_success() {
        let h = harness(20);
        *h.store.fail.lock().unwrap() = true;
        assert_eq!(
            submit(&h, VIEWER, REPORT_ID).await.0,
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert!(h.notes.0.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn the_moderator_role_comes_from_the_token() {
        let h = harness(20);
        let uri = "/moderation/v1/reports";
        let now = chrono::Utc::now().timestamp();
        // Any account holding the role, with no list in arks.
        let other = "33333333-3333-3333-3333-333333333333";
        let held = token_with(other, &["user", "moderator"], &[]);
        assert_eq!(
            call(&h.app, "GET", uri, Some(&held), None).await.0,
            StatusCode::OK
        );
        // A session renewed through identity's /session/refresh carries auth_time.
        let renewed = token_with(
            other,
            &["moderator"],
            &[("auth_time", Cbor::Integer((now - 7_200).into()))],
        );
        assert_eq!(
            call(&h.app, "GET", uri, Some(&renewed), None).await.0,
            StatusCode::OK
        );
        // No role, or a near miss: a person, but not a moderator.
        for roles in [&["user"][..], &["Moderator"], &[]] {
            let t = token_with(other, roles, &[]);
            assert_eq!(
                call(&h.app, "GET", uri, Some(&t), None).await.0,
                StatusCode::FORBIDDEN,
                "{roles:?}"
            );
        }
        // The role never makes an agent, a service or an OIDC access token a moderator.
        for t in [
            token_with(other, &["moderator", "agent"], &[]),
            token_with(other, &["moderator", "service-account"], &[]),
            token_with(other, &["moderator"], &[("arkavo_npe", Cbor::Bool(true))]),
            token_with(
                other,
                &["moderator"],
                &[("scope", Cbor::Text("openid".into()))],
            ),
            token_with("client:opentdf-platform", &["moderator"], &[]),
        ] {
            assert_eq!(
                call(&h.app, "GET", uri, Some(&t), None).await.0,
                StatusCode::UNAUTHORIZED
            );
        }
    }

    #[tokio::test]
    async fn only_moderators_read_the_queue() {
        let h = harness(20);
        submit(&h, VIEWER, REPORT_ID).await;
        let id = REPORT_ID.to_lowercase();
        for uri in [
            "/moderation/v1/reports".to_string(),
            format!("/moderation/v1/reports/{id}"),
        ] {
            assert_eq!(
                call(&h.app, "GET", &uri, None, None).await.0,
                StatusCode::UNAUTHORIZED
            );
            assert_eq!(
                call(&h.app, "GET", &uri, Some(&token(VIEWER)), None)
                    .await
                    .0,
                StatusCode::FORBIDDEN
            );
        }
        let (status, _, body) = call(
            &h.app,
            "PATCH",
            &format!("/moderation/v1/reports/{id}"),
            Some(&token(VIEWER)),
            Some(json!({"status": "dismissed"})),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(
            body,
            json!({"error": "not a moderator", "code": "not_moderator"})
        );
    }

    #[tokio::test]
    async fn the_queue_pages_oldest_first() {
        let h = harness(20);
        let ids: Vec<String> = (0..3).map(|_| Uuid::new_v4().to_string()).collect();
        for id in &ids {
            submit(&h, VIEWER, id).await;
        }
        // Distinct receive times so the order is defined.
        for (i, id) in ids.iter().enumerate() {
            h.store
                .records
                .lock()
                .unwrap()
                .get_mut(id)
                .unwrap()
                .received_at = 1_000 + i as i64;
        }
        let m = token(MODERATOR);
        let (status, _, page1) = call(
            &h.app,
            "GET",
            "/moderation/v1/reports?limit=2",
            Some(&m),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let got: Vec<_> = page1["reports"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["id"].as_str().unwrap().to_string())
            .collect();
        assert_eq!(got, ids[..2].to_vec());
        let cursor = page1["nextCursor"].as_str().unwrap();
        let (_, _, page2) = call(
            &h.app,
            "GET",
            &format!("/moderation/v1/reports?limit=2&cursor={cursor}"),
            Some(&m),
            None,
        )
        .await;
        assert_eq!(page2["reports"][0]["id"], ids[2]);
        assert_eq!(page2["nextCursor"], Value::Null);
        let (status, _, _) = call(
            &h.app,
            "GET",
            "/moderation/v1/reports?status=bogus",
            Some(&m),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn a_moderator_response_is_timed_and_actions_are_published() {
        let h = harness(20);
        submit(&h, VIEWER, REPORT_ID).await;
        let id = REPORT_ID.to_lowercase();
        let uri = format!("/moderation/v1/reports/{id}");
        let m = token(MODERATOR);

        let (status, _, body) = call(
            &h.app,
            "PATCH",
            &uri,
            Some(&m),
            Some(json!({"status": "reviewing"})),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["status"], "reviewing");
        assert!(body["firstResponseAt"].is_i64());
        assert!(body["responseSeconds"].as_i64().unwrap() >= 0);
        assert_eq!(body["moderatorSubject"], MODERATOR);

        let mut action = with_note(verified_takedown(), "removed");
        action["actions"] = json!(["takedown", "suspend"]);
        let (status, _, body) = call(&h.app, "PATCH", &uri, Some(&m), Some(action)).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["status"], "actioned");
        assert!(body["resolvedAt"].is_i64());

        let subjects: Vec<String> = h
            .notes
            .0
            .lock()
            .unwrap()
            .iter()
            .map(|n| n.0.clone())
            .collect();
        assert_eq!(
            subjects,
            vec![
                "moderation.reports.received",
                "moderation.actions.takedown",
                "moderation.actions.suspend"
            ]
        );
        let takedown = h.notes.0.lock().unwrap()[1].1.clone();
        assert_eq!(takedown["reportId"], id);
        assert_eq!(takedown["contentId"], "content-1");
        assert_eq!(takedown["payloadHash"], PAYLOAD_HASH);
        assert_eq!(takedown["creatorSubject"], "creator-a");

        // A resolved report is final.
        let (status, _, _) = call(
            &h.app,
            "PATCH",
            &uri,
            Some(&m),
            Some(json!({"status": "dismissed"})),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT);

        let (status, _, body) = call(&h.app, "GET", &uri, Some(&m), None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["resolutionNote"], "removed");
        assert!(body.get("reporterSubject").is_none());
    }

    #[tokio::test]
    async fn unknown_and_malformed_ids_are_not_found() {
        let h = harness(20);
        let m = token(MODERATOR);
        for id in ["not-a-uuid", "00000000-0000-0000-0000-000000000000"] {
            let uri = format!("/moderation/v1/reports/{id}");
            assert_eq!(
                call(&h.app, "GET", &uri, Some(&m), None).await.0,
                StatusCode::NOT_FOUND
            );
            assert_eq!(
                call(
                    &h.app,
                    "PATCH",
                    &uri,
                    Some(&m),
                    Some(json!({"status": "reviewing"}))
                )
                .await
                .0,
                StatusCode::NOT_FOUND
            );
        }
    }

    #[tokio::test]
    async fn a_retry_at_the_limit_still_gets_its_receipt() {
        let h = harness(1);
        assert_eq!(submit(&h, VIEWER, REPORT_ID).await.0, StatusCode::CREATED);
        // The first reply was lost; the viewer, now at the limit, retries.
        let (status, _, body) = submit(&h, VIEWER, REPORT_ID).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["id"], REPORT_ID.to_lowercase());
        // Only the first submission was counted.
        assert!(h.limiter.0.lock().unwrap().values().all(|&n| n == 1));
    }

    #[tokio::test]
    async fn a_store_outage_uses_no_quota() {
        let h = harness(1);
        *h.store.fail.lock().unwrap() = true;
        for _ in 0..3 {
            assert_eq!(
                submit(&h, VIEWER, REPORT_ID).await.0,
                StatusCode::SERVICE_UNAVAILABLE
            );
        }
        *h.store.fail.lock().unwrap() = false;
        assert_eq!(submit(&h, VIEWER, REPORT_ID).await.0, StatusCode::CREATED);
    }

    #[tokio::test]
    async fn a_forged_cursor_is_a_bad_request() {
        let h = harness(20);
        let m = token(MODERATOR);
        for c in [
            json!({"id": "", "received_at": 1}),
            json!({"id": "not-a-uuid", "received_at": 1}),
            json!({"id": REPORT_ID.to_uppercase(), "received_at": 1}), // not the stored (lowercase) form
            json!({"id": REPORT_ID.to_lowercase(), "received_at": -1}),
        ] {
            let cursor = URL_SAFE_NO_PAD.encode(c.to_string());
            let (status, _, _) = call(
                &h.app,
                "GET",
                &format!("/moderation/v1/reports?cursor={cursor}"),
                Some(&m),
                None,
            )
            .await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{c}");
        }
    }

    #[tokio::test]
    async fn an_undelivered_action_leaves_the_report_open_for_a_retry() {
        let h = harness(20);
        submit(&h, VIEWER, REPORT_ID).await;
        let id = REPORT_ID.to_lowercase();
        let uri = format!("/moderation/v1/reports/{id}");
        let m = token(MODERATOR);
        let action = verified_takedown();

        *h.notes.1.lock().unwrap() = true;
        let (status, _, _) = call(&h.app, "PATCH", &uri, Some(&m), Some(action.clone())).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        let stored = h.store.records.lock().unwrap()[&id].clone();
        assert_eq!(stored.status, Status::Received);

        *h.notes.1.lock().unwrap() = false;
        let (status, _, body) = call(&h.app, "PATCH", &uri, Some(&m), Some(action)).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["status"], "actioned");
        assert!(
            h.notes
                .0
                .lock()
                .unwrap()
                .iter()
                .any(|n| n.0 == "moderation.actions.takedown")
        );
    }

    #[tokio::test]
    async fn retention_starts_when_a_report_is_resolved() {
        let h = harness(20);
        submit(&h, VIEWER, REPORT_ID).await;
        let id = REPORT_ID.to_lowercase();
        assert_eq!(h.store.records.lock().unwrap()[&id].expires_at, None);
        let uri = format!("/moderation/v1/reports/{id}");
        let m = token(MODERATOR);
        call(
            &h.app,
            "PATCH",
            &uri,
            Some(&m),
            Some(json!({"status": "reviewing"})),
        )
        .await;
        assert_eq!(h.store.records.lock().unwrap()[&id].expires_at, None);
        let (status, _, body) = call(
            &h.app,
            "PATCH",
            &uri,
            Some(&m),
            Some(json!({"status": "dismissed"})),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let resolved = body["resolvedAt"].as_i64().unwrap();
        assert_eq!(body["expiresAt"].as_i64(), Some(resolved + 365 * 86_400));
    }
    #[tokio::test]
    async fn a_suspend_action_records_a_suspension_the_platform_reads() {
        let h = harness(20);
        let (status, body) = read_suspension(&h, "creator-a").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, json!({"subject": "creator-a", "suspended": false}));

        assert_eq!(suspend_creator(&h, REPORT_ID).await, StatusCode::OK);
        let id = REPORT_ID.to_lowercase();
        let (status, body) = read_suspension(&h, "creator-a").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["suspended"], true);
        assert_eq!(body["reportId"], id);
        assert!(body["since"].as_str().unwrap().ends_with('Z'));
        // Both subject forms name the same account.
        let (_, prefixed) = read_suspension(&h, "arkavo:creator-a").await;
        assert_eq!(prefixed["suspended"], true);
        assert_eq!(prefixed["subject"], "arkavo:creator-a");
        let (_, other) = read_suspension(&h, "creator-b").await;
        assert_eq!(other["suspended"], false);
    }

    #[tokio::test]
    async fn an_account_keeps_its_first_suspension() {
        let h = harness(20);
        suspend_creator(&h, REPORT_ID).await;
        let second = "7A9619FF-8B86-D011-B42D-00C04FC964FF";
        assert_eq!(suspend_creator(&h, second).await, StatusCode::OK);
        let (_, body) = read_suspension(&h, "creator-a").await;
        assert_eq!(body["reportId"], REPORT_ID.to_lowercase());
    }

    #[tokio::test]
    async fn only_listed_service_clients_read_suspensions() {
        let h = harness(20);
        let uri = "/moderation/v1/suspensions/creator-a";
        let cases = [
            (None, StatusCode::UNAUTHORIZED),
            (Some(token(VIEWER)), StatusCode::UNAUTHORIZED),
            (Some(token(MODERATOR)), StatusCode::UNAUTHORIZED),
            (Some(service_token("catalog-node")), StatusCode::FORBIDDEN),
            (Some(service_token(READER)), StatusCode::OK),
        ];
        for (bearer, want) in cases {
            let (status, _, _) = call(&h.app, "GET", uri, bearer.as_deref(), None).await;
            assert_eq!(status, want, "{bearer:?}");
        }
        let (status, _) = read_suspension(&h, "creator%20a").await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let (status, _) = read_suspension(&h, "arkavo:").await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn a_suspension_store_outage_is_503_and_leaves_the_report_open() {
        let h = harness(20);
        submit(&h, VIEWER, REPORT_ID).await;
        *h.suspensions.fail.lock().unwrap() = true;
        let id = REPORT_ID.to_lowercase();
        let (status, _, _) = call(
            &h.app,
            "PATCH",
            &format!("/moderation/v1/reports/{id}"),
            Some(&token(MODERATOR)),
            Some(json!({"status": "actioned", "actions": ["suspend"], "note": "harassment"})),
        )
        .await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        let stored = h.store.records.lock().unwrap().get(&id).cloned().unwrap();
        assert_eq!(stored.status, Status::Received);
        // The action event went out first; a retry sends it again.
        assert_eq!(h.notes.0.lock().unwrap().len(), 2);
        let (status, _) = read_suspension(&h, "creator-a").await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn a_moderator_lifts_a_suspension_with_a_reason_and_it_stays_on_record() {
        let h = harness(20);
        suspend_creator(&h, REPORT_ID).await;
        let uri = "/moderation/v1/suspensions/arkavo:creator-a";
        let reason = Some(json!({"reason": "appeal upheld"}));
        let (status, _, _) =
            call(&h.app, "DELETE", uri, Some(&token(VIEWER)), reason.clone()).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let (status, _, _) = call(
            &h.app,
            "DELETE",
            uri,
            Some(&service_token(READER)),
            reason.clone(),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        for bad in [
            None,
            Some(json!({})),
            Some(json!({"reason": "  \n "})),
            Some(json!({"reason": "x", "extra": 1})),
        ] {
            let (status, _, _) =
                call(&h.app, "DELETE", uri, Some(&token(MODERATOR)), bad.clone()).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{bad:?}");
        }

        let (status, _, body) = call(
            &h.app,
            "DELETE",
            uri,
            Some(&token(MODERATOR)),
            reason.clone(),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["lifted"], true);
        assert_eq!(body["suspended"], false);
        let (_, body) = read_suspension(&h, "creator-a").await;
        assert_eq!(body, json!({"subject": "creator-a", "suspended": false}));
        // The lift is recorded on the suspension, which stays on record.
        let stored = h.suspensions.records.lock().unwrap()["creator-a"].clone();
        assert_eq!(stored.current.reason, "harassment");
        let lift = stored.current.lifted.unwrap();
        assert_eq!(
            (lift.moderator.as_str(), lift.reason.as_str()),
            (MODERATOR, "appeal upheld")
        );
        let event = h.notes.0.lock().unwrap().last().cloned().unwrap();
        assert_eq!(event.0, "moderation.actions.lift");
        assert_eq!(event.1["account"], "creator-a");
        assert_eq!(event.1["moderator"], MODERATOR);

        let (status, _, body) = call(&h.app, "DELETE", uri, Some(&token(MODERATOR)), reason).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["lifted"], false);

        // Suspended again by a later report: active, and the lifted one is history.
        let second = "7A9619FF-8B86-D011-B42D-00C04FC964FF";
        assert_eq!(suspend_creator(&h, second).await, StatusCode::OK);
        let (_, body) = read_suspension(&h, "creator-a").await;
        assert_eq!(body["suspended"], true);
        assert_eq!(body["reportId"], second.to_lowercase());
        assert_eq!(
            h.suspensions.records.lock().unwrap()["creator-a"]
                .earlier
                .len(),
            1
        );
    }

    #[tokio::test]
    async fn a_suspend_note_fits_identitys_reason_limit() {
        let h = harness(20);
        submit(&h, VIEWER, REPORT_ID).await;
        let uri = format!("/moderation/v1/reports/{}", REPORT_ID.to_lowercase());
        let patch =
            |n: usize| json!({"status": "actioned", "actions": ["suspend"], "note": "é".repeat(n)});
        let (status, _, _) = call(
            &h.app,
            "PATCH",
            &uri,
            Some(&token(MODERATOR)),
            Some(patch(1_025)),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let (status, _, _) = call(
            &h.app,
            "PATCH",
            &uri,
            Some(&token(MODERATOR)),
            Some(patch(1_024)),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let lift = "/moderation/v1/suspensions/creator-a";
        let (status, _, _) = call(
            &h.app,
            "DELETE",
            lift,
            Some(&token(MODERATOR)),
            Some(json!({"reason": "x".repeat(1_025)})),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn a_suspend_needs_a_note() {
        let h = harness(20);
        submit(&h, VIEWER, REPORT_ID).await;
        let (status, _, _) = call(
            &h.app,
            "PATCH",
            &format!("/moderation/v1/reports/{}", REPORT_ID.to_lowercase()),
            Some(&token(MODERATOR)),
            Some(json!({"status": "actioned", "actions": ["suspend"]})),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(h.suspensions.records.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_moderator_never_acts_on_their_own_report_or_account() {
        let h = harness(20);
        // Their own report, about anyone.
        submit(&h, MODERATOR, REPORT_ID).await;
        let (status, _, body) = call(
            &h.app,
            "PATCH",
            &format!("/moderation/v1/reports/{}", REPORT_ID.to_lowercase()),
            Some(&token(MODERATOR)),
            Some(json!({"status": "reviewing"})),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(body["code"], "own_report");

        // A viewer's report about the moderator.
        let other = "7A9619FF-8B86-D011-B42D-00C04FC964FF";
        h.passkey_status.set(Ok(PasskeyStatus::Held(VIEWER.into())));
        let mut p = payload(other);
        p["creator"] = json!(format!("arkavo:{MODERATOR}"));
        call(
            &h.app,
            "POST",
            "/moderation/v1/reports",
            Some(&token(VIEWER)),
            Some(p),
        )
        .await;
        let (status, _, body) = call(
            &h.app,
            "PATCH",
            &format!("/moderation/v1/reports/{}", other.to_lowercase()),
            Some(&token(MODERATOR)),
            Some(json!({"status": "actioned", "actions": ["suspend"], "note": "self"})),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(body["code"], "own_account");
        assert!(h.suspensions.records.lock().unwrap().is_empty());

        let (status, _, body) = call(
            &h.app,
            "DELETE",
            &format!("/moderation/v1/suspensions/{MODERATOR}"),
            Some(&token(MODERATOR)),
            Some(json!({"reason": "mine"})),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(body["code"], "own_account");
    }

    #[tokio::test]
    async fn without_the_intake_the_suspension_route_is_503_not_404() {
        let (status, _, body) = call(
            &unconfigured_router(),
            "GET",
            "/moderation/v1/suspensions/creator-a",
            Some(&service_token(READER)),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(body["error"], "moderation not configured");
    }
    #[tokio::test]
    async fn suspending_a_prefix_only_subject_is_refused() {
        let h = harness(20);
        let mut p = payload(REPORT_ID);
        p["creator"] = json!("arkavo:");
        let (status, _, _) = call(
            &h.app,
            "POST",
            "/moderation/v1/reports",
            Some(&token(VIEWER)),
            Some(p),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);
        let id = REPORT_ID.to_lowercase();
        let (status, _, _) = call(
            &h.app,
            "PATCH",
            &format!("/moderation/v1/reports/{id}"),
            Some(&token(MODERATOR)),
            Some(json!({"status": "actioned", "actions": ["suspend"]})),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let stored = h.store.records.lock().unwrap().get(&id).cloned().unwrap();
        assert_eq!(stored.status, Status::Received);
        assert!(h.suspensions.records.lock().unwrap().is_empty());
        assert_eq!(h.notes.0.lock().unwrap().len(), 1);
    }
    #[tokio::test]
    async fn an_earlier_note_is_not_a_suspend_reason() {
        let h = harness(20);
        submit(&h, VIEWER, REPORT_ID).await;
        let uri = format!("/moderation/v1/reports/{}", REPORT_ID.to_lowercase());
        let m = token(MODERATOR);
        let (status, _, _) = call(
            &h.app,
            "PATCH",
            &uri,
            Some(&m),
            Some(json!({"status": "reviewing", "note": "looking into it"})),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let (status, _, _) = call(
            &h.app,
            "PATCH",
            &uri,
            Some(&m),
            Some(json!({"status": "actioned", "actions": ["suspend"]})),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(h.suspensions.records.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_moderator_never_dismisses_a_report_about_themselves() {
        let h = harness(20);
        let mut p = payload(REPORT_ID);
        p["creator"] = json!(MODERATOR.to_uppercase());
        call(
            &h.app,
            "POST",
            "/moderation/v1/reports",
            Some(&token(VIEWER)),
            Some(p),
        )
        .await;
        let (status, _, _) = call(
            &h.app,
            "PATCH",
            &format!("/moderation/v1/reports/{}", REPORT_ID.to_lowercase()),
            Some(&token(MODERATOR)),
            Some(json!({"status": "dismissed"})),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn a_uuid_subject_is_one_account_in_any_case() {
        let h = harness(20);
        let creator = "5f0c1a2b-3c4d-4e5f-8a9b-0c1d2e3f4a5b";
        let mut p = payload(REPORT_ID);
        p["creator"] = json!(format!("arkavo:{}", creator.to_uppercase()));
        call(
            &h.app,
            "POST",
            "/moderation/v1/reports",
            Some(&token(VIEWER)),
            Some(p),
        )
        .await;
        let (status, _, _) = call(
            &h.app,
            "PATCH",
            &format!("/moderation/v1/reports/{}", REPORT_ID.to_lowercase()),
            Some(&token(MODERATOR)),
            Some(json!({"status": "actioned", "actions": ["suspend"], "note": "harassment"})),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let (_, body) = read_suspension(&h, creator).await;
        assert_eq!(body["suspended"], true);
        assert_eq!(body["subject"], creator);
        // The action event names the same account key the lift will.
        let suspend = h.notes.0.lock().unwrap().last().cloned().unwrap();
        assert_eq!(suspend.0, "moderation.actions.suspend");
        assert_eq!(
            suspend.1["creatorSubject"],
            format!("arkavo:{}", creator.to_uppercase())
        );
        assert_eq!(suspend.1["account"], creator);
    }

    #[tokio::test]
    async fn a_reader_token_must_be_minted_for_this_server() {
        let h = harness(20);
        let (status, _, _) = call(
            &h.app,
            "GET",
            "/moderation/v1/suspensions/creator-a",
            Some(&service_token_for(
                READER,
                &[READER, "https://other.example"],
            )),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn a_failed_suspend_records_nothing_and_a_retry_succeeds() {
        let h = harness(20);
        submit(&h, VIEWER, REPORT_ID).await;
        *h.notes.1.lock().unwrap() = true;
        assert_eq!(
            suspend_creator(&h, REPORT_ID).await,
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert!(h.suspensions.records.lock().unwrap().is_empty());
        assert_eq!(
            h.store.records.lock().unwrap()[&REPORT_ID.to_lowercase()].status,
            Status::Received
        );
        *h.notes.1.lock().unwrap() = false;
        assert_eq!(suspend_creator(&h, REPORT_ID).await, StatusCode::OK);
        let (_, body) = read_suspension(&h, "creator-a").await;
        assert_eq!(body["suspended"], true);
    }

    #[tokio::test]
    async fn a_raced_report_records_no_suspension() {
        let h = harness(20);
        submit(&h, VIEWER, REPORT_ID).await;
        let id = REPORT_ID.to_lowercase();
        let current = h.store.records.lock().unwrap()[&id].clone();
        // Another moderator dismissed it after this PATCH read it.
        let mut dismissed = current.clone();
        dismissed.status = Status::Dismissed;
        let mut actioned = current.clone();
        actioned.status = Status::Actioned;
        h.store
            .records
            .lock()
            .unwrap()
            .insert(id.clone(), dismissed);
        let suspension = Suspension {
            subject: "creator-a".into(),
            since: 1,
            report_id: id.clone(),
            moderator: MODERATOR.into(),
            reason: "why".into(),
            lifted: None,
        };
        assert_eq!(
            h.suspensions
                .suspend_with_report(
                    &suspension,
                    &actioned,
                    super::super::store::Expected {
                        status: Status::Received,
                        reviewed: 0
                    },
                )
                .await,
            Err(StoreError::StatusChanged)
        );
        assert!(h.suspensions.records.lock().unwrap().is_empty());
        assert_eq!(
            h.store.records.lock().unwrap()[&id].status,
            Status::Dismissed
        );
    }

    #[tokio::test]
    async fn an_undelivered_lift_changes_nothing() {
        let h = harness(20);
        suspend_creator(&h, REPORT_ID).await;
        *h.notes.1.lock().unwrap() = true;
        let uri = "/moderation/v1/suspensions/creator-a";
        let reason = Some(json!({"reason": "appeal upheld"}));
        let (status, _, _) = call(
            &h.app,
            "DELETE",
            uri,
            Some(&token(MODERATOR)),
            reason.clone(),
        )
        .await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        let (_, body) = read_suspension(&h, "creator-a").await;
        assert_eq!(body["suspended"], true);
        *h.notes.1.lock().unwrap() = false;
        let (status, _, body) = call(&h.app, "DELETE", uri, Some(&token(MODERATOR)), reason).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["lifted"], true);
    }

    #[tokio::test]
    async fn without_the_intake_every_suspension_method_is_503() {
        for method in ["GET", "DELETE"] {
            let (status, _, _) = call(
                &unconfigured_router(),
                method,
                "/moderation/v1/suspensions/creator-a",
                None,
                None,
            )
            .await;
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{method}");
        }
    }

    #[tokio::test]
    async fn a_failed_suspend_leaves_an_earlier_suspension_alone() {
        let h = harness(20);
        suspend_creator(&h, REPORT_ID).await;
        let second = "7A9619FF-8B86-D011-B42D-00C04FC964FF";
        submit(&h, VIEWER, second).await;
        *h.notes.1.lock().unwrap() = true;
        assert_eq!(
            suspend_creator(&h, second).await,
            StatusCode::SERVICE_UNAVAILABLE
        );
        let (_, body) = read_suspension(&h, "creator-a").await;
        assert_eq!(body["suspended"], true);
        assert_eq!(body["reportId"], REPORT_ID.to_lowercase());
    }
    #[tokio::test]
    async fn a_lift_with_nothing_stored_still_announces_it() {
        let h = harness(20);
        let (status, _, body) = call(
            &h.app,
            "DELETE",
            "/moderation/v1/suspensions/arkavo:creator-a",
            Some(&token(MODERATOR)),
            Some(json!({"reason": "suspend event without a record"})),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["lifted"], false);
        let event = h.notes.0.lock().unwrap().last().cloned().unwrap();
        assert_eq!(event.0, "moderation.actions.lift");
        assert_eq!(event.1["creatorSubject"], "arkavo:creator-a");
        assert_eq!(event.1["account"], "creator-a");
        assert_eq!(event.1["reason"], "suspend event without a record");
    }

    #[tokio::test]
    async fn a_lift_applies_only_to_the_version_it_read() {
        let h = harness(20);
        suspend_creator(&h, REPORT_ID).await;
        let (history, version) = h.suspensions.history("creator-a").await.unwrap().unwrap();
        // Another report's suspend lands in between (the account stays suspended).
        let second = "7A9619FF-8B86-D011-B42D-00C04FC964FF";
        assert_eq!(suspend_creator(&h, second).await, StatusCode::OK);
        let lift = Lift {
            at: 1,
            moderator: MODERATOR.into(),
            reason: "late".into(),
        };
        assert_eq!(
            h.suspensions.lift(history, version, &lift).await,
            Err(StoreError::StatusChanged)
        );
        let (_, body) = read_suspension(&h, "creator-a").await;
        assert_eq!(body["suspended"], true);
    }

    #[tokio::test]
    async fn the_suspend_event_carries_its_reason() {
        let h = harness(20);
        suspend_creator(&h, REPORT_ID).await;
        let event = h.notes.0.lock().unwrap().last().cloned().unwrap();
        assert_eq!(event.0, "moderation.actions.suspend");
        assert_eq!(event.1["reason"], "harassment");
    }

    #[test]
    fn only_hyphenated_uuids_fold_case() {
        let id = "5f0c1a2b-3c4d-4e5f-8a9b-0c1d2e3f4a5b";
        assert_eq!(
            account_id(&format!("arkavo:{}", id.to_uppercase())).as_deref(),
            Some(id)
        );
        for spelling in [
            format!("urn:uuid:{id}"),
            format!("{{{id}}}"),
            id.replace('-', ""),
        ] {
            assert_ne!(account_id(&spelling).as_deref(), Some(id));
        }
    }

    #[tokio::test]
    async fn a_suspend_outside_actioned_gets_the_status_error() {
        let h = harness(20);
        submit(&h, VIEWER, REPORT_ID).await;
        let (status, _, body) = call(
            &h.app,
            "PATCH",
            &format!("/moderation/v1/reports/{}", REPORT_ID.to_lowercase()),
            Some(&token(MODERATOR)),
            Some(json!({"status": "reviewing", "actions": ["suspend"]})),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["error"], "actions are only allowed with actioned");
    }

    // ---- Takedowns by policy uuid ----

    const BINDING: [u8; 32] = [5; 32];

    /// The standard report's takedown, naming the recording a moderator opened.
    fn verified_takedown() -> Value {
        json!({"status": "actioned", "actions": ["takedown"], "verifiedTarget": {
            "payloadHash": PAYLOAD_HASH,
            "policyId": POLICY,
            "policyBindings": [STANDARD.encode(BINDING)],
        }})
    }

    fn with_note(mut body: Value, note: &str) -> Value {
        body["note"] = json!(note);
        body
    }

    const POLICY: &str = "3f1c9e2a-7b4d-4e8f-9a21-5c6d7e8f9a0b";

    fn takedown_uri(policy: &str) -> String {
        format!("/moderation/v1/takedowns/{policy}")
    }

    #[tokio::test]
    async fn a_moderator_takes_a_policy_down_and_lifts_it_with_history() {
        let h = harness(20);
        let m = token(MODERATOR);
        let uri = takedown_uri(POLICY);
        let (status, _, body) = call(
            &h.app,
            "PUT",
            &uri,
            Some(&m),
            Some(json!({"reason": "copyright", "reportId": REPORT_ID})),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["policyUuid"], POLICY);
        assert_eq!(body["state"], "active");
        assert_eq!(body["scope"], "all");
        assert_eq!(body["reason"], "copyright");
        assert_eq!(body["reportId"], REPORT_ID.to_lowercase());
        assert_eq!(body["history"][0]["action"], "takedown");
        assert_eq!(body["history"][0]["by"], MODERATOR);
        // Enforced at once on this instance.
        assert!(h.takedown_list.taken_down(POLICY).is_some());

        // Idempotent: still active from the first `since`, history appended.
        let since = body["since"].clone();
        let (status, _, body) = call(
            &h.app,
            "PUT",
            &uri,
            Some(&m),
            Some(json!({"reason": "again"})),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["since"], since);
        assert_eq!(body["history"].as_array().unwrap().len(), 2);

        let (status, _, body) =
            call(&h.app, "GET", "/moderation/v1/takedowns", Some(&m), None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["takedowns"][0]["policyUuid"], POLICY);

        // A lift needs a reason; it is recorded, never deleted.
        let (status, _, _) = call(&h.app, "DELETE", &uri, Some(&m), Some(json!({}))).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let (status, _, body) = call(
            &h.app,
            "DELETE",
            &uri,
            Some(&m),
            Some(json!({"reason": "licence shown"})),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["state"], "lifted");
        assert_eq!(body["history"][2]["action"], "lift");
        assert_eq!(body["history"][2]["reason"], "licence shown");
        assert!(h.takedown_list.taken_down(POLICY).is_none());
        assert_eq!(h.takedown_store.items.lock().unwrap().len(), 1);
        // Lifting again changes nothing.
        let (status, _, body) = call(
            &h.app,
            "DELETE",
            &uri,
            Some(&m),
            Some(json!({"reason": "again"})),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["history"].as_array().unwrap().len(), 3);

        let (_, _, body) = call(&h.app, "GET", "/moderation/v1/takedowns", Some(&m), None).await;
        assert_eq!(body["takedowns"], json!([]));
        let (_, _, body) = call(
            &h.app,
            "GET",
            "/moderation/v1/takedowns?state=lifted",
            Some(&m),
            None,
        )
        .await;
        assert_eq!(body["takedowns"][0]["policyUuid"], POLICY);
        let (status, _, _) = call(
            &h.app,
            "GET",
            "/moderation/v1/takedowns?state=gone",
            Some(&m),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        // Never taken down: 404.
        let (status, _, _) = call(
            &h.app,
            "DELETE",
            &takedown_uri("00000000-0000-0000-0000-000000000000"),
            Some(&m),
            Some(json!({"reason": "x"})),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn takedown_requests_are_checked() {
        let h = harness(20);
        let m = token(MODERATOR);
        for bad in [
            POLICY.to_uppercase(),
            POLICY.replace('-', ""),
            "not-a-uuid".into(),
        ] {
            let (status, _, _) = call(
                &h.app,
                "PUT",
                &takedown_uri(&bad),
                Some(&m),
                Some(json!({"reason": "r"})),
            )
            .await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}");
        }
        for body in [
            json!({}),
            json!({"reason": "  "}),
            json!({"reason": "x".repeat(1_025)}),
            json!({"reason": "r", "reportId": "nope"}),
            json!({"reason": "r", "scope": "owner:x"}),
        ] {
            let (status, _, _) = call(
                &h.app,
                "PUT",
                &takedown_uri(POLICY),
                Some(&m),
                Some(body.clone()),
            )
            .await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        }
        assert!(h.takedown_store.items.lock().unwrap().is_empty());
        let (status, _, _) = call(
            &h.app,
            "PUT",
            &takedown_uri(POLICY),
            Some(&m),
            Some(json!({"reason": "x".repeat(1_024)})),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
    }

    #[tokio::test]
    async fn only_moderators_use_the_takedown_routes() {
        let h = harness(20);
        let viewer = token(VIEWER);
        let uri = takedown_uri(POLICY);
        for (method, uri, body) in [
            ("PUT", uri.as_str(), Some(json!({"reason": "r"}))),
            ("DELETE", uri.as_str(), Some(json!({"reason": "r"}))),
            ("GET", "/moderation/v1/takedowns", None),
        ] {
            assert_eq!(
                call(&h.app, method, uri, Some(&viewer), body.clone())
                    .await
                    .0,
                StatusCode::FORBIDDEN,
                "{method} {uri}"
            );
            assert_eq!(
                call(&h.app, method, uri, None, body).await.0,
                StatusCode::UNAUTHORIZED,
                "{method} {uri}"
            );
        }
        assert!(h.takedown_store.items.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_takedown_store_outage_is_503() {
        let h = harness(20);
        *h.takedown_store.fail.lock().unwrap() = true;
        let (status, _, _) = call(
            &h.app,
            "PUT",
            &takedown_uri(POLICY),
            Some(&token(MODERATOR)),
            Some(json!({"reason": "r"})),
        )
        .await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert!(h.takedown_list.taken_down(POLICY).is_none());
    }

    #[tokio::test]
    async fn without_a_takedown_table_there_are_no_takedown_routes() {
        let h = harness_with(20, false);
        let (status, _, _) = call(
            &h.app,
            "PUT",
            &takedown_uri(POLICY),
            Some(&token(MODERATOR)),
            Some(json!({"reason": "r"})),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    // ---- Reports with a policy uuid ----

    #[tokio::test]
    async fn a_report_carries_its_policy_id_into_the_record_and_the_alert() {
        let h = harness(20);
        let mut p = payload(REPORT_ID);
        p["policyId"] = json!(POLICY);
        let (status, _, _) = call(
            &h.app,
            "POST",
            "/moderation/v1/reports",
            Some(&token(VIEWER)),
            Some(p),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);
        let id = REPORT_ID.to_lowercase();
        let stored = h.store.records.lock().unwrap()[&id].clone();
        assert_eq!(stored.policy_id.as_deref(), Some(POLICY));
        assert!(!stored.from_creator);
        let notes = h.notes.0.lock().unwrap().clone();
        assert_eq!(notes[0].1["policyId"], POLICY);
        assert_eq!(notes[0].1["fromCreator"], false);

        let mut bad = payload(&Uuid::new_v4().to_string());
        bad["policyId"] = json!(POLICY.to_uppercase());
        let (status, _, body) = call(
            &h.app,
            "POST",
            "/moderation/v1/reports",
            Some(&token(VIEWER)),
            Some(bad),
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(body["error"], "invalid policyId");
    }

    #[tokio::test]
    async fn a_takedown_action_takes_the_reports_policy_down() {
        let h = harness(20);
        let mut p = payload(REPORT_ID);
        p["policyId"] = json!(POLICY);
        call(
            &h.app,
            "POST",
            "/moderation/v1/reports",
            Some(&token(VIEWER)),
            Some(p),
        )
        .await;
        let id = REPORT_ID.to_lowercase();
        let (status, _, body) = call(
            &h.app,
            "PATCH",
            &format!("/moderation/v1/reports/{id}"),
            Some(&token(MODERATOR)),
            Some(with_note(verified_takedown(), "infringing")),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["policyId"], POLICY);
        let (item, _) = h.takedown_store.items.lock().unwrap()[POLICY].clone();
        assert!(item.is_active());
        assert_eq!(item.scope, "recording");
        assert_eq!(item.report_id.as_deref(), Some(id.as_str()));
        assert_eq!(item.reason, "infringing");
        assert_eq!(item.history[0].by, MODERATOR);
        assert!(h.takedown_list.refuses(POLICY, &[BINDING]));
        let notes = h.notes.0.lock().unwrap().clone();
        let event = notes
            .iter()
            .find(|n| n.0 == "moderation.actions.takedown")
            .unwrap();
        assert_eq!(event.1["policyId"], POLICY);
    }

    #[tokio::test]
    async fn a_takedown_without_a_target_is_refused() {
        let h = harness(20);
        submit(&h, VIEWER, REPORT_ID).await;
        let (status, _, _) = call(
            &h.app,
            "PATCH",
            &format!("/moderation/v1/reports/{}", REPORT_ID.to_lowercase()),
            Some(&token(MODERATOR)),
            Some(json!({"status": "actioned", "actions": ["takedown"]})),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert!(h.takedown_store.items.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_failed_policy_takedown_leaves_the_report_open() {
        let h = harness(20);
        let mut p = payload(REPORT_ID);
        p["policyId"] = json!(POLICY);
        call(
            &h.app,
            "POST",
            "/moderation/v1/reports",
            Some(&token(VIEWER)),
            Some(p),
        )
        .await;
        *h.takedown_store.fail.lock().unwrap() = true;
        let id = REPORT_ID.to_lowercase();
        let uri = format!("/moderation/v1/reports/{id}");
        let patch = verified_takedown();
        let (status, _, _) = call(
            &h.app,
            "PATCH",
            &uri,
            Some(&token(MODERATOR)),
            Some(patch.clone()),
        )
        .await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            h.store.records.lock().unwrap()[&id].status,
            Status::Received
        );
        // The retry succeeds.
        *h.takedown_store.fail.lock().unwrap() = false;
        let (status, _, _) =
            call(&h.app, "PATCH", &uri, Some(&token(MODERATOR)), Some(patch)).await;
        assert_eq!(status, StatusCode::OK);
        assert!(h.takedown_list.refuses(POLICY, &[BINDING]));
    }

    /// The takedown is written before the report: if the report write then
    /// fails, the takedown stands (a moderator decided it), names the report,
    /// and the 503 says so; the report stays open, and a retry leaves the
    /// takedown unchanged.
    #[tokio::test]
    async fn a_failed_report_write_after_the_takedown_leaves_the_takedown() {
        let h = harness(20);
        let mut p = payload(REPORT_ID);
        p["policyId"] = json!(POLICY);
        call(
            &h.app,
            "POST",
            "/moderation/v1/reports",
            Some(&token(VIEWER)),
            Some(p),
        )
        .await;
        *h.store.fail_update.lock().unwrap() = true;
        let id = REPORT_ID.to_lowercase();
        let uri = format!("/moderation/v1/reports/{id}");
        let patch = verified_takedown();
        let (status, _, body) = call(
            &h.app,
            "PATCH",
            &uri,
            Some(&token(MODERATOR)),
            Some(patch.clone()),
        )
        .await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(body["takedown"], "recorded");
        assert_eq!(body["policyId"], POLICY);
        assert_eq!(
            h.store.records.lock().unwrap()[&id].status,
            Status::Received
        );
        let (item, _) = h.takedown_store.items.lock().unwrap()[POLICY].clone();
        assert!(item.is_active());
        assert_eq!(item.report_id.as_deref(), Some(id.as_str()));
        assert!(h.takedown_list.refuses(POLICY, &[BINDING]));

        // The retry for the same report leaves the takedown as it was.
        *h.store.fail_update.lock().unwrap() = false;
        let (status, _, _) =
            call(&h.app, "PATCH", &uri, Some(&token(MODERATOR)), Some(patch)).await;
        assert_eq!(status, StatusCode::OK);
        let (retried, _) = h.takedown_store.items.lock().unwrap()[POLICY].clone();
        assert_eq!(retried, item);
        assert_eq!(retried.history.len(), 1);
    }

    /// Another moderator's change lands first (409): the takedown still
    /// stands and the response says so; a retry adds no history, and a
    /// takedown for a different report still does.
    #[tokio::test]
    async fn a_conflicting_report_write_says_the_takedown_stands() {
        let h = harness(20);
        let mut p = payload(REPORT_ID);
        p["policyId"] = json!(POLICY);
        call(
            &h.app,
            "POST",
            "/moderation/v1/reports",
            Some(&token(VIEWER)),
            Some(p),
        )
        .await;
        *h.store.conflict_update.lock().unwrap() = true;
        let id = REPORT_ID.to_lowercase();
        let uri = format!("/moderation/v1/reports/{id}");
        let patch = verified_takedown();
        let (status, _, body) = call(
            &h.app,
            "PATCH",
            &uri,
            Some(&token(MODERATOR)),
            Some(patch.clone()),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(body["error"], "report changed; read it again");
        assert_eq!(body["takedown"], "recorded");
        assert_eq!(body["policyId"], POLICY);
        let (item, _) = h.takedown_store.items.lock().unwrap()[POLICY].clone();
        assert!(item.is_active());
        assert_eq!(item.history.len(), 1);
        assert!(h.takedown_list.refuses(POLICY, &[BINDING]));

        let (status, _, _) = call(
            &h.app,
            "PATCH",
            &uri,
            Some(&token(MODERATOR)),
            Some(patch.clone()),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT);
        let (item, _) = h.takedown_store.items.lock().unwrap()[POLICY].clone();
        assert_eq!(item.history.len(), 1);

        // A second report about the same recording is a new decision.
        *h.store.conflict_update.lock().unwrap() = false;
        let other = "5b0c6f1e-2a3d-4c8e-9f10-0a1b2c3d4e5f";
        let mut p = payload(other);
        p["policyId"] = json!(POLICY);
        call(
            &h.app,
            "POST",
            "/moderation/v1/reports",
            Some(&token(VIEWER)),
            Some(p),
        )
        .await;
        let (status, _, _) = call(
            &h.app,
            "PATCH",
            &format!("/moderation/v1/reports/{other}"),
            Some(&token(MODERATOR)),
            Some(patch),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let (item, _) = h.takedown_store.items.lock().unwrap()[POLICY].clone();
        assert_eq!(item.history.len(), 2);
        assert_eq!(item.report_id.as_deref(), Some(other));
        assert_eq!(item.history[1].report_id.as_deref(), Some(other));
    }

    /// The accepted shapes: a report whose only target is the policy uuid,
    /// and a creator's report about their own recording.
    #[tokio::test]
    async fn policy_only_and_creator_reports_are_accepted_and_filtered() {
        let h = harness(20);
        let without = |sub: &str, keys: &[&str]| {
            let mut r = record(sub, &Uuid::new_v4().to_string());
            for k in keys {
                r.as_object_mut().unwrap().remove(*k);
            }
            r["policyId"] = json!(POLICY);
            r
        };
        let recording = ["creator", "contentId", "payloadHash", "payloadSize"];
        let policy_only = without(VIEWER, &recording);
        let (status, _, _) = call(
            &h.app,
            "POST",
            "/moderation/v1/reports",
            Some(&token(VIEWER)),
            Some(policy_only.clone()),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);

        const CREATOR: &str = "33333333-3333-3333-3333-333333333333";
        let mut own = without(CREATOR, &recording);
        own["creator"] = json!(format!("arkavo:{CREATOR}"));
        let own_id = own["id"].as_str().unwrap().to_string();
        h.passkey_status
            .set(Ok(PasskeyStatus::Held(CREATOR.into())));
        let (status, _, _) = call(
            &h.app,
            "POST",
            "/moderation/v1/reports",
            Some(&token(CREATOR)),
            Some(own),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);
        let stored = h.store.records.lock().unwrap()[&own_id].clone();
        assert!(stored.from_creator);
        let alert = h.notes.0.lock().unwrap()[1].1.clone();
        assert_eq!(alert["fromCreator"], true);

        let m = token(MODERATOR);
        let (_, _, body) = call(
            &h.app,
            "GET",
            "/moderation/v1/reports?fromCreator=true",
            Some(&m),
            None,
        )
        .await;
        let ids: Vec<&str> = body["reports"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["id"].as_str().unwrap())
            .collect();
        assert_eq!(ids, vec![own_id.as_str()]);
        let (_, _, body) = call(
            &h.app,
            "GET",
            "/moderation/v1/reports?fromCreator=false",
            Some(&m),
            None,
        )
        .await;
        assert_eq!(body["reports"].as_array().unwrap().len(), 1);
        assert_eq!(body["reports"][0]["fromCreator"], false);
        let (_, _, body) = call(&h.app, "GET", "/moderation/v1/reports", Some(&m), None).await;
        assert_eq!(body["reports"].as_array().unwrap().len(), 2);

        // fromCreator triggers nothing: the policy-only report is actioned
        // like any other, by a moderator.
        let policy_only_id = policy_only["id"].as_str().unwrap();
        let patch = json!({"status": "actioned", "actions": ["takedown"]});
        let uri = format!("/moderation/v1/reports/{policy_only_id}");
        let (status, _, _) = call(&h.app, "PATCH", &uri, Some(&m), Some(patch)).await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(h.takedown_list.active_count(), 0);
        put_direct(&h, POLICY).await;
        let (status, _, _) = call(
            &h.app,
            "PATCH",
            &format!("/moderation/v1/reports/{policy_only_id}"),
            Some(&m),
            Some(json!({"status": "actioned", "actions": ["takedown"]})),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(h.takedown_list.taken_down(POLICY).is_some());
    }

    #[tokio::test]
    async fn a_reported_policy_id_must_match_the_verified_one() {
        let h = harness(20);
        let mut p = payload(REPORT_ID);
        p["policyId"] = json!("11111111-2222-4333-8444-555555555555");
        assert_eq!(post(&h, VIEWER, p).await.0, StatusCode::CREATED);
        let uri = format!("/moderation/v1/reports/{}", REPORT_ID.to_lowercase());
        let t = token(MODERATOR);
        let (status, _, _) = call(&h.app, "PATCH", &uri, Some(&t), Some(verified_takedown())).await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(h.takedown_list.active_count(), 0);
        assert!(
            h.notes
                .0
                .lock()
                .unwrap()
                .iter()
                .all(|n| n.0 != "moderation.actions.takedown")
        );
    }

    #[tokio::test]
    async fn recording_takedowns_wait_for_their_switch() {
        let mut h = harness(20);
        let mut state = h.state();
        state.recording_takedowns = false;
        h.app = router(Arc::new(state));
        submit(&h, VIEWER, REPORT_ID).await;
        let uri = format!("/moderation/v1/reports/{}", REPORT_ID.to_lowercase());
        let t = token(MODERATOR);
        let (status, _, _) = call(&h.app, "PATCH", &uri, Some(&t), Some(verified_takedown())).await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert!(h.takedown_store.items.lock().unwrap().is_empty());
    }

    // ---- Takedown reader (catalog node) ----

    async fn put_direct(h: &Harness, policy: &str) {
        let (status, _, _) = call(
            &h.app,
            "PUT",
            &takedown_uri(policy),
            Some(&token(MODERATOR)),
            Some(json!({"reason": "private moderator note"})),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
    }

    #[tokio::test]
    async fn a_listed_service_reader_gets_the_complete_active_list() {
        let h = harness(20);
        let later = "ffffffff-0000-4000-8000-000000000000";
        let earlier = "00000000-aaaa-4000-8000-000000000000";
        let lifted = "77777777-7777-4777-8777-777777777777";
        put_direct(&h, later).await;
        put_direct(&h, earlier).await;
        put_direct(&h, lifted).await;
        call(
            &h.app,
            "DELETE",
            &takedown_uri(lifted),
            Some(&token(MODERATOR)),
            Some(json!({"reason": "appeal"})),
        )
        .await;
        let (status, _, body) = call(
            &h.app,
            "GET",
            "/moderation/v1/takedowns?state=active",
            Some(&service_token(NODE)),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["complete"], true);
        let items = body["takedowns"].as_array().unwrap();
        // Sorted by policyId; the lifted one is absent.
        let ids: Vec<&str> = items
            .iter()
            .map(|t| t["policyId"].as_str().unwrap())
            .collect();
        assert_eq!(ids, vec![earlier, later]);
        for t in items {
            // Key order depends on serde_json's `preserve_order`, which
            // another feature may switch on; compare as a set.
            let mut keys: Vec<&String> = t.as_object().unwrap().keys().collect();
            keys.sort();
            assert_eq!(keys, vec!["decidedAt", "policyId"], "{t}");
            assert!(t["decidedAt"].is_i64());
        }
        let text = body.to_string();
        for leak in [
            "history",
            "\"by\"",
            "reason\"",
            MODERATOR,
            "private moderator note",
        ] {
            assert!(!text.contains(leak), "{leak} in {text}");
        }
        // The default state is active too.
        let (status, _, same) = call(
            &h.app,
            "GET",
            "/moderation/v1/takedowns",
            Some(&service_token(NODE)),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(same, body);
    }

    #[tokio::test]
    async fn the_reader_list_comes_from_the_store_not_the_cache() {
        let h = harness(20);
        // Written by another instance: in the table, not in this one's map.
        let item = takedown::Takedown::taken_down(None, POLICY, "m", 5, "r", None);
        h.takedown_store.put(&item, None).await.unwrap();
        assert!(h.takedown_list.taken_down(POLICY).is_none());
        let (_, _, body) = call(
            &h.app,
            "GET",
            "/moderation/v1/takedowns?state=active",
            Some(&service_token(NODE)),
            None,
        )
        .await;
        assert_eq!(
            body["takedowns"],
            json!([{"policyId": POLICY, "decidedAt": 5}])
        );
    }

    #[tokio::test]
    async fn only_listed_service_clients_read_takedowns() {
        let h = harness(20);
        let uri = "/moderation/v1/takedowns?state=active";
        // Listed for suspensions, not takedowns.
        let (status, _, body) = call(&h.app, "GET", uri, Some(&service_token(READER)), None).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(body.get("takedowns").is_none());
        // A token minted for another resource server is not this server's.
        let other_aud = service_token_for(NODE, &[NODE, "https://other.example"]);
        assert_eq!(
            call(&h.app, "GET", uri, Some(&other_aud), None).await.0,
            StatusCode::UNAUTHORIZED
        );
        // A person who is not a moderator.
        assert_eq!(
            call(&h.app, "GET", uri, Some(&token(VIEWER)), None).await.0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            call(&h.app, "GET", uri, None, None).await.0,
            StatusCode::UNAUTHORIZED
        );
    }

    #[tokio::test]
    async fn a_reader_cannot_list_lifted_takedowns_or_write() {
        let h = harness(20);
        let node = service_token(NODE);
        let (status, _, _) = call(
            &h.app,
            "GET",
            "/moderation/v1/takedowns?state=lifted",
            Some(&node),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        for method in ["PUT", "DELETE"] {
            let (status, _, _) = call(
                &h.app,
                method,
                &takedown_uri(POLICY),
                Some(&node),
                Some(json!({"reason": "r"})),
            )
            .await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{method}");
        }
        assert!(h.takedown_store.items.lock().unwrap().is_empty());
        // Moderators keep the full response.
        put_direct(&h, POLICY).await;
        let (_, _, body) = call(
            &h.app,
            "GET",
            "/moderation/v1/takedowns?state=active",
            Some(&token(MODERATOR)),
            None,
        )
        .await;
        assert!(body.get("complete").is_none());
        assert_eq!(body["takedowns"][0]["history"][0]["by"], MODERATOR);
    }

    #[tokio::test]
    async fn a_reader_gets_503_never_a_partial_list() {
        let h = harness(20);
        put_direct(&h, POLICY).await;
        *h.takedown_store.fail.lock().unwrap() = true;
        let (status, _, body) = call(
            &h.app,
            "GET",
            "/moderation/v1/takedowns?state=active",
            Some(&service_token(NODE)),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert!(body.get("takedowns").is_none());
        assert!(body.get("complete").is_none());
    }

    #[tokio::test]
    async fn a_report_takedown_carries_its_payload_hash_and_reasons() {
        let h = harness(20);
        let mut p = payload(REPORT_ID);
        p["policyId"] = json!(POLICY);
        p["reasons"] = json!(["copyright", "spam"]);
        call(
            &h.app,
            "POST",
            "/moderation/v1/reports",
            Some(&token(VIEWER)),
            Some(p),
        )
        .await;
        put_direct(&h, POLICY).await;
        let id = REPORT_ID.to_lowercase();
        let (status, _, _) = call(
            &h.app,
            "PATCH",
            &format!("/moderation/v1/reports/{id}"),
            Some(&token(MODERATOR)),
            Some(json!({"status": "actioned", "actions": ["takedown"], "note": "private"})),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let (item, _) = h.takedown_store.items.lock().unwrap()[POLICY].clone();
        assert_eq!(item.payload_hash.as_deref(), Some(PAYLOAD_HASH));
        assert_eq!(
            item.report_reasons,
            Some(vec![
                crate::modules::moderation::report::Reason::Copyright,
                crate::modules::moderation::report::Reason::Spam
            ])
        );
        let (_, _, body) = call(
            &h.app,
            "GET",
            "/moderation/v1/takedowns?state=active",
            Some(&service_token(NODE)),
            None,
        )
        .await;
        assert_eq!(
            body,
            json!({"complete": true, "takedowns": [{
                "policyId": POLICY,
                "decidedAt": item.since,
                "reportId": id,
                "payloadHash": PAYLOAD_HASH,
                "reportReasons": ["copyright", "spam"]
            }]})
        );
        // A direct re-takedown has neither: latest wins.
        put_direct(&h, POLICY).await;
        let (item, _) = h.takedown_store.items.lock().unwrap()[POLICY].clone();
        assert_eq!((item.payload_hash, item.report_reasons), (None, None));
    }

    async fn read_as_node(h: &Harness) -> (StatusCode, Value) {
        let (status, _, body) = call(
            &h.app,
            "GET",
            "/moderation/v1/takedowns?state=active",
            Some(&service_token(NODE)),
            None,
        )
        .await;
        (status, body)
    }

    #[test]
    fn the_reader_bound_is_20000_items_and_4_mib() {
        assert_eq!(
            ReaderLimits::default(),
            ReaderLimits {
                max_items: 20_000,
                max_bytes: 4_194_304
            }
        );
    }

    #[tokio::test]
    async fn a_reader_list_over_the_item_bound_is_503_not_truncated() {
        let limits = ReaderLimits {
            max_items: 2,
            max_bytes: MAX_READER_BYTES,
        };
        let h = harness_limited(20, true, limits);
        let ids = [
            "11111111-1111-4111-8111-111111111111",
            "22222222-2222-4222-8222-222222222222",
            "33333333-3333-4333-8333-333333333333",
        ];
        put_direct(&h, ids[0]).await;
        put_direct(&h, ids[1]).await;
        // At the bound: served.
        let (status, body) = read_as_node(&h).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["takedowns"].as_array().unwrap().len(), 2);
        // Over it: 503, with no list at all.
        put_direct(&h, ids[2]).await;
        let (status, body) = read_as_node(&h).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(body, json!({"error": "takedown store unavailable"}));
    }

    #[tokio::test]
    async fn a_reader_list_over_the_size_bound_is_503_not_truncated() {
        // One item serialises to about 90 bytes.
        let limits = ReaderLimits {
            max_items: MAX_READER_ITEMS,
            max_bytes: 150,
        };
        let h = harness_limited(20, true, limits);
        put_direct(&h, "11111111-1111-4111-8111-111111111111").await;
        let (status, body) = read_as_node(&h).await;
        assert_eq!(status, StatusCode::OK);
        assert!(body.to_string().len() <= 150);
        put_direct(&h, "22222222-2222-4222-8222-222222222222").await;
        let (status, body) = read_as_node(&h).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(body, json!({"error": "takedown store unavailable"}));
    }

    #[tokio::test]
    async fn a_reader_list_names_each_policy_once_in_order() {
        let h = harness(20);
        let ids = [
            "cccccccc-0000-4000-8000-000000000000",
            "aaaaaaaa-0000-4000-8000-000000000000",
            "bbbbbbbb-0000-4000-8000-000000000000",
        ];
        for id in ids {
            put_direct(&h, id).await;
        }
        // Taken down again, and lifted and taken down again: still one entry.
        put_direct(&h, ids[0]).await;
        call(
            &h.app,
            "DELETE",
            &takedown_uri(ids[1]),
            Some(&token(MODERATOR)),
            Some(json!({"reason": "appeal"})),
        )
        .await;
        put_direct(&h, ids[1]).await;
        let (status, body) = read_as_node(&h).await;
        assert_eq!(status, StatusCode::OK);
        let listed: Vec<String> = body["takedowns"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["policyId"].as_str().unwrap().to_string())
            .collect();
        let unique: std::collections::BTreeSet<&String> = listed.iter().collect();
        assert_eq!(unique.len(), listed.len(), "duplicate policyId: {listed:?}");
        let mut sorted = listed.clone();
        sorted.sort();
        assert_eq!(listed, sorted);
        assert_eq!(listed.len(), 3);
    }

    mod publishing_approvals {
        use super::*;
        include!("approvals_tests.rs");
    }
}
