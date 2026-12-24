//! Takedowns of recordings keyed on the TDF policy uuid, enforced at FairPlay
//! key release. One item per policy uuid in its own DynamoDB table
//! (`MODERATION_TAKEDOWNS_TABLE`), never deleted: a lift sets `state=lifted`
//! and appends to `history`. Every arks instance keeps the active uuids in
//! memory, refreshed by a full scan every `TAKEDOWN_REFRESH_SECS`, so key
//! release checks a takedown with no I/O. See `docs/moderation.md`.

use super::report::Reason;
use super::store::StoreError;
use async_trait::async_trait;
use aws_sdk_dynamodb::types::AttributeValue;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use nanotdf::{error, info, warn};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant, SystemTime};

use super::takedown_saved::SavedList;

/// Every package bound to the uuid is refused.
pub const SCOPE_ALL: &str = "all";
/// Only the recordings in [`Takedown::recordings`] are refused, told apart by
/// their policy bindings: an HMAC of the policy under the recording's own key,
/// so another package that names the same uuid never matches.
pub const SCOPE_RECORDING: &str = "recording";
/// Most policy bindings one recording's takedown names.
pub const MAX_POLICY_BINDINGS: usize = 16;
/// Longest takedown or lift reason, as for suspensions.
pub const MAX_REASON_LEN: usize = 1_024;
/// Attempts at a read-modify-write before a concurrent change is reported.
const WRITE_ATTEMPTS: usize = 3;
/// A scan slower than this counts as failed, so a hung store raises the stale
/// alarm (and fails startup) instead of waiting forever.
pub const SCAN_TIMEOUT: Duration = Duration::from_secs(30);

/// The active items, within [`SCAN_TIMEOUT`].
pub async fn scan_active(store: &dyn TakedownStore) -> Result<Vec<Takedown>, StoreError> {
    tokio::time::timeout(SCAN_TIMEOUT, store.scan(Some(State::Active)))
        .await
        .unwrap_or_else(|_| Err(StoreError::Unavailable("scan timed out".into())))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum State {
    Active,
    Lifted,
}

impl State {
    pub fn as_str(self) -> &'static str {
        match self {
            State::Active => "active",
            State::Lifted => "lifted",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "active" => Some(State::Active),
            "lifted" => Some(State::Lifted),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HistoryAction {
    Takedown,
    Lift,
}

/// One takedown or lift, appended and never changed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HistoryEntry {
    pub action: HistoryAction,
    /// The moderator's account (token `sub` without the `arkavo:` prefix).
    pub by: String,
    pub at: i64,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub report_id: Option<String>,
    pub scope: String,
    /// With `recording`: which one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload_hash: Option<String>,
}

/// One recording of a `recording` takedown.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Recording {
    /// BLAKE3 of its TDF.
    pub payload_hash: String,
    /// Its manifest's policy bindings, each the standard base64 of 32 bytes.
    pub policy_bindings: Vec<String>,
}

/// A policy binding in either form a manifest writes it, base64 of the 32
/// bytes or of their hex, as bytes.
pub fn binding_bytes(binding: &str) -> Option<[u8; 32]> {
    let raw = STANDARD.decode(binding.trim()).ok()?;
    <[u8; 32]>::try_from(raw.as_slice())
        .ok()
        .or_else(|| hex::decode(&raw).ok()?.try_into().ok())
}

/// What an active takedown refuses under its uuid.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Coverage {
    pub scope: String,
    /// The refused bindings when only recordings are; empty: everything.
    pub bindings: Vec<[u8; 32]>,
}

impl Coverage {
    /// An unknown scope, or a `recording` one without usable bindings,
    /// refuses everything under the uuid.
    pub fn new<'a>(scope: &str, bindings: impl IntoIterator<Item = &'a String>) -> Self {
        let decoded: Option<Vec<[u8; 32]>> = if scope == SCOPE_RECORDING {
            bindings.into_iter().map(|b| binding_bytes(b)).collect()
        } else {
            None
        };
        Self {
            scope: scope.to_string(),
            bindings: decoded.unwrap_or_default(),
        }
    }

    fn whole(&self) -> bool {
        self.bindings.is_empty()
    }

    fn covers(&self, bindings: &[[u8; 32]]) -> bool {
        self.whole() || self.bindings.iter().any(|b| bindings.contains(b))
    }
}

#[cfg(test)]
impl From<&str> for Coverage {
    fn from(scope: &str) -> Self {
        Self::new(scope, [])
    }
}

/// The stored item for one policy uuid.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Takedown {
    /// Lowercase canonical (hyphenated) UUID; the table's partition key.
    pub policy_uuid: String,
    pub state: State,
    /// `all` or `recording`. Kept as a string so an item a later version
    /// writes with another scope still decodes; key release then refuses the
    /// whole uuid.
    pub scope: String,
    /// With `recording`: the recordings taken down.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recordings: Vec<Recording>,
    /// When the current (or last) takedown began, Unix seconds.
    pub since: i64,
    /// The latest takedown's reason.
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub report_id: Option<String>,
    /// The latest takedown's report's `payloadHash`, when a report action
    /// took it down and the report had one. Direct takedowns have none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload_hash: Option<String>,
    /// The latest takedown's report's reason codes, as the report stores
    /// them, when a report action took it down.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub report_reasons: Option<Vec<Reason>>,
    #[serde(default)]
    pub history: Vec<HistoryEntry>,
}

/// What decided a takedown. `reportId`, `payloadHash` and `reportReasons`
/// on the item always describe the latest takedown, so a re-takedown
/// replaces all three (latest wins, absence included).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Origin {
    pub report_id: Option<String>,
    pub payload_hash: Option<String>,
    pub report_reasons: Option<Vec<Reason>>,
    /// Take only this recording down; `None` is the whole uuid.
    pub recording: Option<Recording>,
}

impl Origin {
    /// A moderator's direct takedown, naming at most a report ID.
    pub fn direct(report_id: Option<&str>) -> Self {
        Self {
            report_id: report_id.map(str::to_string),
            ..Self::default()
        }
    }
}

impl Takedown {
    pub fn is_active(&self) -> bool {
        self.state == State::Active
    }

    pub fn coverage(&self) -> Coverage {
        Coverage::new(
            &self.scope,
            self.recordings.iter().flat_map(|r| &r.policy_bindings),
        )
    }

    /// Whether this item already refuses what `origin` asks for.
    fn covers(&self, origin: &Origin) -> bool {
        let coverage = self.coverage();
        match &origin.recording {
            None => coverage.whole(),
            Some(r) => r
                .policy_bindings
                .iter()
                .all(|b| binding_bytes(b).is_some_and(|b| coverage.covers(&[b]))),
        }
    }

    /// [`Self::taken_down_by`] for a direct takedown naming at most a report.
    #[cfg(test)]
    pub fn taken_down(
        existing: Option<Takedown>,
        policy_uuid: &str,
        by: &str,
        at: i64,
        reason: &str,
        report_id: Option<&str>,
    ) -> Takedown {
        Self::taken_down_by(
            existing,
            policy_uuid,
            by,
            at,
            reason,
            &Origin::direct(report_id),
        )
    }

    /// The item after a moderator takes the uuid down. Taking down an active
    /// item again is idempotent: it stays active from its first `since` and
    /// the new takedown is appended to its history.
    pub fn taken_down_by(
        existing: Option<Takedown>,
        policy_uuid: &str,
        by: &str,
        at: i64,
        reason: &str,
        origin: &Origin,
    ) -> Takedown {
        if let Some(t) = existing.as_ref().filter(|t| t.repeats(origin)) {
            return t.clone();
        }
        let scope = match origin.recording {
            None => SCOPE_ALL,
            Some(_) => SCOPE_RECORDING,
        };
        let entry = HistoryEntry {
            action: HistoryAction::Takedown,
            by: by.to_string(),
            at,
            reason: reason.to_string(),
            report_id: origin.report_id.clone(),
            scope: scope.to_string(),
            payload_hash: origin.recording.as_ref().map(|r| r.payload_hash.clone()),
        };
        let mut t = existing.unwrap_or_else(|| Takedown {
            policy_uuid: policy_uuid.to_string(),
            state: State::Lifted,
            scope: scope.to_string(),
            recordings: Vec::new(),
            since: at,
            reason: String::new(),
            report_id: None,
            payload_hash: None,
            report_reasons: None,
            history: Vec::new(),
        });
        if !t.is_active() {
            t.since = at;
            t.scope = scope.to_string();
            t.recordings.clear();
        }
        t.state = State::Active;
        match &origin.recording {
            // The whole uuid overrides any narrower scope.
            None => {
                t.scope = SCOPE_ALL.to_string();
                t.recordings.clear();
            }
            // One recording never narrows a wider takedown.
            Some(r) if t.scope == SCOPE_RECORDING => {
                t.recordings
                    .retain(|old| old.payload_hash != r.payload_hash);
                t.recordings.push(r.clone());
            }
            Some(_) => {}
        }
        t.reason = reason.to_string();
        t.report_id = origin.report_id.clone();
        t.payload_hash = origin.payload_hash.clone();
        t.report_reasons = origin.report_reasons.clone();
        t.history.push(entry);
        t
    }

    /// True when this active item was last taken down for the same report,
    /// so a retry of that report's action changes nothing: no second history
    /// entry, no new reason. A takedown with no report, or another report,
    /// is not a repeat.
    pub fn repeats(&self, origin: &Origin) -> bool {
        origin.report_id.is_some()
            && self.is_active()
            && self.covers(origin)
            && self.history.last().is_some_and(|h| {
                h.action == HistoryAction::Takedown && h.report_id == origin.report_id
            })
    }

    /// The item after a lift, or `None` when it is not active.
    pub fn lifted(mut self, by: &str, at: i64, reason: &str) -> Option<Takedown> {
        if !self.is_active() {
            return None;
        }
        self.state = State::Lifted;
        self.history.push(HistoryEntry {
            action: HistoryAction::Lift,
            by: by.to_string(),
            at,
            reason: reason.to_string(),
            report_id: None,
            scope: self.scope.clone(),
            payload_hash: None,
        });
        Some(self)
    }
}

/// `s` itself when it is already a lowercase hyphenated UUID, the only form
/// the routes, report `policyId` and the session-start hint accept. Key
/// release lowercases a hyphenated uuid of either case to the same form.
pub fn strict_uuid(s: &str) -> Option<String> {
    crate::modules::license::tdf_policy::hyphenated_uuid(s).filter(|c| c == s)
}

#[async_trait]
pub trait TakedownStore: Send + Sync {
    /// The item and its version.
    async fn get(&self, policy_uuid: &str) -> Result<Option<(Takedown, i64)>, StoreError>;
    /// Write `item` only while the stored one is still at `expected` (absent
    /// when `None`); `StatusChanged` otherwise, so concurrent writers never
    /// lose each other's history.
    async fn put(&self, item: &Takedown, expected: Option<i64>) -> Result<(), StoreError>;
    /// Every item (with `state`, only those), reading the whole table. A
    /// failure on any page fails the call.
    async fn scan(&self, state: Option<State>) -> Result<Vec<Takedown>, StoreError>;
}

/// Record a moderator's takedown, retrying on a concurrent change.
pub async fn take_down(
    store: &dyn TakedownStore,
    policy_uuid: &str,
    by: &str,
    at: i64,
    reason: &str,
    report_id: Option<&str>,
) -> Result<Takedown, StoreError> {
    take_down_by(
        store,
        policy_uuid,
        by,
        at,
        reason,
        &Origin::direct(report_id),
    )
    .await
}

/// [`take_down`] with everything known about what decided it.
pub async fn take_down_by(
    store: &dyn TakedownStore,
    policy_uuid: &str,
    by: &str,
    at: i64,
    reason: &str,
    origin: &Origin,
) -> Result<Takedown, StoreError> {
    for _ in 0..WRITE_ATTEMPTS {
        let loaded = store.get(policy_uuid).await?;
        if let Some((t, _)) = loaded.as_ref().filter(|(t, _)| t.repeats(origin)) {
            return Ok(t.clone());
        }
        let version = loaded.as_ref().map(|(_, v)| *v);
        let next =
            Takedown::taken_down_by(loaded.map(|(t, _)| t), policy_uuid, by, at, reason, origin);
        match store.put(&next, version).await {
            Ok(()) => return Ok(next),
            Err(StoreError::StatusChanged) => continue,
            Err(e) => return Err(e),
        }
    }
    Err(StoreError::Unavailable(
        "takedown kept changing; try again".into(),
    ))
}

/// What a lift found.
#[derive(Debug, PartialEq, Eq)]
pub enum LiftOutcome {
    /// No item for this uuid.
    NotFound,
    /// The item was already lifted; it is unchanged.
    AlreadyLifted(Takedown),
    Lifted(Takedown),
}

/// Lift a takedown, retrying on a concurrent change.
pub async fn lift(
    store: &dyn TakedownStore,
    policy_uuid: &str,
    by: &str,
    at: i64,
    reason: &str,
) -> Result<LiftOutcome, StoreError> {
    for _ in 0..WRITE_ATTEMPTS {
        let Some((current, version)) = store.get(policy_uuid).await? else {
            return Ok(LiftOutcome::NotFound);
        };
        let Some(next) = current.clone().lifted(by, at, reason) else {
            return Ok(LiftOutcome::AlreadyLifted(current));
        };
        match store.put(&next, Some(version)).await {
            Ok(()) => return Ok(LiftOutcome::Lifted(next)),
            Err(StoreError::StatusChanged) => continue,
            Err(e) => return Err(e),
        }
    }
    Err(StoreError::Unavailable(
        "takedown kept changing; try again".into(),
    ))
}

/// DynamoDB table: hash key `policyUuid` (S). Each item carries `state` (S),
/// the record JSON in `record` (S), `version` (N), which guards every
/// read-modify-write, and for the platform's KAS, which reads the same table,
/// `scope` (S) and with `recording` its `policyBindings` (L of S). No TTL: takedowns are never deleted.
pub struct DynamoTakedownStore {
    client: aws_sdk_dynamodb::Client,
    table: String,
}

impl DynamoTakedownStore {
    pub fn new(client: aws_sdk_dynamodb::Client, table: String) -> Self {
        Self { client, table }
    }

    fn decode(item: &HashMap<String, AttributeValue>) -> Result<(Takedown, i64), StoreError> {
        let json = item
            .get("record")
            .and_then(|v| v.as_s().ok())
            .ok_or_else(|| StoreError::Unavailable("item has no record".into()))?;
        let record: Takedown = serde_json::from_str(json)
            .map_err(|e| StoreError::Unavailable(format!("decode: {e}")))?;
        let version = item
            .get("version")
            .and_then(|v| v.as_n().ok())
            .and_then(|n| n.parse::<i64>().ok())
            .ok_or_else(|| StoreError::Unavailable("item has no version".into()))?;
        Ok((record, version))
    }
}

fn unavailable<E: std::fmt::Display>(e: E) -> StoreError {
    StoreError::Unavailable(e.to_string())
}

#[async_trait]
impl TakedownStore for DynamoTakedownStore {
    async fn get(&self, policy_uuid: &str) -> Result<Option<(Takedown, i64)>, StoreError> {
        let out = self
            .client
            .get_item()
            .table_name(&self.table)
            .key("policyUuid", AttributeValue::S(policy_uuid.to_string()))
            .consistent_read(true)
            .send()
            .await
            .map_err(|e| unavailable(aws_sdk_dynamodb::error::DisplayErrorContext(e)))?;
        out.item().map(Self::decode).transpose()
    }

    async fn put(&self, item: &Takedown, expected: Option<i64>) -> Result<(), StoreError> {
        let json = serde_json::to_string(item)
            .map_err(|e| StoreError::Unavailable(format!("encode: {e}")))?;
        let next = expected.map_or(1, |v| v + 1);
        let mut put = self
            .client
            .put_item()
            .table_name(&self.table)
            .item("policyUuid", AttributeValue::S(item.policy_uuid.clone()))
            .item("state", AttributeValue::S(item.state.as_str().into()))
            .item("scope", AttributeValue::S(item.scope.clone()))
            .item("record", AttributeValue::S(json))
            .item("version", AttributeValue::N(next.to_string()));
        if item.scope == SCOPE_RECORDING {
            let bindings = item
                .recordings
                .iter()
                .flat_map(|r| &r.policy_bindings)
                .map(|b| AttributeValue::S(b.clone()))
                .collect();
            put = put.item("policyBindings", AttributeValue::L(bindings));
        }
        put = match expected {
            None => put.condition_expression("attribute_not_exists(policyUuid)"),
            Some(v) => put
                .condition_expression("version = :v")
                .expression_attribute_values(":v", AttributeValue::N(v.to_string())),
        };
        match put.send().await {
            Ok(_) => Ok(()),
            Err(e)
                if e.as_service_error().is_some_and(|s| {
                    s.is_conditional_check_failed_exception()
                        || s.is_transaction_conflict_exception()
                }) =>
            {
                Err(StoreError::StatusChanged)
            }
            Err(e) => Err(unavailable(aws_sdk_dynamodb::error::DisplayErrorContext(e))),
        }
    }

    async fn scan(&self, state: Option<State>) -> Result<Vec<Takedown>, StoreError> {
        let mut out = Vec::new();
        let mut start: Option<HashMap<String, AttributeValue>> = None;
        loop {
            let mut scan = self
                .client
                .scan()
                .table_name(&self.table)
                .consistent_read(true)
                .set_exclusive_start_key(start.take());
            if let Some(s) = state {
                // `state` is a DynamoDB reserved word.
                scan = scan
                    .filter_expression("#st = :st")
                    .expression_attribute_names("#st", "state")
                    .expression_attribute_values(":st", AttributeValue::S(s.as_str().into()));
            }
            let page = scan
                .send()
                .await
                .map_err(|e| unavailable(aws_sdk_dynamodb::error::DisplayErrorContext(e)))?;
            for item in page.items() {
                let (t, _) = Self::decode(item)?;
                // The record is authoritative; the attribute is for the filter.
                if state.is_none_or(|s| s == t.state) {
                    out.push(t);
                }
            }
            match page.last_evaluated_key() {
                Some(k) if !k.is_empty() => start = Some(k.clone()),
                _ => break,
            }
        }
        out.sort_by(|a, b| (a.since, &a.policy_uuid).cmp(&(b.since, &b.policy_uuid)));
        Ok(out)
    }
}

/// The active takedowns, `policy uuid -> coverage`, swapped whole on each
/// refresh so a reader never sees a half-built map.
#[derive(Default)]
pub struct TakedownList {
    map: RwLock<Arc<HashMap<String, Coverage>>>,
    /// Bumped by every [`Self::apply`], under the write lock. A refresh
    /// replaces the map only if no local change landed during its scan.
    generation: AtomicU64,
}

impl TakedownList {
    pub fn from_items(items: &[Takedown]) -> Self {
        let list = Self::default();
        list.replace(items);
        list
    }

    fn snapshot(&self) -> Arc<HashMap<String, Coverage>> {
        self.map.read().unwrap_or_else(|p| p.into_inner()).clone()
    }

    /// Replace the whole map with the active items in `items`.
    pub fn replace(&self, items: &[Takedown]) {
        let next: HashMap<String, Coverage> = items
            .iter()
            .filter(|t| t.is_active())
            .map(|t| (t.policy_uuid.clone(), t.coverage()))
            .collect();
        *self.map.write().unwrap_or_else(|p| p.into_inner()) = Arc::new(next);
    }

    /// Replace the map with the active items in `items` only if no
    /// [`Self::apply`] happened since `generation` was read; checked and
    /// swapped under one write lock. `false` when it raced and nothing
    /// changed.
    pub fn replace_if_unchanged(&self, items: &[Takedown], generation: u64) -> bool {
        let next: HashMap<String, Coverage> = items
            .iter()
            .filter(|t| t.is_active())
            .map(|t| (t.policy_uuid.clone(), t.coverage()))
            .collect();
        let mut guard = self.map.write().unwrap_or_else(|p| p.into_inner());
        if self.generation.load(Ordering::SeqCst) != generation {
            return false;
        }
        *guard = Arc::new(next);
        true
    }

    /// The local-change generation, read before a scan.
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::SeqCst)
    }

    /// Apply one item just written by this instance, so it enforces at once
    /// instead of at the next refresh.
    pub fn apply(&self, item: &Takedown) {
        let mut guard = self.map.write().unwrap_or_else(|p| p.into_inner());
        let mut next = (**guard).clone();
        if item.is_active() {
            next.insert(item.policy_uuid.clone(), item.coverage());
        } else {
            next.remove(&item.policy_uuid);
        }
        *guard = Arc::new(next);
        self.generation.fetch_add(1, Ordering::SeqCst);
    }

    /// The uuid when all of it is taken down. O(1), no I/O. Exact match:
    /// callers pass the lowercase hyphenated form, via `hyphenated_uuid`.
    /// For the session-start hint, which knows no policy binding.
    pub fn taken_down(&self, policy_uuid: &str) -> Option<String> {
        self.refuses(policy_uuid, &[])
            .then(|| policy_uuid.to_string())
    }

    /// Whether a takedown covers a package with this policy uuid and these
    /// verified policy bindings. O(1), no I/O; the uuid as for
    /// [`Self::taken_down`].
    pub fn refuses(&self, policy_uuid: &str, bindings: &[[u8; 32]]) -> bool {
        self.snapshot()
            .get(policy_uuid)
            .is_some_and(|c| c.covers(bindings))
    }

    /// How many takedowns are active.
    pub fn active_count(&self) -> usize {
        self.snapshot().len()
    }

    /// Every active takedown, for the saved copy.
    pub fn entries(&self) -> Vec<(String, Coverage)> {
        self.snapshot()
            .iter()
            .map(|(u, s)| (u.clone(), s.clone()))
            .collect()
    }

    /// A list holding exactly `entries`, from the saved copy.
    pub fn from_entries(entries: Vec<(String, Coverage)>) -> Self {
        let list = Self::default();
        *list.map.write().unwrap_or_else(|p| p.into_inner()) =
            Arc::new(entries.into_iter().collect());
        list
    }
}

/// What one refresh did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refreshed {
    /// Loaded; the number of active takedowns.
    Loaded(usize),
    /// Loaded after the stale alarm had fired.
    Recovered(usize),
    /// The store was read, but a local change landed during the scan and
    /// again during the one rescan: the current map is kept for the next
    /// refresh to reconcile. Counts as a successful read for the alarm.
    Raced(usize),
    /// Failed; the last map is kept. `stale` when the last success is older
    /// than the alarm threshold, and the ERROR alarm was logged.
    Failed { stale: bool },
}

/// Scans per refresh: the first, and one rescan if a local change raced it.
const REFRESH_SCANS: usize = 2;

pub struct Refresher {
    pub list: Arc<TakedownList>,
    pub store: Arc<dyn TakedownStore>,
    pub stale_after: Duration,
    last_success: Instant,
    alarmed: bool,
    /// Written after every successful read, when configured.
    saved: Option<Arc<SavedList>>,
    /// The list came from the saved copy at startup and no live read has
    /// succeeded since: every failed refresh logs at ERROR.
    from_saved: bool,
}

impl Refresher {
    /// A refresher whose last successful load was at `loaded_at`.
    pub fn new(
        list: Arc<TakedownList>,
        store: Arc<dyn TakedownStore>,
        stale_after: Duration,
        loaded_at: Instant,
    ) -> Self {
        Self {
            list,
            store,
            stale_after,
            last_success: loaded_at,
            alarmed: false,
            saved: None,
            from_saved: false,
        }
    }

    /// Save the list after every successful read.
    pub fn with_saved(mut self, saved: Option<Arc<SavedList>>) -> Self {
        self.saved = saved;
        self
    }

    /// The list was started from the saved copy; no live read yet.
    pub fn started_from_saved(mut self) -> Self {
        self.from_saved = true;
        self
    }

    /// Scan once and swap the map in; on failure keep the last map. `now` is
    /// injected so tests can move the clock.
    pub async fn refresh_once(&mut self, now: Instant) -> Refreshed {
        let mut read = false;
        let mut replaced = false;
        let mut failure = None;
        for _ in 0..REFRESH_SCANS {
            // A local `apply` during the scan bumps the generation, so a scan
            // that read the table before it never overwrites it.
            let generation = self.list.generation();
            match scan_active(self.store.as_ref()).await {
                Ok(items) => {
                    read = true;
                    if self.list.replace_if_unchanged(&items, generation) {
                        replaced = true;
                        break;
                    }
                }
                Err(e) => {
                    failure = Some(e);
                    break;
                }
            }
        }
        if !read {
            let detail = match failure {
                Some(StoreError::Unavailable(d)) => d,
                Some(StoreError::StatusChanged) | None => "changed".into(),
            };
            let age = now.saturating_duration_since(self.last_success);
            if self.from_saved {
                error!(
                    "takedown list is the saved copy, last read from the table {}s ago; \
                     takedowns issued since are not enforced until a read succeeds: {detail}",
                    age.as_secs()
                );
            }
            return if age > self.stale_after {
                self.alarmed = true;
                error!(
                    "takedown list stale: last loaded {}s ago, keeping {} active: {detail}",
                    age.as_secs(),
                    self.list.active_count()
                );
                Refreshed::Failed { stale: true }
            } else {
                warn!("takedown refresh failed, keeping the last list: {detail}");
                Refreshed::Failed { stale: false }
            };
        }
        // The store answered, even if the map was kept.
        self.last_success = now;
        if std::mem::take(&mut self.from_saved) {
            info!("takedown list read from the table; no longer the saved copy");
        }
        save_copy(self.saved.as_ref(), &self.list).await;
        let n = self.list.active_count();
        let recovered = std::mem::take(&mut self.alarmed);
        if recovered {
            info!("takedown list recovered: {n} active");
        }
        if !replaced {
            warn!(
                "takedown refresh raced local changes; keeping the current list until the next refresh"
            );
            return Refreshed::Raced(n);
        }
        if recovered {
            Refreshed::Recovered(n)
        } else {
            Refreshed::Loaded(n)
        }
    }

    /// Refresh every `every`, starting one period from now (the first load
    /// already happened).
    pub fn spawn(mut self, every: Duration) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let mut tick = tokio::time::interval_at(tokio::time::Instant::now() + every, every);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tick.tick().await;
                self.refresh_once(Instant::now()).await;
            }
        })
    }
}

/// Write the saved copy, if configured. A failure is logged and never stops
/// enforcement: the in-memory list is what key release reads. It is written on the blocking pool: the write ends in two fsyncs,
/// which must not hold a runtime worker that serves key release.
async fn save_copy(saved: Option<&Arc<SavedList>>, list: &TakedownList) {
    let Some(saved) = saved.cloned() else {
        return;
    };
    let entries = list.entries();
    match tokio::task::spawn_blocking(move || saved.save(&entries, SystemTime::now())).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => warn!("takedown list: could not update the saved copy: {e}"),
        Err(e) => warn!("takedown list: saved copy task failed: {e}"),
    }
}

/// Load the list once, then refresh it in the background. The first load
/// must succeed, unless a saved copy is configured and is intact and young
/// enough, in which case arks starts from it and says so at ERROR until a
/// live read succeeds. With no usable copy arks does not start.
pub async fn start(
    store: Arc<dyn TakedownStore>,
    refresh: Duration,
    stale_after: Duration,
    saved: Option<Arc<SavedList>>,
) -> Result<Arc<TakedownList>, String> {
    let (list, refresher) = first_load(store, stale_after, saved, SystemTime::now()).await?;
    refresher.spawn(refresh);
    Ok(list)
}

/// One live scan of the table, as at startup, with no background refresh and
/// no saved copy: `arks --preflight` uses it so a deploy needs a table that
/// answers now.
pub async fn load_once(store: &dyn TakedownStore) -> Result<Arc<TakedownList>, String> {
    let items = scan_active(store)
        .await
        .map_err(|e| format!("takedown list: first load failed: {e:?}"))?;
    let list = Arc::new(TakedownList::from_items(&items));
    info!("takedown list loaded: {} active", list.active_count());
    Ok(list)
}

async fn first_load(
    store: Arc<dyn TakedownStore>,
    stale_after: Duration,
    saved: Option<Arc<SavedList>>,
    wall_now: SystemTime,
) -> Result<(Arc<TakedownList>, Refresher), String> {
    match scan_active(store.as_ref()).await {
        Ok(items) => {
            let list = Arc::new(TakedownList::from_items(&items));
            info!("takedown list loaded: {} active", list.active_count());
            save_copy(saved.as_ref(), &list).await;
            let refresher =
                Refresher::new(list.clone(), store, stale_after, Instant::now()).with_saved(saved);
            Ok((list, refresher))
        }
        Err(e) => {
            let failed = format!("takedown list: first load failed: {e:?}");
            let Some(copy) = saved else {
                return Err(failed);
            };
            let loaded = copy
                .load(wall_now)
                .map_err(|why| format!("{failed}; no usable saved copy: {why}"))?;
            let list = Arc::new(TakedownList::from_entries(loaded.entries));
            error!(
                "{failed}; starting from the saved copy at {}, read from the table {}s ago ({} active). \
                 Takedowns issued since are not enforced until a read succeeds",
                copy.path().display(),
                loaded.age.as_secs(),
                list.active_count()
            );
            // The stale alarm measures from the copy's read time, not from now.
            // If the monotonic clock cannot go back that far (recent boot),
            // place it just past the alarm threshold so the alarm still fires.
            let now = Instant::now();
            let read_at = now
                .checked_sub(loaded.age)
                .or_else(|| now.checked_sub(stale_after + Duration::from_secs(1)))
                .unwrap_or(now);
            let refresher = Refresher::new(list.clone(), store, stale_after, read_at)
                .with_saved(Some(copy))
                .started_from_saved();
            Ok((list, refresher))
        }
    }
}

#[cfg(test)]
mod scope_tests {
    use super::memory::MemoryTakedownStore;
    use super::*;

    const U: &str = "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d";

    fn recording(n: u8) -> Origin {
        Origin {
            report_id: Some(format!("r-{n}")),
            recording: Some(Recording {
                payload_hash: hex::encode([n; 32]),
                policy_bindings: vec![STANDARD.encode([n; 32])],
            }),
            ..Origin::default()
        }
    }

    async fn down(store: &MemoryTakedownStore, at: i64, origin: &Origin) -> Takedown {
        take_down_by(store, U, "m1", at, "why", origin)
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn recordings_add_up_and_never_narrow_a_whole_takedown() {
        let store = MemoryTakedownStore::default();
        let list = TakedownList::default();
        list.apply(&down(&store, 1, &recording(1)).await);
        assert!(list.refuses(U, &[[1; 32]]));
        assert!(list.refuses(U, &[[9; 32], [1; 32]]), "any of several keys");
        assert!(!list.refuses(U, &[[2; 32]]));
        assert_eq!(list.taken_down(U), None, "the uuid as a whole is not down");

        let two = down(&store, 2, &recording(2)).await;
        assert_eq!((two.recordings.len(), two.since), (2, 1));
        // A retry of the same report changes nothing.
        assert_eq!(down(&store, 3, &recording(2)).await, two);
        list.apply(&two);
        assert!(list.refuses(U, &[[1; 32]]) && list.refuses(U, &[[2; 32]]));

        let whole = down(&store, 4, &Origin::direct(None)).await;
        assert_eq!(whole.scope, SCOPE_ALL);
        assert!(whole.recordings.is_empty());
        let still = down(&store, 5, &recording(3)).await;
        assert_eq!(still.scope, SCOPE_ALL);
        assert_eq!(still.history.last().unwrap().scope, SCOPE_RECORDING);
        list.apply(&still);
        assert!(list.refuses(U, &[[8; 32]]));
        assert_eq!(list.taken_down(U).as_deref(), Some(U));

        // A lift ends it; the next recording starts afresh.
        lift(&store, U, "m1", 6, "ok").await.unwrap();
        let again = down(&store, 7, &recording(4)).await;
        assert_eq!((again.scope.as_str(), again.since), (SCOPE_RECORDING, 7));
        assert_eq!(again.recordings.len(), 1);
    }

    #[test]
    fn anything_unclear_covers_the_whole_uuid() {
        let good = STANDARD.encode([1; 32]);
        let bad = [good.clone(), "x".into()];
        for c in [
            Coverage::new("owner", [&good]),
            Coverage::new(SCOPE_RECORDING, []),
            Coverage::new(SCOPE_RECORDING, &bad),
        ] {
            assert!(c.covers(&[]) && c.covers(&[[7; 32]]), "{c:?}");
        }
    }

    #[test]
    fn a_binding_reads_in_both_written_forms() {
        let raw = [0xabu8; 32];
        assert_eq!(binding_bytes(&STANDARD.encode(raw)), Some(raw));
        assert_eq!(binding_bytes(&STANDARD.encode(hex::encode(raw))), Some(raw));
        assert_eq!(binding_bytes(&STANDARD.encode([1; 31])), None);
        assert_eq!(binding_bytes("not base64"), None);
    }
}

#[cfg(test)]
mod load_once_tests {
    use super::memory::MemoryTakedownStore;
    use super::*;

    #[tokio::test]
    async fn load_once_reads_the_table_and_fails_when_it_cannot() {
        let store = MemoryTakedownStore::default();
        assert_eq!(load_once(&store).await.unwrap().active_count(), 0);
        *store.fail.lock().unwrap() = true;
        let err = load_once(&store).await.err().unwrap();
        assert!(err.starts_with("takedown list: first load failed"), "{err}");
    }
}

#[cfg(test)]
pub mod memory {
    use super::*;
    use std::sync::Mutex;

    #[derive(Default)]
    pub struct MemoryTakedownStore {
        pub items: Mutex<HashMap<String, (Takedown, i64)>>,
        pub fail: Mutex<bool>,
    }

    impl MemoryTakedownStore {
        fn check(&self) -> Result<(), StoreError> {
            if *self.fail.lock().unwrap() {
                Err(StoreError::Unavailable("down".into()))
            } else {
                Ok(())
            }
        }
    }

    #[async_trait]
    impl TakedownStore for MemoryTakedownStore {
        async fn get(&self, policy_uuid: &str) -> Result<Option<(Takedown, i64)>, StoreError> {
            self.check()?;
            Ok(self.items.lock().unwrap().get(policy_uuid).cloned())
        }

        async fn put(&self, item: &Takedown, expected: Option<i64>) -> Result<(), StoreError> {
            self.check()?;
            let mut m = self.items.lock().unwrap();
            if m.get(&item.policy_uuid).map(|(_, v)| *v) != expected {
                return Err(StoreError::StatusChanged);
            }
            let next = expected.map_or(1, |v| v + 1);
            m.insert(item.policy_uuid.clone(), (item.clone(), next));
            Ok(())
        }

        async fn scan(&self, state: Option<State>) -> Result<Vec<Takedown>, StoreError> {
            self.check()?;
            let mut out: Vec<Takedown> = self
                .items
                .lock()
                .unwrap()
                .values()
                .map(|(t, _)| t.clone())
                .filter(|t| state.is_none_or(|s| s == t.state))
                .collect();
            out.sort_by(|a, b| (a.since, &a.policy_uuid).cmp(&(b.since, &b.policy_uuid)));
            Ok(out)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::memory::MemoryTakedownStore;
    use super::*;

    const U: &str = "3f1c9e2a-7b4d-4e8f-9a21-5c6d7e8f9a0b";

    #[test]
    fn uuids_are_checked_and_canonicalised() {
        assert_eq!(strict_uuid(U).as_deref(), Some(U));
        assert_eq!(strict_uuid(&U.to_uppercase()), None);
        assert_eq!(strict_uuid("not-a-uuid"), None);
        assert_eq!(strict_uuid(&U.replace('-', "")), None);
        assert_eq!(strict_uuid(&format!("{{{U}}}")), None);
    }

    #[tokio::test]
    async fn takedown_lift_and_history() {
        let store = MemoryTakedownStore::default();
        let t = take_down(&store, U, "m1", 10, "first", Some("r1"))
            .await
            .unwrap();
        assert!(t.is_active());
        assert_eq!(t.scope, SCOPE_ALL);
        assert_eq!((t.since, t.history.len()), (10, 1));
        // Idempotent: stays active from its first `since`, history grows.
        let t = take_down(&store, U, "m2", 20, "again", None).await.unwrap();
        assert!(t.is_active());
        assert_eq!(t.since, 10);
        assert_eq!(t.reason, "again");
        assert_eq!(t.history.len(), 2);
        assert_eq!(t.history[0].report_id.as_deref(), Some("r1"));

        let LiftOutcome::Lifted(l) = lift(&store, U, "m3", 30, "appeal").await.unwrap() else {
            panic!()
        };
        assert_eq!(l.state, State::Lifted);
        assert_eq!(l.history.len(), 3);
        assert_eq!(l.history[2].action, HistoryAction::Lift);
        assert!(matches!(
            lift(&store, U, "m3", 31, "again").await.unwrap(),
            LiftOutcome::AlreadyLifted(_)
        ));
        assert_eq!(
            lift(&store, "00000000-0000-0000-0000-000000000000", "m", 1, "x")
                .await
                .unwrap(),
            LiftOutcome::NotFound
        );
        // Taken down again after a lift: a new `since`, all history kept.
        let t = take_down(&store, U, "m1", 40, "back", None).await.unwrap();
        assert_eq!((t.since, t.history.len()), (40, 4));
        assert_eq!(store.items.lock().unwrap()[U].1, 4);
    }

    #[test]
    fn report_details_describe_the_latest_takedown() {
        let from_report = Origin {
            report_id: Some("r1".into()),
            payload_hash: Some("ab".repeat(32)),
            report_reasons: Some(vec![Reason::Copyright, Reason::Spam]),
            recording: None,
        };
        let t = Takedown::taken_down_by(None, U, "m", 1, "r", &from_report);
        assert_eq!(t.payload_hash, from_report.payload_hash);
        assert_eq!(t.report_reasons, from_report.report_reasons);
        let json = serde_json::to_value(&t).unwrap();
        assert_eq!(
            json["reportReasons"],
            serde_json::json!(["copyright", "spam"])
        );
        // A later report replaces them.
        let later = Origin {
            report_id: Some("r2".into()),
            payload_hash: None,
            report_reasons: Some(vec![Reason::Violence]),
            recording: None,
        };
        let t = Takedown::taken_down_by(Some(t), U, "m", 2, "r", &later);
        assert_eq!(t.report_id.as_deref(), Some("r2"));
        assert_eq!(t.payload_hash, None);
        assert_eq!(t.report_reasons, Some(vec![Reason::Violence]));
        // A direct takedown has neither.
        let t = Takedown::taken_down(Some(t), U, "m", 3, "r", None);
        assert_eq!(
            (t.report_id, t.payload_hash, t.report_reasons),
            (None, None, None)
        );
        // Items stored before these fields still read.
        let mut v = serde_json::to_value(Takedown::taken_down(None, U, "m", 1, "r", None)).unwrap();
        v.as_object_mut().unwrap().remove("payloadHash");
        assert!(serde_json::from_value::<Takedown>(v).is_ok());
    }

    #[tokio::test]
    async fn a_stale_version_is_refused_by_the_store() {
        let store = MemoryTakedownStore::default();
        let t = Takedown::taken_down(None, U, "m", 1, "r", None);
        store.put(&t, None).await.unwrap();
        assert_eq!(store.put(&t, None).await, Err(StoreError::StatusChanged));
        assert_eq!(store.put(&t, Some(7)).await, Err(StoreError::StatusChanged));
        store.put(&t, Some(1)).await.unwrap();
    }

    #[test]
    fn the_list_holds_active_uuids() {
        let active = Takedown::taken_down(None, U, "m", 1, "r", None);
        let other = "11111111-2222-3333-4444-555555555555";
        let lifted = Takedown::taken_down(None, other, "m", 1, "r", None)
            .lifted("m", 2, "x")
            .unwrap();
        let list = TakedownList::from_items(&[active.clone(), lifted]);
        assert_eq!(list.taken_down(U).as_deref(), Some(U));
        // Callers canonicalise first; the list matches exactly.
        assert_eq!(list.taken_down(&U.to_uppercase()), None);
        assert_eq!(list.taken_down(other), None);
        assert_eq!(list.taken_down("not-a-uuid"), None);
        list.apply(&active.clone().lifted("m", 3, "x").unwrap());
        assert_eq!(list.taken_down(U), None);
    }

    #[tokio::test]
    async fn a_failed_refresh_keeps_the_last_map_and_raises_the_stale_alarm() {
        let store = Arc::new(MemoryTakedownStore::default());
        take_down(store.as_ref(), U, "m", 1, "r", None)
            .await
            .unwrap();
        let list = Arc::new(TakedownList::default());
        let t0 = Instant::now();
        let mut r = Refresher::new(list.clone(), store.clone(), Duration::from_secs(300), t0);
        assert_eq!(r.refresh_once(t0).await, Refreshed::Loaded(1));
        assert!(list.taken_down(U).is_some());

        *store.fail.lock().unwrap() = true;
        // Within the threshold: a failure keeps the map, no alarm.
        assert_eq!(
            r.refresh_once(t0 + Duration::from_secs(30)).await,
            Refreshed::Failed { stale: false }
        );
        assert!(list.taken_down(U).is_some());
        // Past it: the alarm fires on each failed refresh; the map is kept.
        for s in [301, 331] {
            assert_eq!(
                r.refresh_once(t0 + Duration::from_secs(s)).await,
                Refreshed::Failed { stale: true }
            );
        }
        assert!(list.taken_down(U).is_some());

        *store.fail.lock().unwrap() = false;
        lift(store.as_ref(), U, "m", 2, "x").await.unwrap();
        assert_eq!(
            r.refresh_once(t0 + Duration::from_secs(361)).await,
            Refreshed::Recovered(0)
        );
        assert!(list.taken_down(U).is_none());
        assert_eq!(
            r.refresh_once(t0 + Duration::from_secs(391)).await,
            Refreshed::Loaded(0)
        );
    }

    /// A store whose next `blocking` scans read the table, then wait for
    /// `release` before answering: a slow scan that read stale data.
    struct GatedStore {
        inner: MemoryTakedownStore,
        blocking: std::sync::Mutex<usize>,
        entered: tokio::sync::Notify,
        release: tokio::sync::Notify,
    }

    impl GatedStore {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                inner: MemoryTakedownStore::default(),
                blocking: Default::default(),
                entered: Default::default(),
                release: Default::default(),
            })
        }
    }

    #[async_trait]
    impl TakedownStore for GatedStore {
        async fn get(&self, policy_uuid: &str) -> Result<Option<(Takedown, i64)>, StoreError> {
            self.inner.get(policy_uuid).await
        }

        async fn put(&self, item: &Takedown, expected: Option<i64>) -> Result<(), StoreError> {
            self.inner.put(item, expected).await
        }

        async fn scan(&self, state: Option<State>) -> Result<Vec<Takedown>, StoreError> {
            let snapshot = self.inner.scan(state).await;
            let block = {
                let mut n = self.blocking.lock().unwrap();
                let block = *n > 0;
                *n = n.saturating_sub(1);
                block
            };
            if block {
                self.entered.notify_one();
                self.release.notified().await;
            }
            snapshot
        }
    }

    /// Start a refresh in the background; it returns the refresher and outcome.
    fn refresh_in_background(
        mut r: Refresher,
        now: Instant,
    ) -> tokio::task::JoinHandle<(Refresher, Refreshed)> {
        tokio::spawn(async move {
            let out = r.refresh_once(now).await;
            (r, out)
        })
    }

    const OTHER: &str = "11111111-2222-3333-4444-555555555555";
    const THIRD: &str = "99999999-8888-4777-8666-555555555555";

    /// What a PUT does: write the item, then apply it locally.
    async fn put_locally(store: &GatedStore, list: &TakedownList, uuid: &str) {
        list.apply(&take_down(store, uuid, "m", 2, "r", None).await.unwrap());
    }

    #[tokio::test]
    async fn a_takedown_applied_during_a_slow_scan_survives_the_refresh() {
        let store = GatedStore::new();
        let list = Arc::new(TakedownList::default());
        let t0 = Instant::now();
        let r = Refresher::new(list.clone(), store.clone(), Duration::from_secs(300), t0);
        *store.blocking.lock().unwrap() = 1;
        let task = refresh_in_background(r, t0);
        // The scan has read an empty table; the PUT lands now.
        store.entered.notified().await;
        put_locally(&store, &list, U).await;
        store.release.notify_one();
        let (_, out) = task.await.unwrap();
        // The raced scan was dropped and the rescan saw the takedown.
        assert_eq!(out, Refreshed::Loaded(1));
        assert!(list.taken_down(U).is_some());
    }

    #[tokio::test]
    async fn a_lift_applied_during_a_slow_scan_stays_lifted() {
        let store = GatedStore::new();
        take_down(store.as_ref(), U, "m", 1, "r", None)
            .await
            .unwrap();
        let list = Arc::new(TakedownList::from_items(
            &store.inner.scan(None).await.unwrap(),
        ));
        assert!(list.taken_down(U).is_some());
        let t0 = Instant::now();
        let r = Refresher::new(list.clone(), store.clone(), Duration::from_secs(300), t0);
        *store.blocking.lock().unwrap() = 1;
        let task = refresh_in_background(r, t0);
        // The scan has read the takedown as active; the lift lands now.
        store.entered.notified().await;
        match lift(store.as_ref(), U, "m", 2, "appeal").await.unwrap() {
            LiftOutcome::Lifted(item) => list.apply(&item),
            other => panic!("{other:?}"),
        }
        store.release.notify_one();
        let (_, out) = task.await.unwrap();
        assert_eq!(out, Refreshed::Loaded(0));
        assert!(list.taken_down(U).is_none());
    }

    #[tokio::test]
    async fn a_refresh_raced_twice_keeps_the_map_and_the_next_one_reconciles() {
        let store = GatedStore::new();
        let list = Arc::new(TakedownList::default());
        let t0 = Instant::now();
        // The last success is old: a raced refresh still clears the alarm.
        let r = Refresher::new(list.clone(), store.clone(), Duration::from_secs(300), t0);
        *store.blocking.lock().unwrap() = 2;
        let t1 = t0 + Duration::from_secs(1_000);
        let task = refresh_in_background(r, t1);
        // A local takedown during the first scan...
        store.entered.notified().await;
        put_locally(&store, &list, U).await;
        store.release.notify_one();
        // ...and another during the rescan, plus a takedown made by another
        // instance after the rescan read the table.
        store.entered.notified().await;
        put_locally(&store, &list, OTHER).await;
        take_down(store.as_ref(), THIRD, "m", 3, "r", None)
            .await
            .unwrap();
        store.release.notify_one();
        let (mut r, out) = task.await.unwrap();
        assert_eq!(out, Refreshed::Raced(2));
        // Both local changes are kept; the other instance's is not seen yet.
        assert!(list.taken_down(U).is_some());
        assert!(list.taken_down(OTHER).is_some());
        assert!(list.taken_down(THIRD).is_none());
        // The raced refresh read the store: no stale alarm 200 s later.
        *store.inner.fail.lock().unwrap() = true;
        assert_eq!(
            r.refresh_once(t1 + Duration::from_secs(200)).await,
            Refreshed::Failed { stale: false }
        );
        *store.inner.fail.lock().unwrap() = false;
        // The next clean refresh reconciles with the table.
        assert_eq!(
            r.refresh_once(t1 + Duration::from_secs(230)).await,
            Refreshed::Loaded(3)
        );
        assert!(list.taken_down(THIRD).is_some());
    }

    #[tokio::test]
    async fn startup_fails_when_the_first_load_fails() {
        let store = Arc::new(MemoryTakedownStore::default());
        *store.fail.lock().unwrap() = true;
        let err = start(
            store.clone(),
            Duration::from_secs(30),
            Duration::from_secs(300),
            None,
        )
        .await
        .err()
        .unwrap();
        assert!(err.contains("first load failed"), "{err}");

        *store.fail.lock().unwrap() = false;
        take_down(store.as_ref(), U, "m", 1, "r", None)
            .await
            .unwrap();
        let list = start(
            store,
            Duration::from_secs(30),
            Duration::from_secs(300),
            None,
        )
        .await
        .unwrap();
        assert!(list.taken_down(U).is_some());
    }
}

/// Runs against DynamoDB Local, as the report store's test does:
/// `DYNAMODB_ENDPOINT=http://localhost:8000 AWS_REGION=us-east-1 AWS_ACCESS_KEY_ID=x
/// AWS_SECRET_ACCESS_KEY=x cargo test --bin arks dynamodb_local -- --ignored`.
#[cfg(test)]
mod dynamodb_local {
    use super::*;
    use aws_sdk_dynamodb::types::{
        AttributeDefinition, BillingMode, KeySchemaElement, KeyType, ScalarAttributeType,
    };

    #[tokio::test]
    #[ignore]
    async fn dynamodb_local_takedown_round_trip() {
        let endpoint = std::env::var("DYNAMODB_ENDPOINT").expect("DYNAMODB_ENDPOINT");
        let shared = aws_config::load_from_env().await;
        let conf = aws_sdk_dynamodb::config::Builder::from(&shared)
            .endpoint_url(endpoint)
            .build();
        let client = aws_sdk_dynamodb::Client::from_conf(conf);
        let table = format!("test-takedowns-{}", uuid::Uuid::new_v4());
        client
            .create_table()
            .table_name(&table)
            .attribute_definitions(
                AttributeDefinition::builder()
                    .attribute_name("policyUuid")
                    .attribute_type(ScalarAttributeType::S)
                    .build()
                    .unwrap(),
            )
            .key_schema(
                KeySchemaElement::builder()
                    .attribute_name("policyUuid")
                    .key_type(KeyType::Hash)
                    .build()
                    .unwrap(),
            )
            .billing_mode(BillingMode::PayPerRequest)
            .send()
            .await
            .expect("create table");
        let store = DynamoTakedownStore::new(client.clone(), table.clone());
        let a = "3f1c9e2a-7b4d-4e8f-9a21-5c6d7e8f9a0b";
        let b = "11111111-2222-3333-4444-555555555555";

        assert_eq!(store.get(a).await.unwrap(), None);
        let t = take_down(&store, a, "m1", 10, "why", Some("r1"))
            .await
            .unwrap();
        assert_eq!(store.get(a).await.unwrap(), Some((t.clone(), 1)));
        // A write against a version that moved on is refused.
        assert_eq!(store.put(&t, None).await, Err(StoreError::StatusChanged));
        assert_eq!(store.put(&t, Some(5)).await, Err(StoreError::StatusChanged));
        take_down(&store, a, "m2", 20, "again", None).await.unwrap();
        let origin = Origin {
            report_id: Some("r2".into()),
            payload_hash: Some("ab".repeat(32)),
            report_reasons: Some(vec![Reason::Copyright]),
            recording: None,
        };
        let from_report = take_down_by(&store, b, "m1", 30, "other", &origin)
            .await
            .unwrap();
        assert_eq!(store.get(b).await.unwrap().unwrap().0, from_report);
        assert_eq!(from_report.payload_hash, origin.payload_hash);
        assert!(matches!(
            lift(&store, b, "m1", 40, "appeal").await.unwrap(),
            LiftOutcome::Lifted(_)
        ));

        let (a_item, version) = store.get(a).await.unwrap().unwrap();
        assert_eq!((a_item.history.len(), version), (2, 2));
        let active = store.scan(Some(State::Active)).await.unwrap();
        assert_eq!(
            active
                .iter()
                .map(|t| t.policy_uuid.as_str())
                .collect::<Vec<_>>(),
            vec![a]
        );
        let lifted = store.scan(Some(State::Lifted)).await.unwrap();
        assert_eq!(lifted.len(), 1);
        assert_eq!(lifted[0].history.len(), 2);
        assert_eq!(store.scan(None).await.unwrap().len(), 2);
        let list = start(
            Arc::new(DynamoTakedownStore::new(client.clone(), table.clone())),
            Duration::from_secs(30),
            Duration::from_secs(300),
            None,
        )
        .await
        .unwrap();
        assert!(list.taken_down(a).is_some());
        assert!(list.taken_down(b).is_none());

        client
            .delete_table()
            .table_name(&table)
            .send()
            .await
            .unwrap();
    }
}

#[cfg(test)]
mod saved_copy_tests {
    use super::memory::MemoryTakedownStore;
    use super::*;
    use std::path::PathBuf;

    const U: &str = "3f1c9e2a-7b4d-4e8f-9a21-5c6d7e8f9a0b";
    const V: &str = "11111111-2222-4333-8444-555555555555";
    const STALE: Duration = Duration::from_secs(300);

    struct Dir(PathBuf);
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    fn dir() -> Dir {
        use std::sync::atomic::AtomicU64;
        static N: AtomicU64 = AtomicU64::new(0);
        let p = std::env::temp_dir().join(format!(
            "arks-takedown-start-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        std::fs::create_dir_all(&p).unwrap();
        Dir(p)
    }
    fn copy(d: &Dir, max_age_secs: u64) -> Arc<SavedList> {
        Arc::new(SavedList::new(
            d.0.join("takedowns.saved"),
            Duration::from_secs(max_age_secs),
        ))
    }
    async fn store_with(uuids: &[&str]) -> Arc<MemoryTakedownStore> {
        let store = Arc::new(MemoryTakedownStore::default());
        for u in uuids {
            take_down(store.as_ref(), u, "m", 1, "r", None)
                .await
                .unwrap();
        }
        store
    }
    fn down(store: &MemoryTakedownStore, yes: bool) {
        *store.fail.lock().unwrap() = yes;
    }

    #[tokio::test]
    async fn a_successful_first_read_writes_the_copy() {
        let d = dir();
        let saved = copy(&d, 86_400);
        let store = store_with(&[U]).await;
        let (list, _) = first_load(store, STALE, Some(saved.clone()), SystemTime::now())
            .await
            .unwrap();
        assert!(list.taken_down(U).is_some());
        let loaded = saved.load(SystemTime::now()).unwrap();
        assert_eq!(loaded.entries, vec![(U.to_string(), SCOPE_ALL.into())]);
    }

    #[tokio::test]
    async fn with_no_copy_configured_a_failed_first_read_still_stops_arks() {
        let store = store_with(&[U]).await;
        down(&store, true);
        let err = first_load(store, STALE, None, SystemTime::now())
            .await
            .err()
            .unwrap();
        assert!(err.starts_with("takedown list: first load failed"), "{err}");
    }

    #[tokio::test]
    async fn a_first_start_with_no_copy_ever_written_stops_arks() {
        let d = dir();
        let store = store_with(&[U]).await;
        down(&store, true);
        let err = first_load(store, STALE, Some(copy(&d, 86_400)), SystemTime::now())
            .await
            .err()
            .unwrap();
        assert!(err.contains("no usable saved copy"), "{err}");
    }

    #[tokio::test]
    async fn a_copy_over_the_age_limit_stops_arks() {
        let d = dir();
        let saved = copy(&d, 3_600);
        saved
            .save(
                &[(U.into(), SCOPE_ALL.into())],
                SystemTime::now() - Duration::from_secs(3_601),
            )
            .unwrap();
        let store = store_with(&[]).await;
        down(&store, true);
        let err = first_load(store, STALE, Some(saved), SystemTime::now())
            .await
            .err()
            .unwrap();
        assert!(err.contains("over the 3600s limit"), "{err}");
    }

    #[tokio::test]
    async fn a_corrupt_copy_stops_arks() {
        let d = dir();
        let saved = copy(&d, 86_400);
        saved
            .save(&[(U.into(), SCOPE_ALL.into())], SystemTime::now())
            .unwrap();
        let mut bytes = std::fs::read(saved.path()).unwrap();
        let last = bytes.len() - 3;
        bytes[last] ^= 0x01;
        std::fs::write(saved.path(), bytes).unwrap();
        let store = store_with(&[]).await;
        down(&store, true);
        let err = first_load(store, STALE, Some(saved), SystemTime::now())
            .await
            .err()
            .unwrap();
        assert!(err.contains("no usable saved copy"), "{err}");
    }

    #[tokio::test]
    async fn a_young_copy_starts_arks_enforcing_it_until_a_read_succeeds() {
        let d = dir();
        let saved = copy(&d, 86_400);
        // Written by an earlier run: U taken down.
        saved
            .save(
                &[(U.into(), SCOPE_ALL.into())],
                SystemTime::now() - Duration::from_secs(60),
            )
            .unwrap();
        // Meanwhile V was taken down too, but the table cannot be read.
        let store = store_with(&[U, V]).await;
        down(&store, true);
        let (list, mut r) =
            first_load(store.clone(), STALE, Some(saved.clone()), SystemTime::now())
                .await
                .unwrap();
        assert!(list.taken_down(U).is_some());
        assert!(
            list.taken_down(V).is_none(),
            "issued during the outage: not enforced yet"
        );
        assert!(r.from_saved);

        // Failed refreshes keep the copy; the stale alarm counts from its read time.
        let t = Instant::now();
        assert_eq!(r.refresh_once(t).await, Refreshed::Failed { stale: false });
        assert_eq!(
            r.refresh_once(t + STALE).await,
            Refreshed::Failed { stale: true }
        );
        assert!(r.from_saved);

        // The table answers: the live list replaces the copy, and the copy is rewritten.
        down(&store, false);
        assert_eq!(
            r.refresh_once(t + STALE + Duration::from_secs(30)).await,
            Refreshed::Recovered(2)
        );
        assert!(!r.from_saved);
        assert!(list.taken_down(V).is_some());
        let mut entries = saved.load(SystemTime::now()).unwrap().entries;
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        assert_eq!(
            entries,
            vec![
                (V.to_string(), SCOPE_ALL.into()),
                (U.to_string(), SCOPE_ALL.into())
            ]
        );
    }

    #[tokio::test]
    async fn a_copy_older_than_the_stale_alarm_fires_it_on_the_first_failed_refresh() {
        let d = dir();
        let saved = copy(&d, 86_400);
        saved
            .save(
                &[(U.into(), SCOPE_ALL.into())],
                SystemTime::now() - Duration::from_secs(3_600),
            )
            .unwrap();
        let store = store_with(&[U]).await;
        down(&store, true);
        let (_, mut r) = first_load(store, STALE, Some(saved), SystemTime::now())
            .await
            .unwrap();
        assert_eq!(
            r.refresh_once(Instant::now()).await,
            Refreshed::Failed { stale: true }
        );
    }

    #[tokio::test]
    async fn a_copy_that_cannot_be_written_does_not_stop_the_refresh() {
        let d = dir();
        let saved = Arc::new(SavedList::new(
            d.0.join("absent/takedowns.saved"),
            Duration::from_secs(60),
        ));
        let store = store_with(&[U]).await;
        let (list, mut r) = first_load(store, STALE, Some(saved), SystemTime::now())
            .await
            .unwrap();
        assert!(list.taken_down(U).is_some());
        assert_eq!(r.refresh_once(Instant::now()).await, Refreshed::Loaded(1));
    }
}
