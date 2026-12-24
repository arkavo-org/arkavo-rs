//! Report alerts (arkavo-rs#191): an APNs push to moderators' phones when a
//! report arrives, and after 12 and 20 hours without a response. Identity
//! holds the phones of the accounts that have the moderator role (authnz-rs
//! `docs/moderator-push.md`). See `docs/moderation.md` "Report alerts".
//!
//! Pushes pass through Apple, so each text is fixed and names no reporter,
//! creator, recording or reason. Device tokens are never logged.

use super::report::{ReportRecord, Status};
use super::store::{Cursor, ReportStore, StoreError};
use crate::modules::owner_kas::apns::{Kind, PushOutcome, Pusher};
use crate::modules::owner_kas::identity::{RelayClient, RelayClientConfig, production_push};
use crate::modules::owner_kas::store::Push;
use async_trait::async_trait;
use nanotdf::{error, info, warn};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Notify;

/// How often waiting reports are checked, and a failed alert tried again.
const TICK: Duration = Duration::from_secs(5 * 60);
/// Wait before checking for a new report: the queue index lags its table.
/// One still missing then is found at the next tick.
const SETTLE: Duration = Duration::from_secs(3);
/// Reports arriving within this long of an alert share the next one.
const GAP: Duration = Duration::from_secs(60);
/// APNs drops an undelivered alert after this.
const ALERT_TTL_SECS: i64 = 86_400;
const PAGE: usize = 100;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Alert {
    NewReport,
    Waiting12h,
    Waiting20h,
}

impl Alert {
    /// The alert for a report that has waited `age` seconds.
    fn at(age: i64) -> Self {
        match age / 3_600 {
            ..12 => Self::NewReport,
            12..20 => Self::Waiting12h,
            _ => Self::Waiting20h,
        }
    }

    /// As recorded in the report's `alertedHours`.
    fn hours(self) -> i64 {
        match self {
            Self::NewReport => 0,
            Self::Waiting12h => 12,
            Self::Waiting20h => 20,
        }
    }

    pub fn text(self) -> &'static str {
        match self {
            Self::NewReport => "A new report is waiting for review.",
            Self::Waiting12h => "A report has been waiting over 12 hours for review.",
            Self::Waiting20h => {
                "A report has been waiting over 20 hours. Please respond within 24 hours."
            }
        }
    }

    /// An alert replaces an earlier one of its kind on the phone.
    fn collapse_id(self) -> &'static str {
        match self {
            Self::NewReport => "moderation-new",
            Self::Waiting12h | Self::Waiting20h => "moderation-waiting",
        }
    }
}

/// The alert `r` is due, if it is unanswered and hasn't had it.
fn due(r: &ReportRecord, now: i64) -> Option<Alert> {
    let alert = Alert::at(now - r.received_at);
    (r.status == Status::Received && r.alerted_hours.is_none_or(|h| h < alert.hours()))
        .then_some(alert)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PhonesError {
    /// Identity refuses this client (401 or 403): a setting is wrong, and
    /// trying again won't cure it.
    NotAllowed(u16),
    /// Identity could not be asked, or answered anything else.
    Unavailable,
}

/// The phones of the accounts that hold the moderator role now.
#[async_trait]
pub trait ModeratorPhones: Send + Sync {
    async fn list(&self) -> Result<Vec<Push>, PhonesError>;
    /// Remove a token APNs reported as unregistered.
    async fn remove(&self, apns_token: &str);
}

/// `GET|DELETE {issuer}/moderators/push` (identity 0.59.0).
pub struct IdentityPhones {
    client: RelayClient,
    url: String,
}

#[derive(serde::Deserialize)]
struct PhonesView {
    devices: Vec<PhoneView>,
}

#[derive(serde::Deserialize)]
struct PhoneView {
    apns_token: String,
    environment: Option<String>,
}

impl IdentityPhones {
    pub fn new(client: RelayClientConfig, url: String) -> Self {
        Self {
            client: RelayClient::new(client),
            url,
        }
    }
}

#[async_trait]
impl ModeratorPhones for IdentityPhones {
    async fn list(&self) -> Result<Vec<Push>, PhonesError> {
        let resp = self
            .client
            .send("moderation alerts: phone list read", |http| {
                http.get(&self.url)
            })
            .await
            .ok_or(PhonesError::Unavailable)?;
        match resp.status().as_u16() {
            200 => {
                let view: PhonesView = resp.json().await.map_err(|_| {
                    warn!("moderation alerts: phone list unparseable");
                    PhonesError::Unavailable
                })?;
                Ok(view
                    .devices
                    .iter()
                    .filter_map(|d| production_push(&d.apns_token, d.environment.as_deref()))
                    .collect())
            }
            s @ (401 | 403) => Err(PhonesError::NotAllowed(s)),
            other => {
                warn!("moderation alerts: phone list refused: HTTP {other}");
                Err(PhonesError::Unavailable)
            }
        }
    }

    async fn remove(&self, apns_token: &str) {
        let body = serde_json::json!({ "apns_token": apns_token });
        if let Some(r) = self
            .client
            .send("moderation alerts: token delete", |http| {
                http.delete(&self.url).json(&body)
            })
            .await
            && !r.status().is_success()
        {
            warn!(
                "moderation alerts: token delete refused: HTTP {}",
                r.status()
            );
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Delivery {
    /// APNs accepted the alert for at least one phone.
    Sent,
    /// No phone is registered.
    Nobody,
    /// Not sent, and worth trying again.
    Failed,
}

pub struct Alerts {
    reports: Arc<dyn ReportStore>,
    phones: Arc<dyn ModeratorPhones>,
    pusher: Arc<dyn Pusher>,
    new_report: Notify,
}

impl Alerts {
    pub fn new(
        reports: Arc<dyn ReportStore>,
        phones: Arc<dyn ModeratorPhones>,
        pusher: Arc<dyn Pusher>,
    ) -> Self {
        Self {
            reports,
            phones,
            pusher,
            new_report: Notify::new(),
        }
    }

    /// A report was stored. Never blocks: the worker sends the alert.
    pub fn report_received(&self) {
        self.new_report.notify_one();
    }

    /// Send `alert` to every moderator's phone. The "reached nobody" wording
    /// is fixed, for an alarm on the log.
    async fn send(&self, alert: Alert, now: i64) -> Delivery {
        let phones = match self.phones.list().await {
            Ok(p) => p,
            Err(PhonesError::NotAllowed(status)) => {
                error!(
                    "moderation alert reached nobody: identity refuses this client (HTTP {status}); \
                     check MODERATOR_PUSH_CLIENT_IDS at identity and the owner-kas-relay client"
                );
                return Delivery::Failed;
            }
            Err(PhonesError::Unavailable) => {
                error!("moderation alert reached nobody: identity unavailable; will try again");
                return Delivery::Failed;
            }
        };
        let (mut sent, mut failed) = (0, 0);
        for p in &phones {
            match self
                .pusher
                .alert(
                    Kind::Report,
                    alert.text(),
                    &p.apns_token,
                    &p.environment,
                    alert.collapse_id(),
                    now + ALERT_TTL_SECS,
                )
                .await
            {
                PushOutcome::Sent => sent += 1,
                PushOutcome::Failed => failed += 1,
                PushOutcome::Unregistered => self.phones.remove(&p.apns_token).await,
            }
        }
        if sent > 0 {
            info!("moderation alert {alert:?} sent to {sent} phone(s), {failed} failed");
            Delivery::Sent
        } else if failed > 0 {
            error!("moderation alert reached nobody: every push failed; will try again");
            Delivery::Failed
        } else {
            error!("moderation alert reached nobody: no moderator phone is registered");
            Delivery::Nobody
        }
    }

    /// Reports due an alert, read from the table: the queue index can lag.
    async fn due_reports(&self, now: i64) -> Result<Vec<(ReportRecord, Alert)>, StoreError> {
        let mut found = Vec::new();
        let mut after: Option<Cursor> = None;
        loop {
            let (page, next) = self
                .reports
                .list(Status::Received, PAGE, after, None)
                .await?;
            for r in page.iter().filter(|r| due(r, now).is_some()) {
                if let Some(r) = self.reports.get(&r.id).await?
                    && let Some(alert) = due(&r, now)
                {
                    found.push((r, alert));
                }
            }
            match next {
                Some(c) => after = Some(c),
                None => return Ok(found),
            }
        }
    }

    /// One alert, the most urgent, for all reports that are due one. It is
    /// recorded on each report after it went out, so a restart neither loses
    /// nor repeats it. With nobody registered it is recorded too, so the ERROR
    /// line comes at most three times per report; a failed alert isn't.
    async fn check(&self, now: i64) -> Result<(), StoreError> {
        let reports = self.due_reports(now).await?;
        let Some(top) = reports.iter().map(|(_, a)| *a).max() else {
            return Ok(());
        };
        if self.send(top, now).await == Delivery::Failed {
            return Ok(());
        }
        for (mut r, alert) in reports {
            r.alerted_hours = Some(alert.hours());
            match self.reports.update(&r, Status::Received).await {
                // Answered meanwhile: the answer stands and needs no alert.
                Ok(()) | Err(StoreError::StatusChanged) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    /// Runs until the process ends.
    pub async fn run(self: Arc<Self>) {
        let mut tick = tokio::time::interval(TICK);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            let gap = tokio::select! {
                _ = self.new_report.notified() => {
                    tokio::time::sleep(SETTLE).await;
                    GAP
                }
                _ = tick.tick() => Duration::ZERO,
            };
            if let Err(e) = self.check(chrono::Utc::now().timestamp()).await {
                error!("moderation alerts: waiting reports not checked: {e:?}");
            }
            tokio::time::sleep(gap).await;
        }
    }
}

#[cfg(test)]
pub mod memory {
    use super::*;
    use std::collections::HashMap;
    use std::sync::Mutex;

    /// `None` behaves as identity being unavailable.
    #[derive(Default)]
    pub struct MemoryPhones {
        pub tokens: Mutex<Option<Vec<String>>>,
        pub not_allowed: Mutex<bool>,
        pub removed: Mutex<Vec<String>>,
    }

    impl MemoryPhones {
        pub fn set(&self, tokens: &[&str]) {
            *self.tokens.lock().unwrap() = Some(tokens.iter().map(|t| t.to_string()).collect());
        }
    }

    #[async_trait]
    impl ModeratorPhones for MemoryPhones {
        async fn list(&self) -> Result<Vec<Push>, PhonesError> {
            if *self.not_allowed.lock().unwrap() {
                return Err(PhonesError::NotAllowed(403));
            }
            let tokens = self.tokens.lock().unwrap().clone();
            Ok(tokens
                .ok_or(PhonesError::Unavailable)?
                .into_iter()
                .map(|apns_token| Push {
                    apns_token,
                    environment: "production".into(),
                })
                .collect())
        }

        async fn remove(&self, apns_token: &str) {
            self.removed.lock().unwrap().push(apns_token.into());
            if let Some(t) = self.tokens.lock().unwrap().as_mut() {
                t.retain(|t| t != apns_token);
            }
        }
    }

    /// Records (text, token, collapse id); answers by token, `Sent` by default.
    #[derive(Default)]
    pub struct RecordingPusher {
        pub sent: Mutex<Vec<(String, String, String)>>,
        pub answers: Mutex<HashMap<String, PushOutcome>>,
    }

    #[async_trait]
    impl Pusher for RecordingPusher {
        async fn alert(
            &self,
            kind: Kind,
            text: &str,
            device_token: &str,
            environment: &str,
            collapse_id: &str,
            _expires_at: i64,
        ) -> PushOutcome {
            assert_eq!(kind, Kind::Report);
            assert_eq!(environment, "production");
            self.sent
                .lock()
                .unwrap()
                .push((text.into(), device_token.into(), collapse_id.into()));
            self.answers
                .lock()
                .unwrap()
                .get(device_token)
                .cloned()
                .unwrap_or(PushOutcome::Sent)
        }
    }
}

#[cfg(test)]
#[path = "alerts_tests.rs"]
mod tests;
