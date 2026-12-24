use super::memory::{MemoryPhones, RecordingPusher};
use super::*;
use crate::modules::moderation::report::{Reason, SignedReport, TargetKind, ValidReport};
use crate::modules::moderation::store::memory::MemoryReportStore;
use crate::modules::owner_kas::identity::test_server::{TOKEN_OK, client_config, server};

const HOUR: i64 = 3_600;
const NOW: i64 = 1_800_000_000;
const NEW: &str = "A new report is waiting for review.";

struct Fixture {
    alerts: Arc<Alerts>,
    reports: Arc<MemoryReportStore>,
    phones: Arc<MemoryPhones>,
    pusher: Arc<RecordingPusher>,
}

/// One registered phone, `p1`.
fn fixture() -> Fixture {
    let reports = Arc::new(MemoryReportStore::default());
    let phones = Arc::new(MemoryPhones::default());
    phones.set(&["p1"]);
    let pusher = Arc::new(RecordingPusher::default());
    Fixture {
        alerts: Arc::new(Alerts::new(reports.clone(), phones.clone(), pusher.clone())),
        reports,
        phones,
        pusher,
    }
}

impl Fixture {
    /// The texts sent since the last call.
    fn texts(&self) -> Vec<String> {
        let mut sent = self.pusher.sent.lock().unwrap();
        sent.drain(..).map(|(text, _, _)| text).collect()
    }

    fn answer(&self, token: &str, outcome: PushOutcome) {
        let mut answers = self.pusher.answers.lock().unwrap();
        answers.insert(token.into(), outcome);
    }

    async fn report(&self, received_at: i64) -> String {
        let r = ReportRecord::new(
            ValidReport {
                id: uuid::Uuid::new_v4(),
                reasons: vec![Reason::Spam],
                blocked_on_device: false,
                client_timestamp: chrono::Utc::now(),
                content_id: Some("content-1".into()),
                payload_hash: None,
                creator_subject: Some("creator-a".into()),
                app_version: None,
                policy_id: None,
                kind: TargetKind::Recording,
                payload_size: None,
                signed: SignedReport {
                    document: "{}".into(),
                    record_sha256: "00".repeat(32),
                },
            },
            "reporter".into(),
            received_at,
        );
        self.reports.insert(&r).await.unwrap();
        r.id
    }

    fn alerted(&self, id: &str) -> Option<i64> {
        self.reports.records.lock().unwrap()[id].alerted_hours
    }
}

#[tokio::test]
async fn a_report_is_alerted_on_arrival_and_at_12_and_20_hours_once_each() {
    let f = fixture();
    let id = f.report(NOW).await;
    f.alerts.check(NOW).await.unwrap();
    assert_eq!(f.texts(), [NEW]);
    assert_eq!(f.alerted(&id), Some(0));
    f.alerts.check(NOW + 12 * HOUR - 1).await.unwrap();
    assert!(f.texts().is_empty());
    f.alerts.check(NOW + 12 * HOUR).await.unwrap();
    assert_eq!(f.texts(), [Alert::Waiting12h.text()]);
    assert_eq!(f.alerted(&id), Some(12));
    // A restart reads the same record, so nothing repeats.
    let restarted = Alerts::new(f.reports.clone(), f.phones.clone(), f.pusher.clone());
    restarted.check(NOW + 20 * HOUR - 1).await.unwrap();
    assert!(f.texts().is_empty());
    restarted.check(NOW + 20 * HOUR).await.unwrap();
    assert_eq!(f.texts(), [Alert::Waiting20h.text()]);
    // Never again, however long it waits (a report about the only moderator).
    f.alerts.check(NOW + 9_000 * HOUR).await.unwrap();
    assert!(f.texts().is_empty());
    assert_eq!(f.alerted(&id), Some(20));
}

#[tokio::test]
async fn one_alert_the_most_urgent_covers_every_report_across_pages() {
    let f = fixture();
    for n in 0..(PAGE as i64 + 5) {
        f.report(NOW - 13 * HOUR + n).await;
    }
    let old = f.report(NOW - 21 * HOUR).await;
    let young = f.report(NOW - HOUR).await;
    let answered = f.report(NOW - 22 * HOUR).await;
    f.reports
        .records
        .lock()
        .unwrap()
        .get_mut(&answered)
        .unwrap()
        .status = Status::Reviewing;
    f.alerts.check(NOW).await.unwrap();
    assert_eq!(f.texts(), [Alert::Waiting20h.text()]);
    assert_eq!(f.alerted(&old), Some(20));
    assert_eq!(f.alerted(&young), Some(0));
    assert_eq!(f.alerted(&answered), None);
    let twelve = {
        let m = f.reports.records.lock().unwrap();
        m.values().filter(|r| r.alerted_hours == Some(12)).count()
    };
    assert_eq!(twelve, PAGE + 5);
    f.alerts.check(NOW).await.unwrap();
    assert!(f.texts().is_empty());
}

#[tokio::test]
async fn an_alert_that_reached_nobody_is_tried_again_unless_no_phone_exists() {
    let f = fixture();
    let id = f.report(NOW).await;
    // APNs down, identity down, identity refusing: nothing is recorded.
    f.answer("p1", PushOutcome::Failed);
    f.alerts.check(NOW).await.unwrap();
    assert_eq!(f.texts().len(), 1);
    *f.phones.tokens.lock().unwrap() = None;
    f.alerts.check(NOW).await.unwrap();
    *f.phones.not_allowed.lock().unwrap() = true;
    f.alerts.check(NOW).await.unwrap();
    assert!(f.texts().is_empty());
    assert_eq!(f.alerted(&id), None);
    // Back: the first alert goes out.
    *f.phones.not_allowed.lock().unwrap() = false;
    f.phones.set(&["p2"]);
    f.alerts.check(NOW).await.unwrap();
    assert_eq!(f.texts(), [NEW]);
    // Nobody registered is recorded, so its ERROR line isn't repeated.
    f.phones.set(&[]);
    f.alerts.check(NOW + 12 * HOUR).await.unwrap();
    assert_eq!(f.alerted(&id), Some(12));
}

#[tokio::test]
async fn every_phone_is_told_and_unregistered_ones_are_removed() {
    let f = fixture();
    f.phones.set(&["p1", "p2", "p3"]);
    f.answer("p1", PushOutcome::Unregistered);
    f.answer("p2", PushOutcome::Failed);
    assert_eq!(f.alerts.send(Alert::NewReport, NOW).await, Delivery::Sent);
    assert_eq!(f.texts(), [NEW; 3]);
    assert_eq!(*f.phones.removed.lock().unwrap(), ["p1"]);
    f.answer("p3", PushOutcome::Unregistered);
    assert_eq!(f.alerts.send(Alert::NewReport, NOW).await, Delivery::Failed);
    f.answer("p2", PushOutcome::Unregistered);
    assert_eq!(f.alerts.send(Alert::NewReport, NOW).await, Delivery::Nobody);
}

#[tokio::test]
async fn a_report_answered_meanwhile_keeps_the_answer() {
    let f = fixture();
    let id = f.report(NOW).await;
    *f.reports.conflict_update.lock().unwrap() = true;
    f.alerts.check(NOW).await.unwrap();
    assert_eq!(f.alerted(&id), None);
    *f.reports.conflict_update.lock().unwrap() = false;
    *f.reports.fail_update.lock().unwrap() = true;
    assert!(f.alerts.check(NOW).await.is_err());
}

#[test]
fn reports_stored_before_alerts_read_as_not_alerted() {
    let f = tokio::runtime::Runtime::new().unwrap();
    let r = f.block_on(async {
        let f = fixture();
        let id = f.report(NOW).await;
        f.reports.records.lock().unwrap()[&id].clone()
    });
    let json = serde_json::to_value(&r).unwrap();
    assert!(json.get("alertedHours").is_none());
    let back: ReportRecord = serde_json::from_value(json).unwrap();
    assert_eq!(back.alerted_hours, None);
}

#[tokio::test(start_paused = true)]
async fn reports_arriving_together_share_an_alert() {
    let f = fixture();
    let secs = |s| tokio::time::sleep(Duration::from_secs(s));
    tokio::spawn(f.alerts.clone().run());
    secs(1).await;
    assert!(f.texts().is_empty(), "nothing at startup");
    let arrive = async || {
        f.report(chrono::Utc::now().timestamp()).await;
        f.alerts.report_received();
    };
    arrive().await;
    secs(5).await;
    assert_eq!(f.texts(), [NEW], "within seconds");
    for _ in 0..5 {
        arrive().await;
    }
    secs(30).await;
    assert!(f.texts().is_empty());
    secs(60).await;
    assert_eq!(f.texts(), [NEW], "one for the five");
    secs(3_600).await;
    assert!(f.texts().is_empty());
}

#[tokio::test(start_paused = true)]
async fn a_failed_or_missed_alert_goes_out_at_the_next_tick() {
    let f = fixture();
    // Stored just before a restart: no signal reaches the new worker.
    f.report(chrono::Utc::now().timestamp()).await;
    f.answer("p1", PushOutcome::Failed);
    tokio::spawn(f.alerts.clone().run());
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(f.texts(), [NEW], "tried at startup");
    f.answer("p1", PushOutcome::Sent);
    tokio::time::sleep(TICK).await;
    assert_eq!(f.texts(), [NEW]);
    tokio::time::sleep(TICK * 3).await;
    assert!(f.texts().is_empty());
}

fn identity(base: &str) -> IdentityPhones {
    let mut p = IdentityPhones::new(client_config(base), format!("{base}/moderators/push"));
    // Loopback test server is plain HTTP.
    p.client.http = reqwest::Client::new();
    p
}

#[tokio::test]
async fn phones_are_read_at_identity_production_only() {
    let t = "ab".repeat(32);
    let body: &'static str = Box::leak(
        format!(
            r#"{{"devices":[{{"apns_token":"{t}","environment":"production"}},
                {{"apns_token":"{t}","environment":"development"}},
                {{"apns_token":"zz","environment":"production"}}]}}"#
        )
        .into_boxed_str(),
    );
    let (base, seen) = server(vec![
        (200, TOKEN_OK),
        (200, body),
        (200, r#"{"devices":[]}"#),
        (204, ""),
    ])
    .await;
    let p = identity(&base);
    let phones = p.list().await.unwrap();
    assert_eq!(phones.len(), 1);
    assert_eq!(phones[0].apns_token, t);
    assert_eq!(p.list().await.unwrap(), vec![]);
    p.remove(&t).await;
    let seen = seen.lock().unwrap();
    assert!(seen[1].starts_with("GET /moderators/push HTTP/1.1"));
    assert!(seen[1].to_ascii_lowercase().contains("x-auth-token: svc"));
    assert!(seen[3].starts_with("DELETE /moderators/push HTTP/1.1"));
    assert!(seen[3].ends_with(&format!(r#"{{"apns_token":"{t}"}}"#)));
}

#[tokio::test]
async fn a_refusal_is_told_apart_from_an_outage() {
    let (base, _) = server(vec![
        (200, TOKEN_OK),
        (403, "{}"),
        (500, r#"{"error":"server_error"}"#),
        (404, "{}"),
        (200, "[]"),
        // An expired service token is renewed once.
        (401, "{}"),
        (200, TOKEN_OK),
        (200, r#"{"devices":[]}"#),
    ])
    .await;
    let p = identity(&base);
    assert_eq!(p.list().await, Err(PhonesError::NotAllowed(403)));
    for _ in 0..3 {
        assert_eq!(p.list().await, Err(PhonesError::Unavailable));
    }
    assert_eq!(p.list().await, Ok(vec![]));
    // Nothing listens any more.
    assert_eq!(p.list().await, Err(PhonesError::Unavailable));
}
