//! Report payload (the contract frozen with the iOS viewer), its validation,
//! and the stored record with its moderation status.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use unicode_segmentation::UnicodeSegmentation;
use uuid::Uuid;

/// Note bound, in extended grapheme clusters (the viewer's ARK-280 bound).
pub const NOTE_LIMIT: usize = 1_000;
/// Bound for a creator subject or a content ID.
pub const MAX_IDENTIFIER_LEN: usize = 256;
pub const MAX_APP_VERSION_LEN: usize = 128;
/// Bound for a moderator's resolution note.
pub const MAX_RESOLUTION_NOTE_LEN: usize = 2_000;

/// The nine reasons of the viewer's report sheet, with the viewer's raw values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Reason {
    Spam,
    Harassment,
    HateSpeech,
    Violence,
    AdultContent,
    Copyright,
    Privacy,
    Misinformation,
    Other,
}

impl Reason {
    fn parse(s: &str) -> Option<Self> {
        serde_json::from_value(serde_json::Value::String(s.to_string())).ok()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Received,
    Reviewing,
    Actioned,
    Dismissed,
}

impl Status {
    pub fn as_str(self) -> &'static str {
        match self {
            Status::Received => "received",
            Status::Reviewing => "reviewing",
            Status::Actioned => "actioned",
            Status::Dismissed => "dismissed",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "received" => Some(Status::Received),
            "reviewing" => Some(Status::Reviewing),
            "actioned" => Some(Status::Actioned),
            "dismissed" => Some(Status::Dismissed),
            _ => None,
        }
    }

    pub fn is_terminal(self) -> bool {
        matches!(self, Status::Actioned | Status::Dismissed)
    }

    /// received → reviewing | actioned | dismissed; reviewing → actioned | dismissed.
    pub fn can_become(self, next: Status) -> bool {
        matches!(
            (self, next),
            (Status::Received, Status::Reviewing)
                | (
                    Status::Received | Status::Reviewing,
                    Status::Actioned | Status::Dismissed
                )
        )
    }
}

/// What a moderator did about an actioned report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    /// Take the reported recording down (tdf-iroh-s3#17).
    Takedown,
    /// Suspend the reported creator (tdf-iroh-s3#17, authnz-rs#91).
    Suspend,
}

impl Action {
    pub fn as_str(self) -> &'static str {
        match self {
            Action::Takedown => "takedown",
            Action::Suspend => "suspend",
        }
    }
}

/// The request body. Key names are the viewer's `ModerationReport.jsonPayload()`
/// keys plus `appVersion` and `note`. Unknown keys are refused, so a client
/// cannot attach reporter identity to the payload.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReportSubmission {
    pub id: String,
    pub reasons: Vec<String>,
    pub block_user: bool,
    pub timestamp: String,
    #[serde(default)]
    pub content_id: Option<String>,
    /// The recording's payload hash (BLAKE3 of its TDF), as the viewer's
    /// catalog entry names it. Optional: older viewers don't send it.
    #[serde(default)]
    pub payload_hash: Option<String>,
    #[serde(default, rename = "blockedPublicID")]
    pub blocked_public_id: Option<String>,
    #[serde(default)]
    pub app_version: Option<String>,
    #[serde(default)]
    pub note: Option<String>,
    /// The recording's TDF policy uuid, as the viewer read it from the
    /// manifest: lowercase canonical UUID. Optional, and may be the report's
    /// only target. A takedown action on the report takes this uuid down.
    #[serde(default)]
    pub policy_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidReport {
    pub id: Uuid,
    pub reasons: Vec<Reason>,
    pub blocked_on_device: bool,
    pub client_timestamp: DateTime<Utc>,
    pub content_id: Option<String>,
    pub payload_hash: Option<String>,
    pub creator_subject: Option<String>,
    pub app_version: Option<String>,
    pub note: Option<String>,
    pub policy_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvalidReport(pub &'static str);

impl ReportSubmission {
    pub fn validate(self) -> Result<ValidReport, InvalidReport> {
        let id = Uuid::parse_str(&self.id).map_err(|_| InvalidReport("id must be a UUID"))?;
        if self.reasons.is_empty() {
            return Err(InvalidReport("reasons must not be empty"));
        }
        let mut reasons = Vec::with_capacity(self.reasons.len());
        for raw in &self.reasons {
            let reason = Reason::parse(raw).ok_or(InvalidReport("unknown reason"))?;
            if reasons.contains(&reason) {
                return Err(InvalidReport("duplicate reason"));
            }
            reasons.push(reason);
        }
        let client_timestamp = DateTime::parse_from_rfc3339(&self.timestamp)
            .map_err(|_| InvalidReport("timestamp must be RFC 3339"))?
            .with_timezone(&Utc);
        let content_id = identifier(self.content_id, "invalid contentId")?;
        let payload_hash = match self.payload_hash {
            None => None,
            Some(h) if is_payload_hash(&h) && content_id.is_some() => Some(h),
            Some(_) => return Err(InvalidReport("invalid payloadHash")),
        };
        let creator_subject = identifier(self.blocked_public_id, "invalid blockedPublicID")?;
        let app_version = match self.app_version {
            None => None,
            Some(v) => {
                let v = v.trim();
                if v.chars().count() > MAX_APP_VERSION_LEN || v.chars().any(char::is_control) {
                    return Err(InvalidReport("invalid appVersion"));
                }
                (!v.is_empty()).then(|| v.to_string())
            }
        };
        let note = match self.note {
            None => None,
            Some(raw) => {
                let note = normalised_note(&raw);
                if note.graphemes(true).count() > NOTE_LIMIT {
                    return Err(InvalidReport("note exceeds 1000 characters"));
                }
                (!note.is_empty()).then_some(note)
            }
        };
        // Only the lowercase canonical form; never parsed out of `contentId`.
        let policy_id = match self.policy_id {
            None => None,
            Some(p) if super::takedown::strict_uuid(&p).is_some() => Some(p),
            Some(_) => return Err(InvalidReport("invalid policyId")),
        };
        Ok(ValidReport {
            id,
            reasons,
            blocked_on_device: self.block_user,
            client_timestamp,
            content_id,
            payload_hash,
            creator_subject,
            app_version,
            note,
            policy_id,
        })
    }
}

/// Whether two subjects name the same account: the `arkavo:` prefix is
/// dropped on both sides, and a hyphenated UUID compares in any case.
pub fn same_account(a: &str, b: &str) -> bool {
    let key = |s: &str| {
        let k = crate::modules::authzen::cwt_subject::subject_id_bind(s);
        if k.len() == 36 && Uuid::parse_str(k).is_ok() {
            k.to_ascii_lowercase()
        } else {
            k.to_string()
        }
    };
    let (a, b) = (key(a), key(b));
    !a.is_empty() && a == b
}

/// A BLAKE3 hash as the catalog writes it: 64 lowercase hex characters.
fn is_payload_hash(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Subjects and content IDs: null is absent; a present value must be non-empty,
/// bounded, and free of whitespace and control characters.
pub(crate) fn identifier(
    v: Option<String>,
    err: &'static str,
) -> Result<Option<String>, InvalidReport> {
    match v {
        None => Ok(None),
        Some(s) => {
            if s.is_empty()
                || s.len() > MAX_IDENTIFIER_LEN
                || s.chars().any(|c| c.is_whitespace() || c.is_control())
            {
                Err(InvalidReport(err))
            } else {
                Ok(Some(s))
            }
        }
    }
}

/// The viewer's ARK-280 normalisation, repeated here so a stored note never
/// holds control characters whatever the client sent: line endings become
/// line feeds, other control characters go, and the ends are trimmed.
pub fn normalised_note(raw: &str) -> String {
    let lf = raw.replace("\r\n", "\n").replace('\r', "\n");
    let kept: String = lf
        .chars()
        .filter(|&c| c == '\n' || !c.is_control())
        .collect();
    kept.trim().to_string()
}

/// One stored report. `id` is the key: a later report about the same
/// recording is a new record, never an overwrite.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReportRecord {
    pub id: String,
    pub status: Status,
    pub reasons: Vec<Reason>,
    pub creator_subject: Option<String>,
    pub content_id: Option<String>,
    /// Absent on reports from viewers that predate the field.
    #[serde(default)]
    pub payload_hash: Option<String>,
    pub blocked_on_device: bool,
    pub app_version: Option<String>,
    pub note: Option<String>,
    /// When the viewer built the report, as the viewer sent it.
    pub client_timestamp: String,
    /// Unix seconds; the authoritative receive time.
    pub received_at: i64,
    /// The reporter's account, from the session token. Never from the payload.
    pub reporter_subject: String,
    /// When a moderator first moved the report out of `received`.
    pub first_response_at: Option<i64>,
    /// `first_response_at - received_at`, the measure of response time.
    pub response_seconds: Option<i64>,
    pub resolved_at: Option<i64>,
    pub actions: Vec<Action>,
    pub moderator_subject: Option<String>,
    pub resolution_note: Option<String>,
    /// Unix seconds; the store deletes the record after this (retention).
    /// Unset until the report is resolved, so an open report never expires.
    #[serde(default)]
    pub expires_at: Option<i64>,
    /// The policy uuid as the reporter asserted it (lowercase canonical).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_id: Option<String>,
    /// The reporter names their own account as the creator (`blockedPublicID`
    /// equals the reporter's token `sub`): a creator asking for their own
    /// recording to come down. Unverified, since the reporter writes
    /// `blockedPublicID`; only for sorting and filtering, it triggers nothing.
    #[serde(default)]
    pub from_creator: bool,
    /// The last alert to moderators' phones about this report while it waited
    /// in `received`: 0 (it arrived), 12 or 20 hours. `None`: none yet, so the
    /// next check sends one (`alerts`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alerted_hours: Option<i64>,
}

impl ReportRecord {
    pub fn new(report: ValidReport, reporter_subject: String, received_at: i64) -> Self {
        let from_creator = report
            .creator_subject
            .as_deref()
            .is_some_and(|c| same_account(c, &reporter_subject));
        Self {
            id: report.id.to_string(),
            status: Status::Received,
            reasons: report.reasons,
            creator_subject: report.creator_subject,
            content_id: report.content_id,
            payload_hash: report.payload_hash,
            blocked_on_device: report.blocked_on_device,
            app_version: report.app_version,
            note: report.note,
            client_timestamp: report.client_timestamp.to_rfc3339(),
            received_at,
            reporter_subject,
            first_response_at: None,
            response_seconds: None,
            resolved_at: None,
            actions: Vec::new(),
            moderator_subject: None,
            resolution_note: None,
            expires_at: None,
            policy_id: report.policy_id,
            from_creator,
            alerted_hours: None,
        }
    }

    /// Whether `other` is a resubmission of this report by the same reporter,
    /// i.e. a retry, and so safe to acknowledge again.
    pub fn same_submission(&self, other: &ReportRecord) -> bool {
        self.id == other.id
            && self.reporter_subject == other.reporter_subject
            && self.reasons == other.reasons
            && self.creator_subject == other.creator_subject
            && self.content_id == other.content_id
            && self.payload_hash == other.payload_hash
            && self.blocked_on_device == other.blocked_on_device
            && self.app_version == other.app_version
            && self.note == other.note
            && self.client_timestamp == other.client_timestamp
            && self.policy_id == other.policy_id
    }
}

/// A moderator's change to a report.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StatusUpdate {
    pub status: Status,
    #[serde(default)]
    pub actions: Vec<Action>,
    #[serde(default)]
    pub note: Option<String>,
}

impl StatusUpdate {
    /// Apply to `record` as `moderator` at `now`, or say why not.
    pub fn apply(
        self,
        record: &ReportRecord,
        moderator: &str,
        now: i64,
    ) -> Result<ReportRecord, InvalidReport> {
        if !record.status.can_become(self.status) {
            return Err(InvalidReport("status change not allowed"));
        }
        let mut actions = Vec::new();
        for a in self.actions {
            if actions.contains(&a) {
                return Err(InvalidReport("duplicate action"));
            }
            actions.push(a);
        }
        match self.status {
            Status::Actioned if actions.is_empty() => {
                return Err(InvalidReport("actioned requires at least one action"));
            }
            Status::Actioned => {
                if actions.contains(&Action::Takedown)
                    && record.content_id.is_none()
                    && record.policy_id.is_none()
                {
                    return Err(InvalidReport(
                        "takedown requires a reported content ID or policy ID",
                    ));
                }
                if actions.contains(&Action::Suspend) && record.creator_subject.is_none() {
                    return Err(InvalidReport("suspend requires a reported creator"));
                }
            }
            _ if !actions.is_empty() => {
                return Err(InvalidReport("actions are only allowed with actioned"));
            }
            _ => {}
        }
        let note = match self.note {
            None => None,
            Some(n) => {
                let n = normalised_note(&n);
                if n.chars().count() > MAX_RESOLUTION_NOTE_LEN {
                    return Err(InvalidReport("note too long"));
                }
                (!n.is_empty()).then_some(n)
            }
        };
        let mut next = record.clone();
        next.status = self.status;
        if next.first_response_at.is_none() {
            next.first_response_at = Some(now);
            next.response_seconds = Some(now.saturating_sub(record.received_at).max(0));
        }
        if self.status.is_terminal() {
            next.resolved_at = Some(now);
        }
        next.actions = actions;
        next.moderator_subject = Some(moderator.to_string());
        if note.is_some() {
            next.resolution_note = note;
        }
        Ok(next)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn submission(v: serde_json::Value) -> Result<ValidReport, String> {
        serde_json::from_value::<ReportSubmission>(v)
            .map_err(|e| e.to_string())?
            .validate()
            .map_err(|e| e.0.to_string())
    }

    /// The bytes `ModerationReport.jsonPayload()` produces (sorted keys, ISO 8601).
    fn ios_payload() -> serde_json::Value {
        json!({
            "blockUser": true,
            "blockedPublicID": "creator-a",
            "contentId": "content-1",
            "id": "6F9619FF-8B86-D011-B42D-00C04FC964FF",
            "reasons": ["hateSpeech"],
            "timestamp": "2026-10-02T12:00:00Z"
        })
    }

    #[test]
    fn accepts_the_ios_payload() {
        let r = submission(ios_payload()).unwrap();
        assert_eq!(r.id.to_string(), "6f9619ff-8b86-d011-b42d-00c04fc964ff");
        assert_eq!(r.reasons, vec![Reason::HateSpeech]);
        assert!(r.blocked_on_device);
        assert_eq!(r.creator_subject.as_deref(), Some("creator-a"));
        assert_eq!(r.content_id.as_deref(), Some("content-1"));
        assert_eq!(r.note, None);
        assert_eq!(r.app_version, None);
    }

    const HASH: &str = "4f8a0c1e2b3d4f5a6b7c8d9e0f1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c";

    #[test]
    fn payload_hash_is_optional_and_strict() {
        // Older viewers don't send it.
        assert_eq!(submission(ios_payload()).unwrap().payload_hash, None);
        let mut p = ios_payload();
        p["payloadHash"] = json!(HASH);
        assert_eq!(submission(p).unwrap().payload_hash.as_deref(), Some(HASH));
        let mut p = ios_payload();
        p["payloadHash"] = json!(null);
        assert_eq!(submission(p).unwrap().payload_hash, None);
        for bad in [
            HASH.to_uppercase(),
            HASH[..63].to_string(),
            format!("{HASH}0"),
            format!("{}g", &HASH[..63]),
            String::new(),
        ] {
            let mut p = ios_payload();
            p["payloadHash"] = json!(bad);
            assert_eq!(submission(p).unwrap_err(), "invalid payloadHash", "{bad}");
        }
        // A hash names a recording, so it needs the recording's contentId.
        let mut p = ios_payload();
        p["payloadHash"] = json!(HASH);
        p["contentId"] = json!(null);
        assert_eq!(submission(p).unwrap_err(), "invalid payloadHash");
    }

    #[test]
    fn a_stored_report_without_payload_hash_still_reads() {
        let mut v = serde_json::to_value(record()).unwrap();
        v.as_object_mut().unwrap().remove("payloadHash");
        let r: ReportRecord = serde_json::from_value(v).unwrap();
        assert_eq!(r.payload_hash, None);
    }

    #[test]
    fn accepts_every_ios_reason() {
        for raw in [
            "spam",
            "harassment",
            "hateSpeech",
            "violence",
            "adultContent",
            "copyright",
            "privacy",
            "misinformation",
            "other",
        ] {
            let mut p = ios_payload();
            p["reasons"] = json!([raw]);
            assert!(submission(p).is_ok(), "{raw}");
        }
    }

    #[test]
    fn accepts_null_targets_for_a_files_import() {
        let mut p = ios_payload();
        p["blockedPublicID"] = json!(null);
        p["contentId"] = json!(null);
        p["blockUser"] = json!(false);
        let r = submission(p).unwrap();
        assert_eq!(r.creator_subject, None);
        assert_eq!(r.content_id, None);
    }

    #[test]
    fn accepts_app_version_and_note() {
        let mut p = ios_payload();
        p["appVersion"] = json!("App: Arkavo 3.0 (112)");
        p["note"] = json!("  first\r\nsecond\u{0007}  ");
        let r = submission(p).unwrap();
        assert_eq!(r.app_version.as_deref(), Some("App: Arkavo 3.0 (112)"));
        assert_eq!(r.note.as_deref(), Some("first\nsecond"));
    }

    #[test]
    fn whitespace_note_is_no_note() {
        let mut p = ios_payload();
        p["note"] = json!(" \n\t\u{0001} ");
        assert_eq!(submission(p).unwrap().note, None);
    }

    #[test]
    fn note_bound_counts_graphemes() {
        let mut p = ios_payload();
        // 1000 family emoji: 7 scalars each, one grapheme each.
        p["note"] = json!("👨‍👩‍👧‍👦".repeat(NOTE_LIMIT));
        assert!(submission(p).is_ok());
        let mut p = ios_payload();
        p["note"] = json!("a".repeat(NOTE_LIMIT + 1));
        assert_eq!(submission(p).unwrap_err(), "note exceeds 1000 characters");
    }

    #[test]
    fn refuses_a_reporter_field() {
        let mut p = ios_payload();
        p["reporter"] = json!("someone");
        assert!(submission(p).unwrap_err().contains("unknown field"));
    }

    #[test]
    fn refuses_bad_fields() {
        let cases: Vec<(&str, serde_json::Value)> = vec![
            ("id", json!("not-a-uuid")),
            ("reasons", json!([])),
            ("reasons", json!(["nope"])),
            ("reasons", json!(["spam", "spam"])),
            ("timestamp", json!("yesterday")),
            ("contentId", json!("")),
            ("contentId", json!("has space")),
            ("blockedPublicID", json!("x".repeat(MAX_IDENTIFIER_LEN + 1))),
            ("appVersion", json!("bad\u{0000}")),
        ];
        for (k, v) in cases {
            let mut p = ios_payload();
            p[k] = v.clone();
            assert!(submission(p).is_err(), "{k}={v}");
        }
    }

    const POLICY: &str = "3f1c9e2a-7b4d-4e8f-9a21-5c6d7e8f9a0b";

    #[test]
    fn policy_id_is_optional_and_lowercase_canonical() {
        assert_eq!(submission(ios_payload()).unwrap().policy_id, None);
        let mut p = ios_payload();
        p["policyId"] = json!(POLICY);
        assert_eq!(submission(p).unwrap().policy_id.as_deref(), Some(POLICY));
        for bad in [
            POLICY.to_uppercase(),
            POLICY.replace('-', ""),
            format!("{{{POLICY}}}"),
            "content-1".into(),
            String::new(),
        ] {
            let mut p = ios_payload();
            p["policyId"] = json!(bad);
            assert_eq!(submission(p).unwrap_err(), "invalid policyId", "{bad}");
        }
    }

    #[test]
    fn a_policy_id_can_be_the_only_target() {
        let p = json!({
            "id": "6F9619FF-8B86-D011-B42D-00C04FC964FF",
            "reasons": ["copyright"],
            "blockUser": false,
            "timestamp": "2026-10-02T12:00:00Z",
            "contentId": null,
            "blockedPublicID": null,
            "payloadHash": null,
            "policyId": POLICY
        });
        let r = ReportRecord::new(submission(p).unwrap(), "u1".into(), 1);
        assert_eq!(r.policy_id.as_deref(), Some(POLICY));
        assert!(!r.from_creator);
        // A takedown on it is allowed: the policy uuid is its target.
        let done = update(json!({"status": "actioned", "actions": ["takedown"]}))
            .apply(&r, "m", 2)
            .unwrap();
        assert_eq!(done.actions, vec![Action::Takedown]);
    }

    #[test]
    fn from_creator_compares_accounts_without_the_prefix() {
        let acct = "550e8400-e29b-41d4-a716-446655440000";
        for (blocked, reporter, want) in [
            (format!("arkavo:{acct}"), acct.to_string(), true),
            (acct.to_string(), acct.to_string(), true),
            (acct.to_uppercase(), acct.to_string(), true),
            ("creator-a".to_string(), acct.to_string(), false),
            ("arkavo:".to_string(), String::new(), false),
        ] {
            let mut p = ios_payload();
            p["blockedPublicID"] = json!(blocked);
            p["policyId"] = json!(POLICY);
            let r = ReportRecord::new(submission(p).unwrap(), reporter.clone(), 1);
            assert_eq!(r.from_creator, want, "{blocked} {reporter}");
        }
    }

    #[test]
    fn an_older_record_is_not_from_a_creator() {
        let mut v = serde_json::to_value(record()).unwrap();
        v.as_object_mut().unwrap().remove("fromCreator");
        let r: ReportRecord = serde_json::from_value(v).unwrap();
        assert!(!r.from_creator);
        assert_eq!(r.policy_id, None);
    }

    fn record() -> ReportRecord {
        ReportRecord::new(submission(ios_payload()).unwrap(), "u1".into(), 1_000)
    }

    #[test]
    fn new_record_is_received_and_does_not_expire() {
        let r = record();
        assert_eq!(r.status, Status::Received);
        assert_eq!(r.expires_at, None);
        assert_eq!(r.reporter_subject, "u1");
        assert!(r.same_submission(&r.clone()));
        let mut other = r.clone();
        other.reporter_subject = "u2".into();
        assert!(!r.same_submission(&other));
    }

    fn update(v: serde_json::Value) -> StatusUpdate {
        serde_json::from_value(v).unwrap()
    }

    #[test]
    fn first_response_is_recorded_once() {
        let r = record();
        let reviewing = update(json!({"status": "reviewing"}))
            .apply(&r, "mod", 1_060)
            .unwrap();
        assert_eq!(reviewing.first_response_at, Some(1_060));
        assert_eq!(reviewing.response_seconds, Some(60));
        assert_eq!(reviewing.resolved_at, None);
        let done = update(json!({"status": "dismissed", "note": "not a violation"}))
            .apply(&reviewing, "mod2", 2_000)
            .unwrap();
        assert_eq!(done.first_response_at, Some(1_060));
        assert_eq!(done.response_seconds, Some(60));
        assert_eq!(done.resolved_at, Some(2_000));
        assert_eq!(done.moderator_subject.as_deref(), Some("mod2"));
        assert_eq!(done.resolution_note.as_deref(), Some("not a violation"));
    }

    #[test]
    fn terminal_reports_do_not_change() {
        let r = record();
        let done = update(json!({"status": "dismissed"}))
            .apply(&r, "m", 1_100)
            .unwrap();
        for s in ["received", "reviewing", "actioned", "dismissed"] {
            let u = update(json!({"status": s, "actions": ["takedown"]}));
            assert!(u.apply(&done, "m", 1_200).is_err(), "{s}");
        }
        assert!(
            update(json!({"status": "received"}))
                .apply(&r, "m", 1_100)
                .is_err()
        );
    }

    #[test]
    fn actions_follow_status_and_target() {
        let r = record();
        assert!(
            update(json!({"status": "actioned"}))
                .apply(&r, "m", 1)
                .is_err()
        );
        assert!(
            update(json!({"status": "reviewing", "actions": ["suspend"]}))
                .apply(&r, "m", 1)
                .is_err()
        );
        assert!(
            update(json!({"status": "actioned", "actions": ["takedown", "takedown"]}))
                .apply(&r, "m", 1)
                .is_err()
        );
        let both = update(json!({"status": "actioned", "actions": ["takedown", "suspend"]}))
            .apply(&r, "m", 1_500)
            .unwrap();
        assert_eq!(both.actions, vec![Action::Takedown, Action::Suspend]);
        let mut no_content = r.clone();
        no_content.content_id = None;
        assert!(
            update(json!({"status": "actioned", "actions": ["takedown"]}))
                .apply(&no_content, "m", 1)
                .is_err()
        );
        let mut no_creator = r.clone();
        no_creator.creator_subject = None;
        assert!(
            update(json!({"status": "actioned", "actions": ["suspend"]}))
                .apply(&no_creator, "m", 1)
                .is_err()
        );
    }
}
