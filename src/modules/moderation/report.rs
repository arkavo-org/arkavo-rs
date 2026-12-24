//! The stored report with its moderation status, and the rules its fields
//! follow. `document` reads one from what the viewer app signs.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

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
    pub(crate) fn parse(s: &str) -> Option<Self> {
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

/// What a report is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TargetKind {
    Creator,
    Recording,
    /// A file the viewer opened that no catalog names.
    Imported,
}

/// The evidence kept with a report, never changed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignedReport {
    /// The TDF-JSON document exactly as received.
    pub document: String,
    /// SHA-256 of the signed record; the same one is a retry.
    pub record_sha256: String,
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
    pub policy_id: Option<String>,
    pub kind: TargetKind,
    pub payload_size: Option<u64>,
    pub signed: SignedReport,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvalidReport(pub &'static str);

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
pub(crate) fn is_payload_hash(s: &str) -> bool {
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

/// A moderator's note without control characters: line endings become line
/// feeds, other control characters go, and the ends are trimmed.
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
    #[serde(default)]
    pub payload_hash: Option<String>,
    pub blocked_on_device: bool,
    pub app_version: Option<String>,
    /// The note of a report stored before 0.33.0. Never set since: a report's
    /// note is sealed in its document. Read so that a write keeps it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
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
    /// The reporter names their own account as the creator (`creator`
    /// equals the reporter's token `sub`): a creator asking for their own
    /// recording to come down. Unverified, since the reporter writes
    /// `creator`; only for sorting and filtering, it triggers nothing.
    #[serde(default)]
    pub from_creator: bool,
    /// The last alert to moderators' phones about this report while it waited
    /// in `received`: 0 (it arrived), 12 or 20 hours. `None`: none yet, so the
    /// next check sends one (`alerts`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alerted_hours: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<TargetKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload_size: Option<u64>,
    /// Moderators get it through [`Self::moderator_view`] only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signed: Option<SignedReport>,
    /// The attribute values the report is about, as the moderator reviewing
    /// it read them from the content's manifest. While the report is in
    /// `reviewing`, the platform lets moderators open what they protect. Only
    /// ever added to, so the report keeps what was opened.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub review_attributes: Vec<String>,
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
            note: None,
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
            kind: Some(report.kind),
            payload_size: report.payload_size,
            signed: Some(report.signed),
            review_attributes: Vec::new(),
        }
    }

    /// The report as moderators see it: with its document, for the note, but
    /// without who reported. Neither the reporter nor the signed record and
    /// identity's statement, which name them, are in it.
    pub fn moderator_view(&self) -> serde_json::Value {
        let mut v = serde_json::to_value(self).unwrap_or_default();
        if let Some(fields) = v.as_object_mut() {
            fields.remove("signed");
            fields.remove("reporterSubject");
            if let Some(signed) = &self.signed {
                let mut document: serde_json::Value =
                    serde_json::from_str(&signed.document).unwrap_or_default();
                if let Some(m) = document["manifest"].as_object_mut() {
                    m.remove("assertions");
                }
                fields.insert("document".into(), document);
            }
        }
        v
    }

    /// Whether `other` is a retry of this report, and so safe to acknowledge
    /// again: the same record, signed by the same reporter.
    pub fn same_submission(&self, other: &ReportRecord) -> bool {
        self.id == other.id
            && self.reporter_subject == other.reporter_subject
            && matches!((&self.signed, &other.signed), (Some(a), Some(b))
                if a.record_sha256 == b.record_sha256)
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
    /// With `reviewing`: the attribute values of the reported content.
    #[serde(default)]
    pub review_attributes: Option<Vec<String>>,
    /// With a `takedown`: the recording the moderator opened and checked.
    #[serde(default)]
    pub verified_target: Option<VerifiedTarget>,
}

/// What the moderator's app read from the manifest it fetched by hash.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VerifiedTarget {
    pub payload_hash: String,
    pub policy_id: String,
    pub policy_bindings: Vec<String>,
}

/// Most attribute values one report opens for review.
pub const MAX_REVIEW_ATTRIBUTES: usize = 16;

/// `raw` lowercased, when it is a value moderators may be let into for a
/// report about `creator`: a campaign, campaign tier, creator or purchase
/// value, the last two of that creator only, so of nobody when the report
/// names no creator.
fn review_attribute(raw: &str, creator: Option<&str>) -> Option<String> {
    let fqn = raw.to_ascii_lowercase();
    let digits = |s: &str| (1..=32).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit());
    let word = |s: &str| {
        (1..=128).contains(&s.len())
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    };
    let account = |s: &str| {
        super::takedown::strict_uuid(s).is_some() && creator.is_some_and(|c| same_account(c, s))
    };
    let (definition, value) = fqn.split_once("/value/")?;
    let ok = match definition {
        "https://patreon.arkavo.com/attr/campaign" => digits(value),
        "https://patreon.arkavo.com/attr/campaign-tier" => value
            .split_once('_')
            .is_some_and(|(campaign, tier)| digits(campaign) && word(tier)),
        "https://arkavo.net/attr/creator" | "https://arkavo.net/attr/purchase" => account(value),
        _ => false,
    };
    ok.then_some(fqn)
}

impl StatusUpdate {
    /// Apply to `record` as `moderator` at `now`, or say why not.
    pub fn apply(
        self,
        record: &ReportRecord,
        moderator: &str,
        now: i64,
    ) -> Result<ReportRecord, InvalidReport> {
        // A review may name its attributes again, e.g. after the first look.
        let renamed = record.status == Status::Reviewing
            && self.status == Status::Reviewing
            && self.review_attributes.is_some();
        if !record.status.can_become(self.status) && !renamed {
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
                    && record.payload_hash.is_none()
                {
                    return Err(InvalidReport("takedown requires a reported recording"));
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
        if self.verified_target.is_some() && !actions.contains(&Action::Takedown) {
            return Err(InvalidReport(
                "verifiedTarget is only allowed with takedown",
            ));
        }
        let mut review_attributes = record.review_attributes.clone();
        if let Some(named) = self.review_attributes {
            if self.status != Status::Reviewing {
                return Err(InvalidReport(
                    "reviewAttributes are only allowed with reviewing",
                ));
            }
            for raw in &named {
                let fqn = review_attribute(raw, record.creator_subject.as_deref())
                    .ok_or(InvalidReport("invalid reviewAttributes"))?;
                if !review_attributes.contains(&fqn) {
                    review_attributes.push(fqn);
                }
                if review_attributes.len() > MAX_REVIEW_ATTRIBUTES {
                    return Err(InvalidReport("too many reviewAttributes"));
                }
            }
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
        next.review_attributes = review_attributes;
        next.moderator_subject = Some(moderator.to_string());
        if note.is_some() {
            next.resolution_note = note;
        }
        Ok(next)
    }
}

#[cfg(test)]
mod tests {
    use super::super::document;
    use super::super::document::test_support::{KAS, policy, record as signed_record, seal};
    use super::*;
    use serde_json::json;

    const ID: &str = "6f9619ff-8b86-d011-b42d-00c04fc964ff";

    /// The report in a document carrying the record `v`.
    fn submission(v: serde_json::Value) -> Result<ValidReport, String> {
        let policy = policy(v["id"].as_str().unwrap());
        let doc = seal("u1", v, &policy).to_string();
        document::parse(doc.as_bytes(), &[KAS.to_string()])
            .map(|d| d.report)
            .map_err(|e| e.0.to_string())
    }

    /// A record with only a creator and a content ID as its target.
    fn fields() -> serde_json::Value {
        let mut r = signed_record("u1", ID);
        for k in ["payloadHash", "payloadSize"] {
            r.as_object_mut().unwrap().remove(k);
        }
        r
    }

    #[test]
    fn a_record_gives_the_report() {
        let r = submission(fields()).unwrap();
        assert_eq!(r.id.to_string(), ID);
        assert_eq!(r.reasons, vec![Reason::Harassment]);
        assert!(r.blocked_on_device);
        assert_eq!(r.creator_subject.as_deref(), Some("creator-a"));
        assert_eq!(r.content_id.as_deref(), Some("content-1"));
        assert_eq!(r.app_version, None);
    }

    const HASH: &str = "4f8a0c1e2b3d4f5a6b7c8d9e0f1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c";

    #[test]
    fn payload_hash_is_optional_and_strict() {
        assert_eq!(submission(fields()).unwrap().payload_hash, None);
        let mut p = fields();
        p["payloadHash"] = json!(HASH);
        assert_eq!(submission(p).unwrap().payload_hash.as_deref(), Some(HASH));
        for bad in [
            HASH.to_uppercase(),
            HASH[..63].to_string(),
            format!("{HASH}0"),
            format!("{}g", &HASH[..63]),
            String::new(),
        ] {
            let mut p = fields();
            p["payloadHash"] = json!(bad);
            assert_eq!(submission(p).unwrap_err(), "invalid payloadHash", "{bad}");
        }
    }

    #[test]
    fn accepts_every_reason() {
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
            let mut p = fields();
            p["reasons"] = json!([raw]);
            assert!(submission(p).is_ok(), "{raw}");
        }
    }

    #[test]
    fn an_import_may_name_no_creator_or_content() {
        let mut p = fields();
        p.as_object_mut().unwrap().remove("creator");
        p.as_object_mut().unwrap().remove("contentId");
        p["kind"] = json!("imported");
        p["blockUser"] = json!(false);
        let r = submission(p).unwrap();
        assert_eq!(r.creator_subject, None);
        assert_eq!(r.content_id, None);
    }

    #[test]
    fn accepts_an_app_version() {
        let mut p = fields();
        p["appVersion"] = json!("App: Arkavo 3.0 (112)");
        let r = submission(p).unwrap();
        assert_eq!(r.app_version.as_deref(), Some("App: Arkavo 3.0 (112)"));
    }

    #[test]
    fn refuses_bad_fields() {
        let cases: Vec<(&str, serde_json::Value)> = vec![
            ("reasons", json!([])),
            ("reasons", json!(["nope"])),
            ("reasons", json!(["spam", "spam"])),
            ("timestamp", json!("yesterday")),
            ("contentId", json!("")),
            ("contentId", json!("has space")),
            ("creator", json!("x".repeat(MAX_IDENTIFIER_LEN + 1))),
            ("appVersion", json!("bad\u{0000}")),
        ];
        for (k, v) in cases {
            let mut p = fields();
            p[k] = v.clone();
            assert!(submission(p).is_err(), "{k}={v}");
        }
    }

    const POLICY: &str = "3f1c9e2a-7b4d-4e8f-9a21-5c6d7e8f9a0b";

    #[test]
    fn policy_id_is_optional_and_lowercase_canonical() {
        assert_eq!(submission(fields()).unwrap().policy_id, None);
        let mut p = fields();
        p["policyId"] = json!(POLICY);
        assert_eq!(submission(p).unwrap().policy_id.as_deref(), Some(POLICY));
        for bad in [
            POLICY.to_uppercase(),
            POLICY.replace('-', ""),
            format!("{{{POLICY}}}"),
            "content-1".into(),
            String::new(),
        ] {
            let mut p = fields();
            p["policyId"] = json!(bad);
            assert_eq!(submission(p).unwrap_err(), "invalid policyId", "{bad}");
        }
    }

    #[test]
    fn a_policy_id_can_be_the_only_target() {
        let mut p = fields();
        for k in ["creator", "contentId"] {
            p.as_object_mut().unwrap().remove(k);
        }
        p["policyId"] = json!(POLICY);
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
            let mut p = fields();
            p["creator"] = json!(blocked);
            p["policyId"] = json!(POLICY);
            let r = ReportRecord::new(submission(p).unwrap(), reporter.clone(), 1);
            assert_eq!(r.from_creator, want, "{blocked} {reporter}");
        }
    }

    fn record() -> ReportRecord {
        ReportRecord::new(submission(fields()).unwrap(), "u1".into(), 1_000)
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

    /// A report stored before 0.33.0, with a plain note and no document, keeps
    /// the note through a response and the write after it, and moderators
    /// still read it.
    #[test]
    fn a_stored_plain_note_is_kept() {
        let mut stored = serde_json::to_value(record()).unwrap();
        let fields = stored.as_object_mut().unwrap();
        assert!(!fields.contains_key("note"), "new reports store none");
        fields.remove("signed");
        fields.insert("note".into(), json!("an old note"));
        let old: ReportRecord = serde_json::from_value(stored).unwrap();
        assert_eq!(old.moderator_view()["note"], "an old note");
        let next = update(json!({"status": "reviewing"}))
            .apply(&old, "mod", 2_000)
            .unwrap();
        assert_eq!(serde_json::to_value(&next).unwrap()["note"], "an old note");
    }

    #[test]
    fn review_attributes_of_an_account_need_it_as_the_creator() {
        let account = "550e8400-e29b-41d4-a716-446655440000";
        for definition in ["creator", "purchase"] {
            let fqn = format!("https://arkavo.net/attr/{definition}/value/{account}");
            let prefixed = format!("arkavo:{account}");
            assert_eq!(review_attribute(&fqn, Some(&prefixed)), Some(fqn.clone()));
            assert_eq!(review_attribute(&fqn, Some("arkavo:someone-else")), None);
            assert_eq!(review_attribute(&fqn, None), None, "no creator named");
        }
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
