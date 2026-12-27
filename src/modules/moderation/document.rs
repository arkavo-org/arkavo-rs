//! A report as the viewer app signs it: a TDF-JSON document whose payload is
//! the reporter's note, sealed to Arkavo's moderators, and whose one manifest
//! assertion is the report record, signed with the reporter's passkey
//! (`passkey`). arks reads the record, never the note. See
//! `docs/moderation.md` "Report format".

use super::passkey::PasskeySignature;
use super::report::{
    InvalidReport, MAX_APP_VERSION_LEN, Reason, SignedReport, TargetKind, ValidReport, identifier,
    is_payload_hash,
};
use super::takedown::strict_uuid;
use crate::modules::license::strict_json::has_unique_keys;
use crate::modules::license::tdf_policy::normalize_kas_url;
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Deserializer};
use serde_json::Value;
use sha2::{Digest, Sha256};
use uuid::Uuid;

pub const RECORD_SCHEMA: &str = "arkavo.moderation-report/1";
pub const STATEMENT_SCHEMA: &str = "urn:arkavo:viewer:report:1";
pub const BINDING_METHOD: &str = "arkavo-passkey";
pub const NOTE_MIME_TYPE: &str = "application/vnd.arkavo.report-note+json";
/// The one attribute a note is sealed to; the platform's `moderator-review`
/// source grants it to the moderator role.
pub const MODERATION_ATTRIBUTE: &str = "https://arkavo.net/attr/moderation/value/report";

/// The signed record. An absent value is left out: `null` is refused.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Record {
    schema: String,
    id: String,
    reporter: String,
    timestamp: String,
    kind: TargetKind,
    reasons: Vec<String>,
    block_user: bool,
    #[serde(default, deserialize_with = "present")]
    app_version: Option<String>,
    #[serde(default, deserialize_with = "present")]
    creator: Option<String>,
    #[serde(default, deserialize_with = "present")]
    content_id: Option<String>,
    #[serde(default, deserialize_with = "present")]
    payload_hash: Option<String>,
    #[serde(default, deserialize_with = "present")]
    payload_size: Option<u64>,
    #[serde(default, deserialize_with = "present")]
    policy_id: Option<String>,
    sealed: Sealed,
}

/// What ties the sealed note to the signature, lowercase hex SHA-256.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Sealed {
    /// Of the decoded `payload.value`.
    ciphertext_hash: String,
    /// Of the decoded `encryptionInformation.policy`.
    policy_hash: String,
}

pub(super) fn present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    d: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

/// A document that holds together, its passkey signature not yet checked.
#[derive(Debug)]
pub struct Document {
    pub report: ValidReport,
    /// The account the record names; the caller compares it with the session.
    pub reporter: String,
    /// The exact bytes the passkey signed.
    pub record: Vec<u8>,
    pub signature: PasskeySignature,
}

/// Parse and check everything a document shows without a key or a lookup.
/// `kas_urls` are normalised.
pub fn parse(body: &[u8], kas_urls: &[String]) -> Result<Document, InvalidReport> {
    let bad = |why: &'static str| InvalidReport(why);
    let text = std::str::from_utf8(body).map_err(|_| bad("the document is not UTF-8"))?;
    let doc: Value = serde_json::from_str(text).map_err(|_| bad("the document is not JSON"))?;
    if !has_unique_keys(body) {
        return Err(bad("the document repeats a key"));
    }
    if doc["tdf"] != "json" {
        return Err(bad("not a TDF-JSON document"));
    }

    // The record and its signature.
    let assertions = doc["manifest"]["assertions"].as_array();
    let Some([assertion]) = assertions.map(Vec::as_slice) else {
        return Err(bad("the manifest must carry exactly one assertion"));
    };
    if assertion["id"] != "report"
        || assertion["type"] != "other"
        || assertion["scope"] != "tdo"
        || assertion["appliesToState"] != "unencrypted"
        || assertion["statement"]["format"] != "string"
        || assertion["statement"]["schema"] != STATEMENT_SCHEMA
        || assertion["binding"]["method"] != BINDING_METHOD
    {
        return Err(bad("the assertion is not a signed report"));
    }
    let record_text = assertion["statement"]["value"]
        .as_str()
        .ok_or(bad("the assertion has no record"))?;
    let signature: PasskeySignature = assertion["binding"]["signature"]
        .as_str()
        .and_then(|s| URL_SAFE_NO_PAD.decode(s).ok())
        .and_then(|b| object(&b))
        .ok_or(bad("the assertion's signature is malformed"))?;
    let record: Record =
        object(record_text.as_bytes()).ok_or(bad("the report record is malformed"))?;
    if record.schema != RECORD_SCHEMA {
        return Err(bad("unknown report record schema"));
    }

    // The sealed note: to moderators only, at the platform's KAS only, and
    // the one the record names.
    let ei = &doc["manifest"]["encryptionInformation"];
    let Some([kao]) = ei["keyAccess"].as_array().map(Vec::as_slice) else {
        return Err(bad("exactly one key access object required"));
    };
    let ours = kao["url"]
        .as_str()
        .and_then(normalize_kas_url)
        .is_some_and(|u| kas_urls.contains(&u));
    if kao["type"] != "mlkem-wrapped" || !ours || kao["kid"].as_str().is_none_or(str::is_empty) {
        return Err(bad(
            "the note must be sealed with the platform's ML-KEM key",
        ));
    }
    let policy = ei["policy"]
        .as_str()
        .and_then(|p| STANDARD.decode(p).ok())
        .ok_or(bad("the policy is not base64"))?;
    check_policy(&policy, &record.id)?;
    let payload = &doc["payload"];
    if payload["type"] != "inline"
        || payload["protocol"] != "base64"
        || payload["isEncrypted"] != true
        || payload["mimeType"] != NOTE_MIME_TYPE
    {
        return Err(bad("the payload is not a sealed note"));
    }
    let ciphertext = payload["value"]
        .as_str()
        .and_then(|p| STANDARD.decode(p).ok())
        .ok_or(bad("the payload is not base64"))?;
    if record.sealed.ciphertext_hash != hex::encode(Sha256::digest(&ciphertext))
        || record.sealed.policy_hash != hex::encode(Sha256::digest(&policy))
    {
        return Err(bad("the record names another sealed note"));
    }

    let record_bytes = record_text.as_bytes().to_vec();
    let signed = SignedReport {
        document: text.to_string(),
        record_sha256: hex::encode(Sha256::digest(&record_bytes)),
    };
    let reporter = record.reporter.clone();
    Ok(Document {
        report: record.validate(signed)?,
        reporter,
        record: record_bytes,
        signature,
    })
}

/// One JSON object with no repeated key, as `T`. A derived struct would also
/// read an array of its fields.
pub(super) fn object<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Option<T> {
    let v: Value = serde_json::from_slice(bytes).ok()?;
    if !v.is_object() || !has_unique_keys(bytes) {
        return None;
    }
    serde_json::from_slice(bytes).ok()
}

fn check_policy(policy: &[u8], report_id: &str) -> Result<(), InvalidReport> {
    let v: Value = object(policy).ok_or(InvalidReport("the policy is malformed"))?;
    if !v["uuid"]
        .as_str()
        .is_some_and(|u| u.eq_ignore_ascii_case(report_id))
    {
        return Err(InvalidReport("the policy uuid is not the report id"));
    }
    let attributes = v["body"]["dataAttributes"].as_array().map(Vec::as_slice);
    let only_moderators = matches!(attributes, Some([a]) if a["attribute"] == MODERATION_ATTRIBUTE);
    let no_dissem = match &v["body"]["dissem"] {
        Value::Null => true,
        Value::Array(a) => a.is_empty(),
        _ => false,
    };
    if !only_moderators || !no_dissem {
        return Err(InvalidReport(
            "the note must be sealed to the moderators alone",
        ));
    }
    Ok(())
}

impl Record {
    fn validate(self, signed: SignedReport) -> Result<ValidReport, InvalidReport> {
        // Only the lowercase canonical form of either uuid.
        let id = Uuid::parse_str(&self.id)
            .ok()
            .filter(|_| strict_uuid(&self.id).is_some())
            .ok_or(InvalidReport("id must be a lowercase UUID"))?;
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
        if self.timestamp.contains('.') {
            return Err(InvalidReport("timestamp must be in whole seconds"));
        }
        let client_timestamp = DateTime::parse_from_rfc3339(&self.timestamp)
            .map_err(|_| InvalidReport("timestamp must be RFC 3339"))?
            .with_timezone(&Utc);
        if self
            .payload_hash
            .as_deref()
            .is_some_and(|h| !is_payload_hash(h))
        {
            return Err(InvalidReport("invalid payloadHash"));
        }
        if self.payload_size.is_some() && self.payload_hash.is_none() {
            return Err(InvalidReport("payloadSize requires payloadHash"));
        }
        if self
            .policy_id
            .as_deref()
            .is_some_and(|p| strict_uuid(p).is_none())
        {
            return Err(InvalidReport("invalid policyId"));
        }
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
        Ok(ValidReport {
            id,
            reasons,
            blocked_on_device: self.block_user,
            client_timestamp,
            content_id: identifier(self.content_id, "invalid contentId")?,
            payload_hash: self.payload_hash,
            creator_subject: identifier(self.creator, "invalid creator")?,
            app_version,
            policy_id: self.policy_id,
            kind: self.kind,
            payload_size: self.payload_size,
            signed,
        })
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::super::passkey::test_support::{encode, sign};
    use super::*;
    use serde_json::json;

    pub const KAS: &str = "https://platform.arkavo.net";

    /// The record of a valid report by `sub`; `seal` fills `sealed` in.
    pub fn record(sub: &str, id: &str) -> Value {
        json!({
            "schema": RECORD_SCHEMA,
            "id": id,
            "reporter": sub,
            "timestamp": "2026-12-23T12:00:00Z",
            "kind": "recording",
            "reasons": ["harassment"],
            "blockUser": true,
            "creator": "creator-a",
            "contentId": "content-1",
            "payloadHash": "4f".repeat(32),
            "payloadSize": 1024,
        })
    }

    pub fn policy(id: &str) -> Value {
        json!({"uuid": id, "body": {
            "dataAttributes": [{"attribute": MODERATION_ATTRIBUTE}], "dissem": []}})
    }

    /// The document for `record`, signed by `sub`'s passkey.
    pub fn seal(sub: &str, mut record: Value, policy: &Value) -> Value {
        let ciphertext = b"sealed note bytes";
        let policy = policy.to_string();
        record["sealed"] = json!({
            "ciphertextHash": hex::encode(Sha256::digest(ciphertext)),
            "policyHash": hex::encode(Sha256::digest(policy.as_bytes())),
        });
        let value = record.to_string();
        json!({
            "tdf": "json",
            "version": "1.0.0",
            "manifest": {
                "encryptionInformation": {
                    "type": "split",
                    "keyAccess": [{
                        "type": "mlkem-wrapped", "protocol": "kas", "url": KAS, "kid": "m1",
                        "wrappedKey": "AA==", "policyBinding": {"alg": "HS256", "hash": "AA=="},
                    }],
                    "method": {"algorithm": "AES-256-GCM", "iv": "", "isStreamable": true},
                    "policy": STANDARD.encode(&policy),
                },
                "assertions": [{
                    "id": "report", "type": "other", "scope": "tdo",
                    "appliesToState": "unencrypted",
                    "statement": {"format": "string", "schema": STATEMENT_SCHEMA, "value": value},
                    "binding": {
                        "method": BINDING_METHOD,
                        "signature": encode(&sign(sub, value.as_bytes())),
                    },
                }],
            },
            "payload": {
                "type": "inline", "protocol": "base64", "mimeType": NOTE_MIME_TYPE,
                "isEncrypted": true, "value": STANDARD.encode(ciphertext),
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::*;
    use super::*;
    use serde_json::json;

    const ID: &str = "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d";

    fn parsed(doc: &Value) -> Result<Document, String> {
        parse(doc.to_string().as_bytes(), &[KAS.to_string()]).map_err(|e| e.0.to_string())
    }

    fn with_record(edit: impl FnOnce(&mut Value)) -> Result<Document, String> {
        let mut r = record("u1", ID);
        edit(&mut r);
        parsed(&seal("u1", r, &policy(ID)))
    }

    #[test]
    fn a_document_gives_its_report_and_the_signed_bytes() {
        let doc = seal("u1", record("u1", ID), &policy(&ID.to_uppercase()));
        let d = parsed(&doc).unwrap();
        assert_eq!(d.reporter, "u1");
        let value = &doc["manifest"]["assertions"][0]["statement"]["value"];
        assert_eq!(d.record, value.as_str().unwrap().as_bytes());
        assert_eq!(d.report.kind, TargetKind::Recording);
        assert_eq!(d.report.payload_size, Some(1024));
        assert_eq!(d.report.signed.document, doc.to_string());
    }

    #[test]
    fn a_hash_needs_no_content_id_and_a_creator_report_needs_neither() {
        with_record(|r| {
            r.as_object_mut().unwrap().remove("contentId");
        })
        .unwrap();
        with_record(|r| {
            r["kind"] = json!("creator");
            for k in ["contentId", "payloadHash", "payloadSize"] {
                r.as_object_mut().unwrap().remove(k);
            }
        })
        .unwrap();
    }

    #[test]
    fn the_record_is_strict() {
        for (k, v) in [
            ("schema", json!("arkavo.catalog-pointer/2")),
            ("id", json!(ID.to_uppercase())),
            ("timestamp", json!("2026-12-23T12:00:00.5Z")),
            ("kind", json!("other")),
            ("reasons", json!([])),
            ("payloadHash", json!("4F".repeat(32))),
            ("payloadHash", json!(null)),
            ("policyId", json!(ID.to_uppercase())),
            ("note", json!("in the clear")),
            ("attributes", json!([])),
            ("blockedPublicID", json!("creator-a")),
        ] {
            assert!(with_record(|r| r[k] = v.clone()).is_err(), "{k}: {v}");
        }
        assert!(
            with_record(|r| {
                r.as_object_mut().unwrap().remove("payloadHash");
            })
            .is_err(),
            "a size without a hash"
        );
        let mut doc = seal("u1", record("u1", ID), &policy(ID));
        let value = &mut doc["manifest"]["assertions"][0]["statement"]["value"];
        *value = json!(value.as_str().unwrap().replacen('{', "{\"id\":\"x\",", 1));
        assert!(parsed(&doc).is_err(), "a repeated key");
    }

    #[test]
    fn the_note_is_sealed_to_moderators_at_the_platform() {
        let good = seal("u1", record("u1", ID), &policy(ID));
        for (pointer, v) in [
            (
                "/manifest/encryptionInformation/keyAccess/0/type",
                json!("wrapped"),
            ),
            (
                "/manifest/encryptionInformation/keyAccess/0/url",
                json!("https://evil.example"),
            ),
            ("/manifest/encryptionInformation/keyAccess/0/kid", json!("")),
            ("/manifest/encryptionInformation/keyAccess", json!([])),
            ("/payload/value", json!("AAAA")),
            ("/payload/isEncrypted", json!(false)),
            ("/payload/mimeType", json!("text/plain")),
            ("/manifest/assertions/0/binding/method", json!("jws")),
            ("/manifest/assertions/0/binding/signature", json!("e30")),
            ("/manifest/assertions", json!([])),
            ("/tdf", json!("zip")),
        ] {
            let mut doc = good.clone();
            *doc.pointer_mut(pointer).unwrap() = v;
            assert!(parsed(&doc).is_err(), "{pointer}");
        }
        let other = "11111111-2222-4333-8444-555555555555";
        let mut two = policy(ID);
        two["body"]["dataAttributes"] = json!([{"attribute": MODERATION_ATTRIBUTE}, {"attribute": "https://x.y/attr/a/value/b"}]);
        let mut shared = policy(ID);
        shared["body"]["dissem"] = json!(["someone"]);
        for p in [policy(other), two, shared] {
            assert!(parsed(&seal("u1", record("u1", ID), &p)).is_err(), "{p}");
        }
    }
}
