//! The assessment record (`arkavo.creator.assessment-record/1`): Creator's
//! on-device assessment of one recording, bound to the TDF policy by
//! `policyUuid` and `policyDigest`. Field types follow Creator's
//! `AssessmentRecord.swift` (arkavo-org/Creator `ea28ae39`), with two
//! deliberate differences agreed for the intake: no `nonce` (the attestation
//! is an identity-minted token, not an App Attest challenge), and
//! `creatorPolicy` is the audience's attribute value FQNs. See
//! `docs/assessment-records.md`.
//!
//! The record arrives as its exact canonical bytes. They are parsed, checked
//! field by field, re-serialized and compared byte for byte: anything that is
//! not already canonical is refused, so one record has exactly one encoding and
//! one digest.

use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

pub const SCHEMA: &str = "arkavo.creator.assessment-record/1";
/// Domain separation for the record digest the attestation token carries.
pub const DIGEST_DOMAIN: &str = "arkavo.assessment-record.v1";

/// The record's keys, exactly; no more, no fewer.
pub const KEYS: [&str; 13] = [
    "assessmentId",
    "categories",
    "configDigest",
    "coverage",
    "createdAt",
    "creatorPolicy",
    "declinedUncertain",
    "keyId",
    "policyDigest",
    "policyUuid",
    "schema",
    "sub",
    "supersedes",
];

/// Category names, in Creator's write order (`ModerationCategory`).
pub const CATEGORY_NAMES: [&str; 2] = ["nudity", "violence"];
/// How a category entered the outcome (Creator `OutcomeBasis`).
pub const BASES: [&str; 4] = ["machine", "declared", "both", "uncertain-confirmed"];
/// The only coverage Creator exports: an incomplete assessment has no record.
pub const COVERAGE_COMPLETE: &str = "complete";

const MAX_TEXT_BYTES: usize = 256;
const MAX_FQN_BYTES: usize = 512;
const MAX_AUDIENCE_FQNS: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecordError {
    /// 400 `invalid_request`: not JSON, wrong key set, a field of the wrong
    /// type or shape, or bytes that are not canonical.
    Invalid(&'static str),
    /// 400 `schema_unsupported`: a `schema` other than `/1`.
    SchemaUnsupported,
    /// 400 `categories_invalid`: an unknown or repeated category or basis.
    CategoriesInvalid(&'static str),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Category {
    pub basis: String,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub assessment_id: String,
    pub categories: Vec<Category>,
    pub config_digest: String,
    pub coverage: String,
    /// UTC seconds.
    pub created_at: i64,
    /// Attribute value FQNs the recording is published under (its audience).
    pub creator_policy: Vec<String>,
    pub declined_uncertain: Vec<String>,
    pub key_id: String,
    pub policy_digest: String,
    pub policy_uuid: String,
    pub sub: String,
    pub supersedes: Option<String>,
}

impl Record {
    /// The FQNs the publish decision is asked about: the recording's audience.
    /// The one place that reads `creatorPolicy` as an audience, so a change to
    /// that field's meaning changes one function.
    pub fn audience_fqns(&self) -> &[String] {
        &self.creator_policy
    }

    /// `categories` as stored: `[{"basis","name"}]`, sorted by name.
    pub fn categories_json(&self) -> Value {
        Value::Array(
            self.categories
                .iter()
                .map(|c| serde_json::json!({"basis": c.basis, "name": c.name}))
                .collect(),
        )
    }
}

/// SHA-256 of the UTF-8 domain, a 0x00 byte, then the canonical bytes: the
/// value the attestation token's `record_digest` must equal (Creator's
/// `clientDataHash`).
pub fn record_digest(canonical: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(DIGEST_DOMAIN.as_bytes());
    h.update([0u8]);
    h.update(canonical);
    h.finalize().into()
}

/// Parses and checks a record's canonical bytes. Order: JSON object with no
/// repeated key, `schema`, the key set, each field, then the canonical form.
pub fn parse(bytes: &[u8]) -> Result<Record, RecordError> {
    if !crate::modules::license::strict_json::has_unique_keys(bytes) {
        return Err(RecordError::Invalid("record is not JSON or repeats a key"));
    }
    let value: Value =
        serde_json::from_slice(bytes).map_err(|_| RecordError::Invalid("record is not JSON"))?;
    let Value::Object(map) = &value else {
        return Err(RecordError::Invalid("record is not a JSON object"));
    };
    match map.get("schema") {
        Some(Value::String(s)) if s == SCHEMA => {}
        Some(Value::String(_)) => return Err(RecordError::SchemaUnsupported),
        _ => return Err(RecordError::Invalid("record has no schema")),
    }
    if map.len() != KEYS.len() || KEYS.iter().any(|k| !map.contains_key(*k)) {
        return Err(RecordError::Invalid("record key set is not the schema's"));
    }
    if !strings_are_plain(&value) {
        return Err(RecordError::Invalid("record text is not canonical"));
    }

    let assessment_id = lower_uuid(map, "assessmentId")?;
    let policy_uuid = lower_uuid(map, "policyUuid")?;
    let supersedes = match &map["supersedes"] {
        Value::Null => None,
        Value::String(s) if is_lower_uuid(s) => Some(s.clone()),
        _ => {
            return Err(RecordError::Invalid(
                "supersedes is not null or a lowercase uuid",
            ));
        }
    };
    if supersedes.as_deref() == Some(assessment_id.as_str()) {
        return Err(RecordError::Invalid("a record cannot supersede itself"));
    }
    let config_digest = sha256_b64url(map, "configDigest")?;
    let policy_digest = sha256_b64url(map, "policyDigest")?;
    let created_at = match &map["createdAt"] {
        Value::Number(n) => n
            .as_i64()
            .filter(|t| *t > 0)
            .ok_or(RecordError::Invalid("createdAt is not a positive integer"))?,
        _ => return Err(RecordError::Invalid("createdAt is not an integer")),
    };
    let coverage = match &map["coverage"] {
        Value::String(s) if s == COVERAGE_COMPLETE => s.clone(),
        _ => return Err(RecordError::Invalid("coverage is not complete")),
    };
    let key_id = text(map, "keyId")?;
    let sub = text(map, "sub")?;
    let creator_policy = audience(&map["creatorPolicy"])?;
    let categories = categories(&map["categories"])?;
    let declined_uncertain = declined(&map["declinedUncertain"], &categories)?;

    // Strings carry nothing that needs escaping and numbers are integers, so
    // this is Creator's `JSONSerialization` with `.sortedKeys` and
    // `.withoutEscapingSlashes`. Keys are sorted here, explicitly: serde_json's
    // own map order depends on its `preserve_order` feature, which feature
    // unification turns on in production builds (via c2pa).
    let mut canonical = Vec::with_capacity(bytes.len());
    write_canonical(&value, &mut canonical);
    if canonical != bytes {
        return Err(RecordError::Invalid("record bytes are not canonical"));
    }

    Ok(Record {
        assessment_id,
        categories,
        config_digest,
        coverage,
        created_at,
        creator_policy,
        declined_uncertain,
        key_id,
        policy_digest,
        policy_uuid,
        sub,
        supersedes,
    })
}

/// Compact JSON with object keys in sorted (byte) order at every level. Only
/// for values that passed `strings_are_plain`: strings are written as they
/// are, between quotes.
pub fn write_canonical(v: &Value, out: &mut Vec<u8>) {
    match v {
        Value::Null => out.extend_from_slice(b"null"),
        Value::Bool(b) => out.extend_from_slice(if *b { b"true" } else { b"false" }),
        Value::Number(n) => out.extend_from_slice(n.to_string().as_bytes()),
        Value::String(s) => {
            out.push(b'"');
            out.extend_from_slice(s.as_bytes());
            out.push(b'"');
        }
        Value::Array(a) => {
            out.push(b'[');
            for (i, item) in a.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                write_canonical(item, out);
            }
            out.push(b']');
        }
        Value::Object(m) => {
            let mut entries: Vec<(&String, &Value)> = m.iter().collect();
            entries.sort_by(|a, b| a.0.cmp(b.0));
            out.push(b'{');
            for (i, (k, val)) in entries.into_iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                out.push(b'"');
                out.extend_from_slice(k.as_bytes());
                out.extend_from_slice(br#"":"#);
                write_canonical(val, out);
            }
            out.push(b'}');
        }
    }
}

/// Every string, at any depth, is free of control characters, quotes and
/// backslashes, so its canonical form is its raw text. Numbers are integers.
fn strings_are_plain(v: &Value) -> bool {
    let plain = |s: &str| !s.chars().any(|c| c < ' ' || c == '"' || c == '\\');
    match v {
        Value::String(s) => plain(s),
        Value::Number(n) => n.is_i64() || n.is_u64(),
        Value::Array(a) => a.iter().all(strings_are_plain),
        Value::Object(m) => m.iter().all(|(k, v)| plain(k) && strings_are_plain(v)),
        Value::Null | Value::Bool(_) => true,
    }
}

pub fn is_lower_uuid(s: &str) -> bool {
    s.len() == 36 && uuid::Uuid::parse_str(s).is_ok_and(|u| u.hyphenated().to_string() == s)
}

fn lower_uuid(map: &Map<String, Value>, key: &'static str) -> Result<String, RecordError> {
    match &map[key] {
        Value::String(s) if is_lower_uuid(s) => Ok(s.clone()),
        _ => Err(RecordError::Invalid(match key {
            "assessmentId" => "assessmentId is not a lowercase uuid",
            _ => "policyUuid is not a lowercase uuid",
        })),
    }
}

/// base64url, no padding, of 32 bytes.
pub fn is_sha256_b64url(s: &str) -> bool {
    use base64::Engine;
    s.len() == 43
        && base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(s)
            .is_ok_and(|b| b.len() == 32)
}

fn sha256_b64url(map: &Map<String, Value>, key: &'static str) -> Result<String, RecordError> {
    match &map[key] {
        Value::String(s) if is_sha256_b64url(s) => Ok(s.clone()),
        _ => Err(RecordError::Invalid(match key {
            "configDigest" => "configDigest is not a base64url sha-256",
            _ => "policyDigest is not a base64url sha-256",
        })),
    }
}

fn text(map: &Map<String, Value>, key: &'static str) -> Result<String, RecordError> {
    match &map[key] {
        Value::String(s) if !s.is_empty() && s.len() <= MAX_TEXT_BYTES => Ok(s.clone()),
        _ => Err(RecordError::Invalid(match key {
            "keyId" => "keyId is not a short non-empty string",
            _ => "sub is not a short non-empty string",
        })),
    }
}

/// `https://<host>/attr/<name>/value/<value>`, each part non-empty.
pub fn is_attribute_value_fqn(s: &str) -> bool {
    let Some(rest) = s.strip_prefix("https://") else {
        return false;
    };
    let Some((host, rest)) = rest.split_once("/attr/") else {
        return false;
    };
    let Some((name, value)) = rest.split_once("/value/") else {
        return false;
    };
    [host, name, value]
        .iter()
        .all(|p| !p.is_empty() && !p.contains('/') && !p.chars().any(char::is_whitespace))
}

fn audience(v: &Value) -> Result<Vec<String>, RecordError> {
    let Value::Array(items) = v else {
        return Err(RecordError::Invalid("creatorPolicy is not an array"));
    };
    if items.is_empty() || items.len() > MAX_AUDIENCE_FQNS {
        return Err(RecordError::Invalid(
            "creatorPolicy must name 1 to 32 attribute values",
        ));
    }
    let mut out: Vec<String> = Vec::with_capacity(items.len());
    for item in items {
        match item {
            Value::String(s) if s.len() <= MAX_FQN_BYTES && is_attribute_value_fqn(s) => {
                if out.contains(s) {
                    return Err(RecordError::Invalid("creatorPolicy repeats a value"));
                }
                out.push(s.clone());
            }
            _ => {
                return Err(RecordError::Invalid(
                    "creatorPolicy entry is not an attribute value FQN",
                ));
            }
        }
    }
    Ok(out)
}

fn categories(v: &Value) -> Result<Vec<Category>, RecordError> {
    let Value::Array(items) = v else {
        return Err(RecordError::Invalid("categories is not an array"));
    };
    let mut out: Vec<Category> = Vec::with_capacity(items.len());
    for item in items {
        let Value::Object(entry) = item else {
            return Err(RecordError::Invalid("category entry is not an object"));
        };
        let (Some(Value::String(basis)), Some(Value::String(name)), 2) =
            (entry.get("basis"), entry.get("name"), entry.len())
        else {
            return Err(RecordError::Invalid(
                "category entry is not exactly {basis, name}",
            ));
        };
        if !CATEGORY_NAMES.contains(&name.as_str()) {
            return Err(RecordError::CategoriesInvalid("unknown category"));
        }
        if !BASES.contains(&basis.as_str()) {
            return Err(RecordError::CategoriesInvalid("unknown category basis"));
        }
        if out.iter().any(|c| c.name == *name) {
            return Err(RecordError::CategoriesInvalid("repeated category"));
        }
        out.push(Category {
            basis: basis.clone(),
            name: name.clone(),
        });
    }
    if !out.windows(2).all(|w| w[0].name < w[1].name) {
        return Err(RecordError::Invalid("categories are not sorted by name"));
    }
    Ok(out)
}

fn declined(v: &Value, outcome: &[Category]) -> Result<Vec<String>, RecordError> {
    let Value::Array(items) = v else {
        return Err(RecordError::Invalid("declinedUncertain is not an array"));
    };
    let mut out: Vec<String> = Vec::with_capacity(items.len());
    for item in items {
        let Value::String(name) = item else {
            return Err(RecordError::Invalid(
                "declinedUncertain entry is not a string",
            ));
        };
        if !CATEGORY_NAMES.contains(&name.as_str()) {
            return Err(RecordError::CategoriesInvalid("unknown declined category"));
        }
        if out.contains(name) {
            return Err(RecordError::CategoriesInvalid("repeated declined category"));
        }
        // Declined means answered No: it is not in the outcome.
        if outcome.iter().any(|c| c.name == *name) {
            return Err(RecordError::CategoriesInvalid(
                "a declined category is also in the outcome",
            ));
        }
        out.push(name.clone());
    }
    if !out.windows(2).all(|w| w[0] < w[1]) {
        return Err(RecordError::Invalid("declinedUncertain is not sorted"));
    }
    Ok(out)
}

#[cfg(test)]
pub mod test_support {
    use serde_json::{Value, json};

    pub const POLICY_UUID: &str = "3f1c9e2a-7b4d-4e8f-9a21-5c6d7e8f9a0b";
    pub const ASSESSMENT_ID: &str = "7d4c1f0e-2b6a-4c55-9a3e-0f1b2c3d4e5f";
    pub const SUB: &str = "0715eaff-3d61-49e0-b553-c0cda78410b0";
    pub const KEY_ID: &str = "b64-app-attest-key-id";
    /// base64url SHA-256 of "config" and of "".
    pub const CONFIG_DIGEST: &str = "t5YG-zr-pb0WCe1AtiIULxyYElq8_omnamYbDo40ORA";
    pub const POLICY_DIGEST: &str = "47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU";
    pub const AUDIENCE: &str =
        "https://arkavo.net/attr/creator/value/0715eaff-3d61-49e0-b553-c0cda78410b0";

    /// The record as a JSON value; `canonical` gives its bytes.
    pub fn record_value() -> Value {
        json!({
            "assessmentId": ASSESSMENT_ID,
            "categories": [{"basis": "machine", "name": "nudity"}],
            "configDigest": CONFIG_DIGEST,
            "coverage": "complete",
            "createdAt": 1_792_713_600,
            "creatorPolicy": [AUDIENCE],
            "declinedUncertain": ["violence"],
            "keyId": KEY_ID,
            "policyDigest": POLICY_DIGEST,
            "policyUuid": POLICY_UUID,
            "schema": super::SCHEMA,
            "sub": SUB,
            "supersedes": null,
        })
    }

    /// Canonical bytes of a test value (sorted keys whatever the map order).
    pub fn canonical(v: &Value) -> Vec<u8> {
        let mut out = Vec::new();
        super::write_canonical(v, &mut out);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::*;
    use super::*;
    use serde_json::json;

    fn bytes_with(f: impl FnOnce(&mut Map<String, Value>)) -> Vec<u8> {
        let mut v = record_value();
        f(v.as_object_mut().unwrap());
        canonical(&v)
    }

    /// Creator's fixture (`AssessmentRecordTests.testCanonicalBytesMatchFixture`)
    /// without `nonce` and with an audience `creatorPolicy`, as literal text.
    #[test]
    fn creator_fixture_bytes_parse() {
        let text = format!(
            concat!(
                r#"{{"assessmentId":"7d4c1f0e-2b6a-4c55-9a3e-0f1b2c3d4e5f","#,
                r#""categories":[{{"basis":"machine","name":"nudity"}}],"#,
                r#""configDigest":"{cd}","coverage":"complete","createdAt":1792713600,"#,
                r#""creatorPolicy":["{aud}"],"declinedUncertain":["violence"],"#,
                r#""keyId":"b64-app-attest-key-id","policyDigest":"{pd}","#,
                r#""policyUuid":"3f1c9e2a-7b4d-4e8f-9a21-5c6d7e8f9a0b","#,
                r#""schema":"arkavo.creator.assessment-record/1","#,
                r#""sub":"0715eaff-3d61-49e0-b553-c0cda78410b0","supersedes":null}}"#
            ),
            cd = CONFIG_DIGEST,
            pd = POLICY_DIGEST,
            aud = AUDIENCE
        );
        // Unescaped slashes, as Creator writes them.
        assert!(text.contains("https://arkavo.net/attr/"));
        assert_eq!(text.as_bytes(), canonical(&record_value()).as_slice());
        let r = parse(text.as_bytes()).unwrap();
        assert_eq!(r.policy_uuid, POLICY_UUID);
        assert_eq!(r.assessment_id, ASSESSMENT_ID);
        assert_eq!(r.audience_fqns(), [AUDIENCE.to_string()]);
        assert_eq!(r.created_at, 1_792_713_600);
        assert_eq!(r.declined_uncertain, vec!["violence".to_string()]);
        assert_eq!(r.supersedes, None);
        assert_eq!(
            r.categories_json(),
            json!([{"basis": "machine", "name": "nudity"}])
        );
    }

    #[test]
    fn digest_is_domain_separated() {
        let b = canonical(&record_value());
        let mut input = b"arkavo.assessment-record.v1".to_vec();
        input.push(0);
        input.extend_from_slice(&b);
        let want: [u8; 32] = Sha256::digest(&input).into();
        assert_eq!(record_digest(&b), want);
        let plain: [u8; 32] = Sha256::digest(&b).into();
        assert_ne!(record_digest(&b), plain);
    }

    #[test]
    fn non_canonical_bytes_are_refused() {
        let good = String::from_utf8(canonical(&record_value())).unwrap();
        let cases = [
            // whitespace
            good.replacen(",", ", ", 1),
            format!("{good}\n"),
            // key order
            good.replacen(
                r#""assessmentId":"7d4c1f0e-2b6a-4c55-9a3e-0f1b2c3d4e5f","#,
                "",
                1,
            )
            .replacen(
                r#""supersedes":null}"#,
                r#""supersedes":null,"assessmentId":"7d4c1f0e-2b6a-4c55-9a3e-0f1b2c3d4e5f"}"#,
                1,
            ),
            // escaped slashes and escaped letters
            good.replace("https://", r"https:\/\/"),
            good.replacen("nudity", r"\u006eudity", 1),
            // a float or exponent for an integer
            good.replace("1792713600", "1792713600.0"),
            good.replace("1792713600", "1.7927136e9"),
        ];
        for c in cases {
            let got = parse(c.as_bytes());
            assert!(
                matches!(got, Err(RecordError::Invalid(_))),
                "{c:?} -> {got:?}"
            );
        }
        // Inner object keys are sorted too.
        let swapped = good.replace(
            r#"{"basis":"machine","name":"nudity"}"#,
            r#"{"name":"nudity","basis":"machine"}"#,
        );
        assert!(matches!(
            parse(swapped.as_bytes()),
            Err(RecordError::Invalid(_))
        ));
    }

    /// Refusing unsorted keys must not depend on serde_json's map order
    /// (`preserve_order` is on in production builds).
    #[test]
    fn writer_sorts_keys_whatever_the_input_order() {
        let v: Value = serde_json::from_str(r#"{"b":1,"a":{"d":null,"c":[true,"x/y"]}}"#).unwrap();
        let mut out = Vec::new();
        write_canonical(&v, &mut out);
        assert_eq!(out, br#"{"a":{"c":[true,"x/y"],"d":null},"b":1}"#);
    }

    #[test]
    fn repeated_keys_and_non_objects_are_refused() {
        let good = String::from_utf8(canonical(&record_value())).unwrap();
        let repeated = good.replacen(r#""sub":"#, r#""sub":"x","sub":"#, 1);
        for c in [repeated.as_str(), "[]", "null", "not json", ""] {
            assert!(
                matches!(parse(c.as_bytes()), Err(RecordError::Invalid(_))),
                "{c}"
            );
        }
    }

    #[test]
    fn schema_is_checked_before_the_key_set() {
        let b = bytes_with(|m| {
            m.insert("schema".into(), json!("arkavo.creator.assessment-record/2"));
            m.insert("nonce".into(), json!("n"));
        });
        assert_eq!(parse(&b), Err(RecordError::SchemaUnsupported));
        let b = bytes_with(|m| {
            m.remove("schema");
        });
        assert!(matches!(parse(&b), Err(RecordError::Invalid(_))));
    }

    #[test]
    fn the_key_set_is_exact() {
        // Creator's current record carries `nonce`: refused until it drops it.
        let extra = bytes_with(|m| {
            m.insert("nonce".into(), json!("server-issued, single use"));
        });
        assert!(matches!(parse(&extra), Err(RecordError::Invalid(_))));
        for k in KEYS.iter().filter(|k| **k != "schema") {
            let missing = bytes_with(|m| {
                m.remove(*k);
            });
            assert!(
                matches!(parse(&missing), Err(RecordError::Invalid(_))),
                "{k}"
            );
        }
    }

    #[test]
    fn field_shapes_are_checked() {
        let cases: Vec<(&str, Value)> = vec![
            (
                "assessmentId",
                json!("7D4C1F0E-2B6A-4C55-9A3E-0F1B2C3D4E5F"),
            ),
            ("assessmentId", json!("7d4c1f0e2b6a4c559a3e0f1b2c3d4e5f")),
            ("policyUuid", json!("not-a-uuid")),
            ("policyUuid", json!(null)),
            ("supersedes", json!("")),
            ("supersedes", json!(ASSESSMENT_ID)),
            ("configDigest", json!("b64url-sha256")),
            ("configDigest", json!(format!("{CONFIG_DIGEST}="))),
            ("policyDigest", json!(42)),
            ("createdAt", json!("2026-12-06T00:00:00Z")),
            ("createdAt", json!(0)),
            ("createdAt", json!(-5)),
            ("coverage", json!("partial")),
            ("coverage", json!({"intervals": 3})),
            ("keyId", json!("")),
            ("keyId", json!("k".repeat(257))),
            ("sub", json!(7)),
            ("sub", json!("a\u{7}b")),
            ("creatorPolicy", json!([])),
            ("creatorPolicy", json!(1)),
            ("creatorPolicy", json!(["https://arkavo.net/attr/creator"])),
            ("creatorPolicy", json!(["http://arkavo.net/attr/a/value/b"])),
            ("creatorPolicy", json!([AUDIENCE, AUDIENCE])),
            ("categories", json!("nudity")),
            ("categories", json!(["nudity"])),
            ("categories", json!([{"name": "nudity"}])),
            (
                "categories",
                json!([{"basis": "machine", "name": "nudity", "score": 1}]),
            ),
            (
                "categories",
                json!([{"basis": "machine", "name": "violence"},
                       {"basis": "machine", "name": "nudity"}]),
            ),
            ("declinedUncertain", json!("violence")),
        ];
        for (k, v) in cases {
            let b = bytes_with(|m| {
                m.insert(k.into(), v.clone());
            });
            assert!(
                matches!(parse(&b), Err(RecordError::Invalid(_))),
                "{k} = {v}"
            );
        }
    }

    #[test]
    fn categories_are_checked() {
        let cases: Vec<(&str, Value)> = vec![
            ("categories", json!([{"basis": "machine", "name": "gore"}])),
            ("categories", json!([{"basis": "model", "name": "nudity"}])),
            (
                "categories",
                json!([{"basis": "machine", "name": "nudity"},
                       {"basis": "declared", "name": "nudity"}]),
            ),
            ("declinedUncertain", json!(["hate"])),
            ("declinedUncertain", json!(["violence", "violence"])),
            ("declinedUncertain", json!(["nudity"])),
        ];
        for (k, v) in cases {
            let b = bytes_with(|m| {
                m.insert(k.into(), v.clone());
            });
            assert!(
                matches!(parse(&b), Err(RecordError::CategoriesInvalid(_))),
                "{k} = {v}"
            );
        }
    }

    #[test]
    fn clean_and_full_outcomes_parse() {
        // A clean recording: no categories.
        let clean = bytes_with(|m| {
            m.insert("categories".into(), json!([]));
            m.insert("declinedUncertain".into(), json!([]));
        });
        assert!(parse(&clean).unwrap().categories.is_empty());
        let unsorted = bytes_with(|m| {
            m.insert("categories".into(), json!([]));
            m.insert("declinedUncertain".into(), json!(["violence", "nudity"]));
        });
        assert!(matches!(parse(&unsorted), Err(RecordError::Invalid(_))));
        let both = bytes_with(|m| {
            m.insert(
                "categories".into(),
                json!([{"basis": "declared", "name": "nudity"},
                       {"basis": "uncertain-confirmed", "name": "violence"}]),
            );
            m.insert("declinedUncertain".into(), json!([]));
            m.insert(
                "supersedes".into(),
                json!("aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"),
            );
            m.insert(
                "creatorPolicy".into(),
                json!([
                    AUDIENCE,
                    "https://patreon.arkavo.com/attr/campaign/value/123"
                ]),
            );
        });
        let r = parse(&both).unwrap();
        assert_eq!(r.categories.len(), 2);
        assert_eq!(
            r.supersedes.as_deref(),
            Some("aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee")
        );
        assert_eq!(r.audience_fqns().len(), 2);
    }
}
