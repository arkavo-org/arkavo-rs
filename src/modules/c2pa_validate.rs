//! `/c2pa/v1/validate` additions agreed with ArkavoKit 0.27.0 (arkavo-rs#185):
//! request options, collection-hash bindings, the signer, the parent ingredient,
//! timestamp trust and crJSON output. Everything here is additive: a request
//! without the new fields gets the same response as before.

use c2pa::Reader;
use c2pa::assertions::{Actions, c2pa_action};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Largest anchor bundle a request may send, per option.
const MAX_REQUEST_ANCHORS: usize = 256 * 1024;

pub(crate) const DATA_HASH_MATCH: &str = "assertion.dataHash.match";
pub(crate) const DATA_HASH_MISMATCH: &str = "assertion.dataHash.mismatch";
const COLLECTION_HASH_MATCH: &str = "assertion.collectionHash.match";
const COLLECTION_HASH_MISMATCH: &str = "assertion.collectionHash.mismatch";
const COLLECTION_HASH_INCORRECT_FILE_COUNT: &str = "assertion.collectionHash.incorrectFileCount";
const COLLECTION_HASH_INVALID_URI: &str = "assertion.collectionHash.invalidURI";
const COLLECTION_HASH_LABEL: &str = "c2pa.hash.collection.data";
const DATA_HASH_LABEL: &str = "c2pa.hash.data";
const TIMESTAMP_TRUSTED: &str = "timeStamp.trusted";

/// One entry of a collection-hash request: a member of the package and its hash.
#[derive(Debug, Clone, Deserialize)]
pub struct CollectionHashEntry {
    pub uri: String,
    /// Hex
    pub hash: String,
    /// Absent means sha256
    #[serde(default)]
    pub alg: Option<String>,
}

/// The signer of the claim signature, from its end-entity certificate.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct SignerInfo {
    /// RFC 4514 distinguished name
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    /// RFC 4514 distinguished name
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    /// Hex, colon-separated
    #[serde(skip_serializing_if = "Option::is_none")]
    pub serial: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub not_before: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub not_after: Option<String>,
}

/// The active manifest's parentOf ingredient and its own validation.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct ParentIngredient {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// "valid", "invalid" or "unknown"
    pub validation_status: String,
    /// C2PA failure codes, when "invalid"
    #[serde(skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    /// IPTC term name from the parent's c2pa.created action
    #[serde(skip_serializing_if = "Option::is_none")]
    pub digital_source_type: Option<String>,
}

/// The request options arks applied; an option it can't apply is a 400 instead.
#[derive(Debug, Clone, Default, Serialize, PartialEq)]
pub struct AppliedOptions {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trust_anchors: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tsa_trust_anchors: Option<bool>,
}

impl AppliedOptions {
    pub fn is_empty(&self) -> bool {
        self.trust_anchors.is_none() && self.tsa_trust_anchors.is_none()
    }
}

/// A collection request's members: (uri, hash bytes, alg).
pub type CollectionEntries = Vec<(String, Vec<u8>, String)>;

/// What the request binds the manifest to.
#[derive(Debug, Clone)]
pub enum Binding {
    /// arks' own content hash, optionally with where the manifest box sits
    Content {
        hash: String,
        exclusion: Option<Vec<super::c2pa_signing::ExclusionRange>>,
    },
    /// A package's c2pa.hash.collection.data
    Collection {
        entries: CollectionEntries,
        zip_central_directory_hash: Option<Vec<u8>>,
    },
}

impl Binding {
    /// The format the Reader parses the manifest as. The server never has the
    /// asset, so the Reader's own binding check runs over an empty stream.
    pub fn reader_format(&self) -> &'static str {
        match self {
            Binding::Content { .. } => "video/mp4",
            Binding::Collection { .. } => "zip",
        }
    }

    /// The binding code the Reader reports only because the stream is empty;
    /// arks replaces it with its own comparison.
    pub fn empty_stream_code(&self) -> &'static str {
        match self {
            Binding::Content { .. } => DATA_HASH_MISMATCH,
            Binding::Collection { .. } => COLLECTION_HASH_MISMATCH,
        }
    }

    fn assertion_label(&self) -> &'static str {
        match self {
            Binding::Content { .. } => DATA_HASH_LABEL,
            Binding::Collection { .. } => COLLECTION_HASH_LABEL,
        }
    }

    fn codes(&self) -> (&'static str, &'static str) {
        match self {
            Binding::Content { .. } => (DATA_HASH_MATCH, DATA_HASH_MISMATCH),
            Binding::Collection { .. } => (COLLECTION_HASH_MATCH, COLLECTION_HASH_MISMATCH),
        }
    }
}

/// A checked request: the binding, the anchors in effect and what was applied.
#[derive(Debug)]
pub struct ValidatePlan {
    pub binding: Binding,
    pub trust_anchors: String,
    pub tsa_trust_anchors: String,
    pub applied: AppliedOptions,
    pub crjson: bool,
}

/// The parts of a validate request this module checks.
pub struct RequestOptions<'a> {
    pub content_hash: Option<&'a str>,
    pub exclusion_ranges: Option<&'a [super::c2pa_signing::ExclusionRange]>,
    pub collection_hashes: Option<&'a [CollectionHashEntry]>,
    pub zip_central_directory_hash: Option<&'a str>,
    pub trust_anchors: Option<&'a str>,
    pub tsa_trust_anchors: Option<&'a str>,
    pub validation_time: bool,
    pub response_format: Option<&'a str>,
}

impl ValidatePlan {
    /// Checks the request; Err is the message of a 400.
    pub fn from_request(
        req: RequestOptions<'_>,
        configured_anchors: &str,
        configured_tsa_anchors: &str,
    ) -> Result<Self, String> {
        // c2pa-rs 0.91 can't validate at a given instant, so this is never applied
        if req.validation_time {
            return Err("validation_time is not supported".into());
        }
        let crjson = match req.response_format {
            None => false,
            Some("crjson") => true,
            Some(other) => return Err(format!("unknown response_format {:?}", other)),
        };

        let binding = match (req.content_hash, req.collection_hashes) {
            (Some(_), Some(_)) => {
                return Err("send content_hash or collection_hashes, not both".into());
            }
            (None, None) => return Err("send one of content_hash or collection_hashes".into()),
            (Some(hash), None) => {
                if req.zip_central_directory_hash.is_some() {
                    return Err("zip_central_directory_hash goes with collection_hashes".into());
                }
                Binding::Content {
                    hash: hash.to_string(),
                    exclusion: req.exclusion_ranges.map(<[_]>::to_vec),
                }
            }
            (None, Some(entries)) => {
                if req.exclusion_ranges.is_some() {
                    return Err("exclusion_ranges goes with content_hash".into());
                }
                Binding::Collection {
                    entries: collection_entries(entries)?,
                    zip_central_directory_hash: req
                        .zip_central_directory_hash
                        .map(|h| {
                            hex::decode(h)
                                .map_err(|_| "zip_central_directory_hash is not hex".to_string())
                        })
                        .transpose()?,
                }
            }
        };

        let mut applied = AppliedOptions::default();
        let trust_anchors = match req.trust_anchors {
            Some(pem) => {
                applied.trust_anchors = Some(true);
                request_anchors(pem, "trust_anchors")?
            }
            None => configured_anchors.to_string(),
        };
        let tsa_trust_anchors = match req.tsa_trust_anchors {
            Some(pem) => {
                applied.tsa_trust_anchors = Some(true);
                request_anchors(pem, "tsa_trust_anchors")?
            }
            None => configured_tsa_anchors.to_string(),
        };

        Ok(Self {
            binding,
            trust_anchors,
            tsa_trust_anchors,
            applied,
            crjson,
        })
    }
}

fn collection_entries(entries: &[CollectionHashEntry]) -> Result<CollectionEntries, String> {
    if entries.is_empty() {
        return Err("collection_hashes is empty".into());
    }
    let mut seen = std::collections::HashSet::new();
    entries
        .iter()
        .map(|e| {
            if !seen.insert(e.uri.as_str()) {
                return Err(format!("collection_hashes names {:?} twice", e.uri));
            }
            let hash = hex::decode(&e.hash)
                .map_err(|_| format!("collection_hashes hash for {:?} is not hex", e.uri))?;
            let alg = e.alg.as_deref().unwrap_or("sha256").to_ascii_lowercase();
            Ok((e.uri.clone(), hash, alg))
        })
        .collect()
}

/// A request's anchor bundle: at most 256 KiB, PEM, every block a parseable
/// certificate, at least one. Unlike the configured bundle, a bad one is refused
/// rather than trimmed, so the caller never gets a verdict against anchors it
/// didn't send.
fn request_anchors(pem_text: &str, option: &str) -> Result<String, String> {
    if pem_text.len() > MAX_REQUEST_ANCHORS {
        return Err(format!("{} is larger than 256 KiB", option));
    }
    let blocks =
        pem::parse_many(pem_text).map_err(|_| format!("{} is not a PEM bundle", option))?;
    if blocks.is_empty() {
        return Err(format!("{} holds no certificate", option));
    }
    for block in &blocks {
        if block.tag() != "CERTIFICATE"
            || x509_parser::parse_x509_certificate(block.contents()).is_err()
        {
            return Err(format!(
                "{} holds a block that is not a certificate",
                option
            ));
        }
    }
    let pem = pem::encode_many_config(
        &blocks,
        pem::EncodeConfig::new().set_line_ending(pem::LineEnding::LF),
    );
    // c2pa-rs must accept the bundle too, or the request would end in a 500
    let checked = if option == "trust_anchors" {
        super::c2pa_signing::validation_context(&pem, "")
    } else {
        super::c2pa_signing::validation_context("", &pem)
    };
    checked.map_err(|_| format!("{} is not usable as C2PA trust anchors", option))?;
    Ok(pem)
}

// ==================== Signer ====================

/// The end-entity certificate of the claim signature, from the manifest's chain.
pub fn signer(manifest: &c2pa::Manifest) -> Option<SignerInfo> {
    let chain = &manifest.signature_info()?.cert_chain;
    let block = pem::parse_many(chain)
        .ok()?
        .into_iter()
        .find(|b| b.tag() == "CERTIFICATE")?;
    let (_, cert) = x509_parser::parse_x509_certificate(block.contents()).ok()?;
    let time = |t: x509_parser::time::ASN1Time| {
        chrono::DateTime::from_timestamp(t.timestamp(), 0)
            .map(|d| d.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
    };
    Some(SignerInfo {
        subject: Some(rfc4514(cert.subject())),
        issuer: Some(rfc4514(cert.issuer())),
        serial: Some(cert.raw_serial_as_string()),
        not_before: time(cert.validity().not_before),
        not_after: time(cert.validity().not_after),
    })
}

/// A distinguished name as an RFC 4514 string: RDNs last to first, `+` between
/// the attributes of one RDN, short names where RFC 4514 defines them and the
/// dotted OID with a hex value otherwise.
pub fn rfc4514(name: &x509_parser::x509::X509Name) -> String {
    let rdns: Vec<String> = name
        .iter()
        .map(|rdn| {
            rdn.iter()
                .map(|attr| {
                    let oid = attr.attr_type().to_id_string();
                    let short = match oid.as_str() {
                        "2.5.4.3" => Some("CN"),
                        "2.5.4.7" => Some("L"),
                        "2.5.4.8" => Some("ST"),
                        "2.5.4.10" => Some("O"),
                        "2.5.4.11" => Some("OU"),
                        "2.5.4.6" => Some("C"),
                        "2.5.4.9" => Some("STREET"),
                        "0.9.2342.19200300.100.1.25" => Some("DC"),
                        "0.9.2342.19200300.100.1.1" => Some("UID"),
                        _ => None,
                    };
                    match (short, attr.as_str()) {
                        (Some(short), Ok(value)) => format!("{}={}", short, escape_dn(value)),
                        _ => format!("{}=#{}", oid, hex::encode(der_of(attr.attr_value()))),
                    }
                })
                .collect::<Vec<_>>()
                .join("+")
        })
        .collect();
    rdns.into_iter().rev().collect::<Vec<_>>().join(",")
}

/// The DER of an attribute value: tag, length, contents.
fn der_of(value: &x509_parser::der_parser::asn1_rs::Any<'_>) -> Vec<u8> {
    let data: &[u8] = value.as_bytes();
    let mut out = vec![value.tag().0 as u8];
    let len = data.len();
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes: Vec<u8> = len
            .to_be_bytes()
            .into_iter()
            .skip_while(|b| *b == 0)
            .collect();
        out.push(0x80 | bytes.len() as u8);
        out.extend(bytes);
    }
    out.extend_from_slice(data);
    out
}

/// RFC 4514 section 2.4 escaping.
fn escape_dn(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let last = value.chars().count().saturating_sub(1);
    for (i, c) in value.chars().enumerate() {
        match c {
            ',' | '+' | '"' | '\\' | '<' | '>' | ';' => {
                out.push('\\');
                out.push(c);
            }
            '#' | ' ' if i == 0 => {
                out.push('\\');
                out.push(c);
            }
            ' ' if i == last => out.push_str("\\ "),
            '\0' => out.push_str("\\00"),
            _ => out.push(c),
        }
    }
    out
}

// ==================== Timestamp ====================

/// Whether the claim signature's RFC 3161 timestamp chained to the TSA anchors
/// in effect.
pub fn timestamp_trusted(reader: &Reader) -> bool {
    reader
        .validation_results()
        .and_then(|r| r.active_manifest())
        .is_some_and(|am| am.success().iter().any(|s| s.code() == TIMESTAMP_TRUSTED))
}

// ==================== Parent ingredient ====================

/// The active manifest's parentOf ingredient: "valid" when it has its own
/// manifest with no failure codes, "invalid" with the codes, "unknown" when it
/// has no manifest.
pub fn parent_ingredient(reader: &Reader, manifest: &c2pa::Manifest) -> Option<ParentIngredient> {
    let ingredient = manifest.parent()?;
    let title = ingredient.title().map(String::from);
    let unknown = || ParentIngredient {
        title: title.clone(),
        validation_status: "unknown".into(),
        errors: None,
        digital_source_type: None,
    };
    let Some(parent) = ingredient
        .active_manifest()
        .and_then(|label| reader.get_manifest(label))
    else {
        return Some(unknown());
    };

    let mut errors: Vec<String> = Vec::new();
    // What the signer recorded about the ingredient
    if let Some(results) = ingredient.validation_results() {
        if let Some(am) = results.active_manifest() {
            errors.extend(am.failure().iter().map(|s| s.code().to_string()));
        }
        for delta in results.ingredient_deltas().into_iter().flatten() {
            errors.extend(
                delta
                    .validation_deltas()
                    .failure()
                    .iter()
                    .map(|s| s.code().to_string()),
            );
        }
    } else if let Some(statuses) = ingredient.validation_status() {
        errors.extend(
            statuses
                .iter()
                .filter(|s| {
                    matches!(
                        c2pa::validation_results::validation_codes::log_kind(s.code()),
                        c2pa::status_tracker::LogKind::Failure
                    )
                })
                .map(|s| s.code().to_string()),
        );
    }
    // What this read found that the signer didn't report
    if let (Some(deltas), Some(label)) = (
        reader
            .validation_results()
            .and_then(|r| r.ingredient_deltas()),
        ingredient.label(),
    ) {
        for delta in deltas {
            if delta.ingredient_assertion_uri().ends_with(label) {
                errors.extend(
                    delta
                        .validation_deltas()
                        .failure()
                        .iter()
                        .map(|s| s.code().to_string()),
                );
            }
        }
    }
    errors.sort();
    errors.dedup();

    let digital_source_type = parent
        .find_assertion::<Actions>(Actions::LABEL)
        .ok()
        .and_then(|actions| {
            actions
                .actions()
                .iter()
                .find(|a| a.action() == c2pa_action::CREATED)
                .and_then(|a| a.source_type())
                .map(super::c2pa_signing::source_term)
        });

    Some(ParentIngredient {
        title,
        validation_status: if errors.is_empty() {
            "valid"
        } else {
            "invalid"
        }
        .into(),
        errors: (!errors.is_empty()).then_some(errors),
        digital_source_type,
    })
}

// ==================== Collection hash ====================

/// The active manifest's entry in a crJSON document.
fn active_crjson_manifest<'a>(crjson: &'a mut Value, label: &str) -> Option<&'a mut Value> {
    crjson
        .get_mut("manifests")?
        .as_array_mut()?
        .iter_mut()
        .find(|m| m.get("label").and_then(Value::as_str) == Some(label))
}

/// Bytes from a crJSON value: `b64'…'`, a byte array, or plain base64.
fn crjson_bytes(value: &Value) -> Option<Vec<u8>> {
    use base64::Engine;
    match value {
        Value::String(s) => {
            let b64 = s
                .strip_prefix("b64'")
                .and_then(|s| s.strip_suffix('\''))
                .unwrap_or(s);
            base64::engine::general_purpose::STANDARD.decode(b64).ok()
        }
        Value::Array(items) => items
            .iter()
            .map(|v| v.as_u64().and_then(|n| u8::try_from(n).ok()))
            .collect(),
        _ => None,
    }
}

/// One binding outcome: a C2PA code and the error message, or a match.
#[derive(Debug, Clone, PartialEq)]
pub struct BindingFailure {
    pub code: &'static str,
    pub message: String,
}

/// Compares the request's collection with the active manifest's
/// c2pa.hash.collection.data, read from crJSON (the Reader's manifest view
/// leaves hash assertions out).
pub fn check_collection(
    crjson: &mut Value,
    label: &str,
    entries: &[(String, Vec<u8>, String)],
    zip_central_directory_hash: Option<&[u8]>,
) -> Vec<BindingFailure> {
    let fail = |code, message: String| BindingFailure { code, message };
    let assertion = active_crjson_manifest(crjson, label)
        .and_then(|m| m.get("assertions"))
        .and_then(Value::as_object)
        .and_then(|a| {
            a.iter()
                .find(|(k, _)| {
                    *k == COLLECTION_HASH_LABEL
                        || k.starts_with(&format!("{}__", COLLECTION_HASH_LABEL))
                })
                .map(|(_, v)| v.clone())
        });
    let Some(assertion) = assertion else {
        return vec![fail(
            COLLECTION_HASH_MISMATCH,
            "Collection hash assertion missing".into(),
        )];
    };

    let mut failures = Vec::new();
    let alg = assertion
        .get("alg")
        .and_then(Value::as_str)
        .unwrap_or("sha256")
        .to_ascii_lowercase();
    // `uris` as the manifest carries it: an array of {uri, hash, size, ...}
    // (c2pa-rs 0.92 and the specification) or a map from uri to {hash, ...}
    // (manifests signed with c2pa-rs 0.91 and earlier).
    let mut signed: std::collections::BTreeMap<String, Option<Vec<u8>>> =
        std::collections::BTreeMap::new();
    let listed: Vec<(Option<&str>, &Value)> = match assertion.get("uris") {
        Some(Value::Array(items)) => items
            .iter()
            .map(|d| (d.get("uri").and_then(Value::as_str), d))
            .collect(),
        Some(Value::Object(map)) => map.iter().map(|(uri, d)| (Some(uri.as_str()), d)).collect(),
        _ => Vec::new(),
    };
    for (uri, data) in listed {
        let Some(uri) = uri else {
            failures.push(fail(
                COLLECTION_HASH_MISMATCH,
                "Collection hash: an entry has no uri".into(),
            ));
            continue;
        };
        if signed
            .insert(uri.to_string(), data.get("hash").and_then(crjson_bytes))
            .is_some()
        {
            failures.push(fail(
                COLLECTION_HASH_MISMATCH,
                format!("Collection hash: {} is listed more than once", uri),
            ));
        }
    }

    for (uri, hash, req_alg) in entries {
        if *req_alg != alg {
            failures.push(fail(
                COLLECTION_HASH_MISMATCH,
                format!(
                    "Collection hash algorithm mismatch for {}: sent {}, signed {}",
                    uri, req_alg, alg
                ),
            ));
            continue;
        }
        match signed.get(uri) {
            None => failures.push(fail(
                COLLECTION_HASH_INVALID_URI,
                format!("Collection hash: {} is not in the manifest", uri),
            )),
            Some(Some(signed)) if signed == hash => {}
            Some(_) => failures.push(fail(
                COLLECTION_HASH_MISMATCH,
                format!("Collection hash mismatch: {}", uri),
            )),
        }
    }
    let sent: std::collections::HashSet<&str> =
        entries.iter().map(|(uri, _, _)| uri.as_str()).collect();
    for uri in signed.keys().filter(|uri| !sent.contains(uri.as_str())) {
        failures.push(fail(
            COLLECTION_HASH_INCORRECT_FILE_COUNT,
            format!("Collection hash: {} was not sent", uri),
        ));
    }

    let signed_cd = assertion
        .get("zip_central_directory_hash")
        .and_then(crjson_bytes);
    match (signed_cd, zip_central_directory_hash) {
        (None, None) => {}
        (Some(signed), Some(sent)) if signed == sent => {}
        (Some(_), Some(_)) => failures.push(fail(
            COLLECTION_HASH_MISMATCH,
            "ZIP central directory hash mismatch".into(),
        )),
        (Some(_), None) => failures.push(fail(
            COLLECTION_HASH_MISMATCH,
            "zip central directory hash required".into(),
        )),
        (None, Some(_)) => failures.push(fail(
            COLLECTION_HASH_MISMATCH,
            "zip_central_directory_hash sent, but the manifest has none".into(),
        )),
    }
    failures
}

// ==================== crJSON ====================

/// Puts arks' binding result in place of the Reader's empty-stream code in the
/// active manifest's validation results.
pub fn patch_crjson_binding(
    crjson: &mut Value,
    label: &str,
    binding: &Binding,
    failures: &[BindingFailure],
) {
    let Some(results) = active_crjson_manifest(crjson, label)
        .and_then(|m| m.get_mut("validationResults"))
        .and_then(Value::as_object_mut)
    else {
        return;
    };
    let dropped = binding.empty_stream_code();
    let mut url = None;
    if let Some(failure) = results.get_mut("failure").and_then(Value::as_array_mut) {
        failure.retain(|s| {
            let empty_stream = s.get("code").and_then(Value::as_str) == Some(dropped);
            if empty_stream && url.is_none() {
                url = s.get("url").and_then(Value::as_str).map(String::from);
            }
            !empty_stream
        });
    }
    let url = url.unwrap_or_else(|| {
        format!(
            "self#jumbf=/c2pa/{}/c2pa.assertions/{}",
            label,
            binding.assertion_label()
        )
    });
    let (matched, _) = binding.codes();
    let (bucket, statuses): (&str, Vec<Value>) = if failures.is_empty() {
        (
            "success",
            vec![serde_json::json!({
                "code": matched,
                "url": url,
                "explanation": "hash matched the caller's hash (arks)",
            })],
        )
    } else {
        (
            "failure",
            failures
                .iter()
                .map(
                    |f| serde_json::json!({ "code": f.code, "url": url, "explanation": f.message }),
                )
                .collect(),
        )
    };
    match results.get_mut(bucket).and_then(Value::as_array_mut) {
        Some(list) => list.extend(statuses),
        None => {
            results.insert(bucket.into(), Value::Array(statuses));
        }
    }
}

/// The crJSON body: bare without options, wrapped with them.
pub fn crjson_body(crjson: Value, applied: &AppliedOptions) -> Value {
    if applied.is_empty() {
        crjson
    } else {
        serde_json::json!({ "crjson": crjson, "applied_options": applied })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn opts<'a>() -> RequestOptions<'a> {
        RequestOptions {
            content_hash: None,
            exclusion_ranges: None,
            collection_hashes: None,
            zip_central_directory_hash: None,
            trust_anchors: None,
            tsa_trust_anchors: None,
            validation_time: false,
            response_format: None,
        }
    }

    #[test]
    fn the_binding_is_one_of_two() {
        let entries = [CollectionHashEntry {
            uri: "0.payload".into(),
            hash: "00".into(),
            alg: None,
        }];
        let both = ValidatePlan::from_request(
            RequestOptions {
                content_hash: Some("ab"),
                collection_hashes: Some(&entries),
                ..opts()
            },
            "",
            "",
        );
        assert_eq!(
            both.unwrap_err(),
            "send content_hash or collection_hashes, not both"
        );
        let neither = ValidatePlan::from_request(opts(), "", "");
        assert_eq!(
            neither.unwrap_err(),
            "send one of content_hash or collection_hashes"
        );
        let zip_with_content = ValidatePlan::from_request(
            RequestOptions {
                content_hash: Some("ab"),
                zip_central_directory_hash: Some("00"),
                ..opts()
            },
            "",
            "",
        );
        assert!(zip_with_content.is_err());
    }

    #[test]
    fn validation_time_and_unknown_formats_are_refused() {
        let time = ValidatePlan::from_request(
            RequestOptions {
                content_hash: Some("ab"),
                validation_time: true,
                ..opts()
            },
            "",
            "",
        );
        assert_eq!(time.unwrap_err(), "validation_time is not supported");
        let format = ValidatePlan::from_request(
            RequestOptions {
                content_hash: Some("ab"),
                response_format: Some("json-ld"),
                ..opts()
            },
            "",
            "",
        );
        assert!(format.unwrap_err().contains("response_format"));
    }

    #[test]
    fn request_anchors_must_be_certificates() {
        for (pem_text, expected) in [
            ("", "trust_anchors holds no certificate"),
            ("not pem", "trust_anchors holds no certificate"),
            (
                "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
                "trust_anchors holds a block that is not a certificate",
            ),
        ] {
            let plan = ValidatePlan::from_request(
                RequestOptions {
                    content_hash: Some("ab"),
                    trust_anchors: Some(pem_text),
                    ..opts()
                },
                "configured",
                "",
            );
            assert_eq!(plan.unwrap_err(), expected, "for {:?}", pem_text);
        }
        let big = "x".repeat(MAX_REQUEST_ANCHORS + 1);
        let plan = ValidatePlan::from_request(
            RequestOptions {
                content_hash: Some("ab"),
                tsa_trust_anchors: Some(&big),
                ..opts()
            },
            "",
            "",
        );
        assert_eq!(
            plan.unwrap_err(),
            "tsa_trust_anchors is larger than 256 KiB"
        );
    }

    #[test]
    fn dn_escaping() {
        assert_eq!(escape_dn("Arkavo, Inc."), "Arkavo\\, Inc.");
        assert_eq!(escape_dn("#1 "), "\\#1\\ ");
        assert_eq!(escape_dn("a+b"), "a\\+b");
    }

    #[test]
    fn crjson_bytes_reads_every_form() {
        assert_eq!(
            crjson_bytes(&serde_json::json!("b64'AQI='")),
            Some(vec![1, 2])
        );
        assert_eq!(crjson_bytes(&serde_json::json!([1, 2])), Some(vec![1, 2]));
        assert_eq!(crjson_bytes(&serde_json::json!("AQI=")), Some(vec![1, 2]));
        assert_eq!(crjson_bytes(&serde_json::json!([256])), None);
    }

    #[test]
    fn the_crjson_body_is_wrapped_only_with_options() {
        let doc = serde_json::json!({ "manifests": [] });
        assert_eq!(crjson_body(doc.clone(), &AppliedOptions::default()), doc);
        let applied = AppliedOptions {
            trust_anchors: Some(true),
            tsa_trust_anchors: None,
        };
        assert_eq!(
            crjson_body(doc.clone(), &applied),
            serde_json::json!({ "crjson": doc, "applied_options": { "trust_anchors": true } })
        );
    }
}
