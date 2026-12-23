//! The signed assessment a key-envelope package must carry when
//! `MEDIA_REQUIRE_ASSESSMENT` is on: one TDF assertion bound to the package's
//! DEK, categories equal to the policy's, and an App Attest signature by the
//! producing app over both. See "Required assessment" in
//! docs/fairplay-key-envelope.md.

use super::LicenseError;
use super::pdp::PlatformPdp;
use super::strict_json::has_unique_keys;
use super::tdf_policy::CheckedPolicy;
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use ciborium::value::Value as Cbor;
use hmac::{Hmac, Mac};
use p256::ecdsa::{Signature, VerifyingKey, signature::Verifier};
use p256::pkcs8::DecodePublicKey;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::time::Duration;
use zeroize::Zeroizing;

const SCHEMA_PREFIX: &str = "urn:arkavo:creator:assessment-record:";
const SCHEMA: &str = "urn:arkavo:creator:assessment-record:2";
const MAX_RECORD: usize = 1024;
/// The policy attribute the record's categories must equal.
const CATEGORY_ATTRIBUTE: &str = "https://arkavo.net/attr/content-category";
/// First line of the data the App Attest key signs, so a signature made for
/// another purpose never verifies here.
const SIGNATURE_CONTEXT: &[u8] = b"arkavo-assessment-record-v2\n";
/// The member of the App Attest authenticator data's extensions that says how
/// the running app was distributed.
const BUILD_CATEGORY: &str = "apple_validation_category_01";
const KEY_TTL: Duration = Duration::from_secs(3600);
const KEY_CACHE_MAX: u64 = 10_000;
const HTTP_TIMEOUT: Duration = Duration::from_secs(10);

const fn refuse(reason: &'static str) -> LicenseError {
    LicenseError::Forbidden(reason)
}

/// The envelope's `deviceSignature`, shape checked only.
pub struct DeviceSignature {
    /// SHA-256 of the App Attest public key's uncompressed point.
    pub key_id: [u8; 32],
    /// The CBOR `generateAssertion` returned.
    pub assertion: Vec<u8>,
}

/// What the assessment check needs from an opened key-envelope package.
/// Holds the DEK: never log it.
pub struct Evidence {
    pub dek: Zeroizing<Vec<u8>>,
    /// The payload segment's GCM tag, which the assertion binding covers.
    pub payload_tag: Vec<u8>,
    /// The manifest's `assertions` member, `null` when absent.
    pub assertions: Value,
    /// SHA-256 of the decoded policy.
    pub policy_digest: [u8; 32],
    pub device_signature: Option<DeviceSignature>,
    /// The DEK was wrapped to the ML-KEM envelope key.
    pub mlkem: bool,
}

/// The one bound assessment record, exactly as the producer wrote it.
#[derive(Debug)]
struct Record<'a> {
    text: &'a str,
    config_digest: String,
    categories: Vec<String>,
}

pub struct AssessmentCheck {
    app_id_hash: [u8; 32],
    build_categories: Vec<u32>,
    /// `configDigest` values of withdrawn checks.
    withdrawn: HashSet<String>,
    device_keys_url: String,
    http: reqwest::Client,
    /// Keys that passed every check on identity's answer, by key id. Refusals
    /// and faults aren't kept.
    keys: moka::future::Cache<[u8; 32], VerifyingKey>,
}

impl AssessmentCheck {
    /// `None` unless `MEDIA_REQUIRE_ASSESSMENT` is `on`. A malformed setting is
    /// an error, so arks doesn't start with a weaker check than intended.
    pub fn from_vars(
        var: impl Fn(&str) -> Option<String>,
        identity_url: &str,
    ) -> Result<Option<Self>, String> {
        match var("MEDIA_REQUIRE_ASSESSMENT").as_deref().map(str::trim) {
            None | Some("" | "off") => return Ok(None),
            Some("on") => {}
            Some(other) => {
                return Err(format!(
                    "MEDIA_REQUIRE_ASSESSMENT must be on or off, not {other:?}"
                ));
            }
        }
        let app_id = var("MEDIA_ASSESSMENT_APP_ID")
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
        if !app_id
            .split_once('.')
            .is_some_and(|(team, bundle)| team.len() == 10 && !bundle.is_empty())
        {
            return Err(
                "MEDIA_REQUIRE_ASSESSMENT=on needs MEDIA_ASSESSMENT_APP_ID, \
                        <TeamID>.<bundle id>"
                    .into(),
            );
        }
        let build_categories = var("MEDIA_ASSESSMENT_BUILD_CATEGORIES")
            .unwrap_or_else(|| "2,4".into())
            .split(',')
            .map(|s| s.trim().parse::<u32>())
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| "MEDIA_ASSESSMENT_BUILD_CATEGORIES must be a comma list of numbers")?;
        let withdrawn = var("MEDIA_ASSESSMENT_WITHDRAWN_DIGESTS")
            .unwrap_or_default()
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| {
                is_digest(s).then(|| s.to_string()).ok_or_else(|| {
                    format!(
                        "MEDIA_ASSESSMENT_WITHDRAWN_DIGESTS: {s:?} is not a SHA-256 in \
                         unpadded base64url"
                    )
                })
            })
            .collect::<Result<HashSet<_>, _>>()?;
        let http = crate::modules::http_client::builder()
            .timeout(HTTP_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| format!("device-key http client: {e}"))?;
        nanotdf::info!(
            "FairPlay keys need a signed assessment: app {app_id}, build categories \
             {build_categories:?}, {} withdrawn checks",
            withdrawn.len()
        );
        Ok(Some(Self {
            app_id_hash: Sha256::digest(app_id.as_bytes()).into(),
            build_categories,
            withdrawn,
            device_keys_url: format!("{}/device-keys", identity_url.trim_end_matches('/')),
            http,
            keys: moka::future::Cache::builder()
                .max_capacity(KEY_CACHE_MAX)
                .time_to_live(KEY_TTL)
                .build(),
        }))
    }

    /// Refuses `policy` unless its package carries a valid assessment. Every
    /// check that needs no lookup runs first, so a bad package never costs
    /// identity a call. `pdp` supplies the service token.
    pub async fn check(
        &self,
        policy: &CheckedPolicy,
        pdp: &PlatformPdp,
    ) -> Result<(), LicenseError> {
        let evidence = policy
            .evidence
            .as_ref()
            .ok_or(refuse("assessment: not a key-envelope package"))?;
        if !evidence.mlkem {
            return Err(refuse("assessment: envelope key is retired"));
        }
        let record = bound_record(evidence)?;
        if record.categories != policy_categories(&policy.fqns)? {
            return Err(refuse("assessment: categories differ from the policy"));
        }
        if self.withdrawn.contains(&record.config_digest) {
            return Err(refuse("assessment: check withdrawn"));
        }
        let signature = evidence
            .device_signature
            .as_ref()
            .ok_or(refuse("assessment: no device signature"))?;
        let assertion = AppAttestAssertion::parse(&signature.assertion)?;
        let key = self.device_key(signature.key_id, pdp).await?;
        let client_data_hash = Sha256::new()
            .chain_update(SIGNATURE_CONTEXT)
            .chain_update(Sha256::digest(record.text.as_bytes()))
            .chain_update(evidence.policy_digest)
            .finalize();
        assertion.verify(&key, &client_data_hash)?;
        // Only signed bytes are read from here on.
        assertion.check_app(&self.app_id_hash, &self.build_categories)
    }

    /// The public key identity holds for `key_id`, if it is the producing
    /// app's production key and passed identity's key checks.
    async fn device_key(
        &self,
        key_id: [u8; 32],
        pdp: &PlatformPdp,
    ) -> Result<VerifyingKey, LicenseError> {
        self.keys
            .try_get_with(key_id, self.fetch_device_key(key_id, pdp))
            .await
            .map_err(|e| (*e).clone())
    }

    async fn fetch_device_key(
        &self,
        key_id: [u8; 32],
        pdp: &PlatformPdp,
    ) -> Result<VerifyingKey, LicenseError> {
        const FAULT: LicenseError = LicenseError::Unavailable("device key lookup failed");
        let url = format!(
            "{}/{}",
            self.device_keys_url,
            URL_SAFE_NO_PAD.encode(key_id)
        );
        let send = async |force: bool| {
            let bearer = pdp.service_token(force).await?;
            self.http
                .get(&url)
                .bearer_auth(bearer)
                .send()
                .await
                .map_err(|e| {
                    // The URL names the key, so it stays out of the log.
                    nanotdf::error!("device key lookup: {}", e.without_url());
                    FAULT
                })
        };
        let mut response = send(false).await?;
        if response.status() == reqwest::StatusCode::UNAUTHORIZED {
            response = send(true).await?;
        }
        match response.status() {
            reqwest::StatusCode::OK => {}
            // Only identity's own answer: a missing route is a fault.
            reqwest::StatusCode::NOT_FOUND => {
                let answer: Value = response.json().await.unwrap_or(Value::Null);
                if answer["error"] == "not_found" {
                    return Err(refuse("assessment: unknown device key"));
                }
                nanotdf::error!("device key lookup: HTTP 404 without identity's answer");
                return Err(FAULT);
            }
            status => {
                nanotdf::error!("device key lookup: identity answered HTTP {status}");
                return Err(FAULT);
            }
        }
        let answer: Value = response.json().await.map_err(|e| {
            nanotdf::error!("device key lookup: unreadable answer: {}", e.without_url());
            FAULT
        })?;
        let key = answer["publicKey"]
            .as_str()
            .and_then(|s| STANDARD.decode(s).ok())
            .and_then(|der| VerifyingKey::from_public_key_der(&der).ok());
        let Some(key) = key else {
            nanotdf::error!("device key lookup: identity answered without a P-256 key");
            return Err(FAULT);
        };
        if Sha256::digest(key.to_sec1_point(false).as_bytes()).as_slice() != key_id {
            nanotdf::error!("device key lookup: identity answered with another key");
            return Err(FAULT);
        }
        if answer["appIdHash"] != hex::encode(self.app_id_hash) {
            return Err(refuse("assessment: device key is another app's"));
        }
        if answer["appEnv"] != "production" {
            return Err(refuse("assessment: device key isn't a production key"));
        }
        if answer["keyPolicyVerified"] != true {
            return Err(refuse("assessment: device key didn't pass the key checks"));
        }
        Ok(key)
    }
}

/// A SHA-256 as 43 characters of canonical unpadded base64url.
fn is_digest(s: &str) -> bool {
    URL_SAFE_NO_PAD
        .decode(s)
        .is_ok_and(|b| b.len() == 32 && URL_SAFE_NO_PAD.encode(b) == s)
}

/// `s` starts with `prefix`, ignoring ASCII case.
fn starts_with_ignore_case(s: &str, prefix: &str) -> bool {
    s.as_bytes()
        .get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix.as_bytes()))
}

/// The package's one assessment record, after its binding verified. Other
/// assertions are ignored, except that no two may share an id.
fn bound_record(evidence: &Evidence) -> Result<Record<'_>, LicenseError> {
    let assertions = evidence
        .assertions
        .as_array()
        .ok_or(refuse("assessment: no assertions"))?;
    let mut ids = HashSet::new();
    let mut found = None;
    for assertion in assertions {
        if let Some(id) = assertion["id"].as_str()
            && !ids.insert(id)
        {
            return Err(refuse("assessment: repeated assertion id"));
        }
        let schema = assertion["statement"]["schema"].as_str().unwrap_or("");
        if !starts_with_ignore_case(schema, SCHEMA_PREFIX) {
            continue;
        }
        if schema != SCHEMA {
            return Err(refuse("assessment: unsupported schema"));
        }
        if found.replace(assertion).is_some() {
            return Err(refuse("assessment: more than one"));
        }
    }
    let assertion = found.ok_or(refuse("assessment: none"))?;
    let text = assertion["statement"]["value"]
        .as_str()
        .ok_or(refuse("assessment: malformed assertion"))?;
    let binding = &assertion["binding"];
    // Every member but the record and the binding is fixed, and there are no
    // others.
    if *assertion
        != json!({
            "id": "assessment", "type": "other", "scope": "tdo",
            "appliesToState": "unencrypted",
            "statement": {"format": "string", "schema": SCHEMA, "value": text},
            "binding": {"method": "jws", "signature": binding["signature"]},
        })
    {
        return Err(refuse("assessment: malformed assertion"));
    }
    let jws = binding["signature"]
        .as_str()
        .ok_or(refuse("assessment: malformed assertion"))?;
    verify_binding(jws, text, evidence)?;
    parse_record(text)
}

/// OpenTDF's assertion binding: a compact HS256 JWS under the DEK over the
/// assertion's hash and the payload's tag.
fn verify_binding(jws: &str, record: &str, evidence: &Evidence) -> Result<(), LicenseError> {
    const REFUSED: LicenseError = refuse("assessment: binding refused");
    let mut parts = jws.split('.');
    let (Some(header), Some(claims), Some(mac), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(REFUSED);
    };
    let decode = |part: &str| URL_SAFE_NO_PAD.decode(part).map_err(|_| REFUSED);
    let parse = |part: &str| {
        let bytes = decode(part)?;
        if !has_unique_keys(&bytes) {
            return Err(REFUSED);
        }
        serde_json::from_slice::<Value>(&bytes).map_err(|_| REFUSED)
    };
    // Closed: no other algorithm, and no embedded key or certificate.
    let header_json = parse(header)?;
    if header_json != json!({"alg": "HS256", "typ": "JWT"})
        && header_json != json!({"alg": "HS256"})
    {
        return Err(REFUSED);
    }
    let mut hmac = <Hmac<Sha256> as Mac>::new_from_slice(&evidence.dek).map_err(|_| REFUSED)?;
    hmac.update(header.as_bytes());
    hmac.update(b".");
    hmac.update(claims.as_bytes());
    hmac.verify_slice(&decode(mac)?).map_err(|_| REFUSED)?;
    // The RFC 8785 form of the assertion without `binding`. Only the record
    // varies, and serde_json escapes a string as RFC 8785 does.
    let canonical = format!(
        r#"{{"appliesToState":"unencrypted","id":"assessment","scope":"tdo","statement":{{"format":"string","schema":"{SCHEMA}","value":{}}},"type":"other"}}"#,
        Value::from(record)
    );
    let hash = Sha256::digest(canonical.as_bytes());
    let signed = [evidence.payload_tag.as_slice(), hash.as_slice()].concat();
    if parse(claims)?
        != json!({"assertionHash": hex::encode(hash), "assertionSig": STANDARD.encode(signed)})
    {
        return Err(REFUSED);
    }
    Ok(())
}

/// The record has one spelling: the canonical one is rebuilt from what was
/// read and must equal the text, which rules out other members, repeated
/// keys, whitespace and another order.
fn parse_record(text: &str) -> Result<Record<'_>, LicenseError> {
    const REFUSED: LicenseError = refuse("assessment: malformed record");
    if text.len() > MAX_RECORD {
        return Err(REFUSED);
    }
    let value: Value = serde_json::from_str(text).map_err(|_| REFUSED)?;
    let config_digest = value["configDigest"]
        .as_str()
        .filter(|s| is_digest(s))
        .ok_or(REFUSED)?;
    let categories: Vec<String> =
        serde_json::from_value(value["categories"].clone()).map_err(|_| REFUSED)?;
    if !matches!(
        categories
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>()
            .as_slice(),
        [] | ["nudity"] | ["violence"] | ["nudity", "violence"]
    ) {
        return Err(REFUSED);
    }
    let canonical = format!(
        r#"{{"categories":{},"configDigest":"{config_digest}","coverage":"complete","schema":"{SCHEMA}"}}"#,
        Value::from(categories.clone())
    );
    if canonical != text {
        return Err(REFUSED);
    }
    Ok(Record {
        text,
        config_digest: config_digest.to_string(),
        categories,
    })
}

/// The policy's content categories, sorted; empty for the single value
/// `none`. The attribute is found ignoring ASCII case, but accepted only in
/// its exact form, so no spelling of it is overlooked.
fn policy_categories(fqns: &[String]) -> Result<Vec<String>, LicenseError> {
    let mut values = Vec::new();
    for fqn in fqns {
        if !starts_with_ignore_case(fqn, CATEGORY_ATTRIBUTE)
            || !matches!(
                fqn.as_bytes().get(CATEGORY_ATTRIBUTE.len()),
                None | Some(b'/')
            )
        {
            continue;
        }
        match fqn
            .strip_prefix(CATEGORY_ATTRIBUTE)
            .and_then(|rest| rest.strip_prefix("/value/"))
        {
            Some(value @ ("none" | "nudity" | "violence")) => values.push(value.to_string()),
            _ => return Err(refuse("assessment: unknown category in the policy")),
        }
    }
    values.sort();
    match values
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["none"] => Ok(vec![]),
        ["nudity"] | ["violence"] | ["nudity", "violence"] => Ok(values),
        _ => Err(refuse("assessment: policy categories refused")),
    }
}

/// One CBOR map with text keys, none repeated, and nothing after it.
fn cbor_map(bytes: &[u8]) -> Option<Vec<(String, Cbor)>> {
    let mut rest = bytes;
    let Cbor::Map(entries) = ciborium::de::from_reader(&mut rest).ok()? else {
        return None;
    };
    if !rest.is_empty() {
        return None;
    }
    let mut keys = HashSet::new();
    entries
        .into_iter()
        .map(|(key, value)| {
            let key = key.into_text().ok()?;
            keys.insert(key.clone()).then_some((key, value))
        })
        .collect()
}

/// What `DCAppAttestService.generateAssertion` returns.
struct AppAttestAssertion {
    signature: Signature,
    authenticator_data: Vec<u8>,
}

impl AppAttestAssertion {
    fn parse(cbor: &[u8]) -> Result<Self, LicenseError> {
        const REFUSED: LicenseError = refuse("assessment: malformed device signature");
        let (mut signature, mut authenticator_data) = (None, None);
        for (key, value) in cbor_map(cbor).ok_or(REFUSED)? {
            let bytes = value.into_bytes().map_err(|_| REFUSED)?;
            match key.as_str() {
                "signature" => signature = Some(bytes),
                "authenticatorData" => authenticator_data = Some(bytes),
                _ => return Err(REFUSED),
            }
        }
        Ok(Self {
            signature: signature
                .and_then(|der| Signature::from_der(&der).ok())
                .ok_or(REFUSED)?,
            authenticator_data: authenticator_data.ok_or(REFUSED)?,
        })
    }

    /// Apple's `nonce`, SHA-256(authenticatorData ‖ clientDataHash), is the
    /// signed message, so ECDSA hashes it once more.
    fn verify(&self, key: &VerifyingKey, client_data_hash: &[u8]) -> Result<(), LicenseError> {
        let nonce = Sha256::new()
            .chain_update(&self.authenticator_data)
            .chain_update(client_data_hash)
            .finalize();
        key.verify(&nonce, &self.signature)
            .map_err(|_| refuse("assessment: device signature refused"))
    }

    /// `authenticatorData` is the app id hash (32), flags (1), a counter (4)
    /// and one CBOR map of extensions. macOS sets the flag for credential data
    /// that isn't there, so the flags are ignored. The counter guards against
    /// replay, and a replayed signature here is the same package again.
    fn check_app(&self, app_id_hash: &[u8; 32], accepted: &[u32]) -> Result<(), LicenseError> {
        if self.authenticator_data.get(..32) != Some(app_id_hash.as_slice()) {
            return Err(refuse("assessment: signed by another app"));
        }
        let category = self
            .authenticator_data
            .get(37..)
            .and_then(cbor_map)
            .and_then(|extensions| {
                extensions
                    .into_iter()
                    .find(|(key, _)| key == BUILD_CATEGORY)
            })
            .and_then(|(_, value)| value.into_bytes().ok())
            .and_then(|bytes| <[u8; 4]>::try_from(bytes).ok())
            .map(u32::from_le_bytes);
        if !category.is_some_and(|c| accepted.contains(&c)) {
            return Err(refuse("assessment: build category refused"));
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "assessment_tests.rs"]
pub(crate) mod tests;
