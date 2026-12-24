//! Arkavo FairPlay key-envelope profile over a single standard OpenTDF segment.
//! The consumer receives a CKC only. Neither the envelope nor its keys are returned.
use super::LicenseError;
use super::assessment::{DeviceSignature, Evidence};
use super::envelope_mlkem::MlKemEnvelopeKey;
use super::strict_json::has_unique_keys;
use super::tdf_policy::{
    COMPONENTS_KEY, CheckedComponent, CheckedPolicy, FORBIDDEN_MANIFEST, KEY_BINDING_PREFIX,
    PolicyKeys, check_kas_url, component_shape, policy_binding, policy_subject, unwrap_key,
    verify_policy_binding,
};
use crate::modules::rsa_key::{RsaPrivateKey, RsaPublicKey};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce, aead::Aead};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use hmac::{Hmac, Mac};
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use zeroize::Zeroizing;

const PROFILE: &str = "urn:arkavo:fairplay:key-envelope:1";
const MAX_PLAINTEXT: usize = 2_097_152;
/// The largest accepted `0.payload`: nonce, ciphertext and GCM tag.
pub const MAX_ENCRYPTED_PAYLOAD: usize = MAX_PLAINTEXT + 28;
/// The most characters `deviceSignature`'s two strings may have together.
const MAX_DEVICE_SIGNATURE: usize = 4096;

#[derive(Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct MediaFile {
    name: String,
    sha256: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Track {
    id: String,
    key: String,
    iv: String,
}
/// Checks the shape of `deviceSignature`, the producing app's App Attest
/// signature: exactly `keyId`, 32 bytes, and a nonempty `assertion`, both in
/// canonical padded base64. `assessment` verifies the signature, and only
/// when the assessment is required.
fn check_device_signature(
    mut member: BTreeMap<String, String>,
) -> Result<DeviceSignature, LicenseError> {
    let (Some(key_id), Some(assertion), true) = (
        member.remove("keyId"),
        member.remove("assertion"),
        member.is_empty(),
    ) else {
        return Err(FORBIDDEN_MANIFEST);
    };
    if key_id.len() + assertion.len() > MAX_DEVICE_SIGNATURE {
        return Err(FORBIDDEN_MANIFEST);
    }
    let key_id = bytes(&Value::String(key_id))?
        .try_into()
        .map_err(|_| FORBIDDEN_MANIFEST)?;
    let assertion = bytes(&Value::String(assertion))?;
    if assertion.is_empty() {
        return Err(FORBIDDEN_MANIFEST);
    }
    Ok(DeviceSignature { key_id, assertion })
}

/// A member that may be absent but not `null`, which `Option` alone accepts.
fn present<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    deserializer: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(deserializer).map(Some)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Envelope {
    profile: String,
    asset_id: String,
    content_key_id: String,
    tracks: Vec<Track>,
    files: Vec<MediaFile>,
    /// A map, because a derived struct would also accept a JSON array.
    #[serde(default, deserialize_with = "present")]
    device_signature: Option<BTreeMap<String, String>>,
}

/// A wrapping key's `kid`: the first 16 bytes (32 lowercase hex) of the
/// SHA-256 of its public key's SubjectPublicKeyInfo DER. 32 characters fit
/// the platform KAS registry's 36-character `key_id`. The packager derives the same value from the
/// public PEM alone, so arks and the packager never share a configured name.
pub fn kid(public: &RsaPublicKey) -> Result<String, String> {
    Ok(kid_of_spki(public.to_public_key_der()))
}

/// [`kid`] for any SubjectPublicKeyInfo DER.
pub fn kid_of_spki(spki_der: &[u8]) -> String {
    hex::encode(&Sha256::digest(spki_der)[..16])
}

/// One KSM-only envelope wrapping key. RSA keys open `wrapped` key access
/// objects (packages made before ML-KEM); the ML-KEM-1024 key opens
/// `mlkem-wrapped` ones.
pub enum EnvelopeKey {
    Rsa(RsaPrivateKey),
    MlKem(MlKemEnvelopeKey),
}

impl EnvelopeKey {
    fn kid(&self) -> Result<String, String> {
        match self {
            EnvelopeKey::Rsa(key) => kid(&RsaPublicKey::from(key)),
            EnvelopeKey::MlKem(key) => Ok(kid_of_spki(key.spki_der())),
        }
    }

    /// The key access `type` this key opens.
    fn access_type(&self) -> &'static str {
        match self {
            EnvelopeKey::Rsa(_) => "wrapped",
            EnvelopeKey::MlKem(_) => "mlkem-wrapped",
        }
    }
}

/// The KSM-only envelope wrapping keys: the current one, which the packager
/// wraps new packages to, then any retired ones still accepted for unwrap.
pub struct EnvelopeKeys {
    /// `(kid, key)`; the current key first.
    keys: Vec<(String, EnvelopeKey)>,
}

impl EnvelopeKeys {
    /// RSA keys only.
    #[cfg(test)]
    pub fn new(current: RsaPrivateKey, retired: Vec<RsaPrivateKey>) -> Result<Self, String> {
        Self::with_keys(
            EnvelopeKey::Rsa(current),
            retired.into_iter().map(EnvelopeKey::Rsa).collect(),
        )
    }

    pub fn with_keys(current: EnvelopeKey, retired: Vec<EnvelopeKey>) -> Result<Self, String> {
        let mut keys: Vec<(String, EnvelopeKey)> = Vec::with_capacity(1 + retired.len());
        for key in std::iter::once(current).chain(retired) {
            let id = key.kid()?;
            if keys.iter().any(|(k, _)| *k == id) {
                return Err(format!("envelope key {id} is configured twice"));
            }
            keys.push((id, key));
        }
        Ok(EnvelopeKeys { keys })
    }

    pub fn current_kid(&self) -> &str {
        &self.keys[0].0
    }

    /// The current key's public half, SPKI PEM, for producers.
    pub fn current_public_pem(&self) -> Result<String, String> {
        Ok(match &self.keys[0].1 {
            EnvelopeKey::Rsa(key) => key.public_key_pem(),
            EnvelopeKey::MlKem(key) => key.public_key_pem(),
        })
    }

    /// The current key's `alg`, as the envelope-key endpoint advertises it.
    pub fn current_alg(&self) -> &'static str {
        match &self.keys[0].1 {
            EnvelopeKey::Rsa(_) => "RSA-OAEP",
            EnvelopeKey::MlKem(_) => super::envelope_mlkem::ALG,
        }
    }

    pub fn kids(&self) -> impl Iterator<Item = &str> {
        self.keys.iter().map(|(k, _)| k.as_str())
    }

    /// The ML-KEM keys' SubjectPublicKeyInfo DER.
    pub fn mlkem_spkis(&self) -> impl Iterator<Item = &[u8]> {
        self.keys.iter().filter_map(|(_, key)| match key {
            EnvelopeKey::MlKem(key) => Some(key.spki_der()),
            EnvelopeKey::Rsa(_) => None,
        })
    }

    /// The RSA keys, current or retired.
    pub fn rsa_keys(&self) -> impl Iterator<Item = &RsaPrivateKey> {
        self.keys.iter().filter_map(|(_, key)| match key {
            EnvelopeKey::Rsa(key) => Some(key),
            EnvelopeKey::MlKem(_) => None,
        })
    }

    /// The key for this key access object. Its `type` picks the kind of
    /// key and a `kid` must name a loaded key of that kind. Only `wrapped`
    /// may omit `kid` (packages made before `kid` support): it unwraps with
    /// the first RSA key, which is the current key until ML-KEM replaces it.
    /// `mlkem-wrapped` packages always carry `kid`.
    fn select(&self, kao: &Value) -> Result<&EnvelopeKey, LicenseError> {
        let access_type = kao
            .get("type")
            .and_then(Value::as_str)
            .ok_or(FORBIDDEN_MANIFEST)?;
        let mut of_type = self
            .keys
            .iter()
            .filter(|(_, key)| key.access_type() == access_type);
        match kao.get("kid") {
            None if access_type == "wrapped" => of_type
                .next()
                .map(|(_, key)| key)
                .ok_or(LicenseError::Forbidden("unknown envelope kid")),
            None => Err(FORBIDDEN_MANIFEST),
            Some(Value::String(id)) => of_type
                .find(|(k, _)| k == id)
                .map(|(_, key)| key)
                .ok_or(LicenseError::Forbidden("unknown envelope kid")),
            Some(_) => Err(FORBIDDEN_MANIFEST),
        }
    }

    /// The 32-byte DEK of the single key access object.
    fn unwrap(&self, kao: &Value, kas_urls: &[String]) -> Result<Zeroizing<Vec<u8>>, LicenseError> {
        let dek = match self.select(kao)? {
            EnvelopeKey::Rsa(rsa) => Zeroizing::new(unwrap_key(kao, rsa, kas_urls)?),
            EnvelopeKey::MlKem(key) => {
                check_kas_url(kao, kas_urls)?;
                key.unwrap_dek(&bytes(&kao["wrappedKey"])?)?
            }
        };
        if dek.len() != 32 {
            return Err(FORBIDDEN_MANIFEST);
        }
        Ok(dek)
    }
}

fn bytes(value: &Value) -> Result<Vec<u8>, LicenseError> {
    let encoded = value.as_str().ok_or(FORBIDDEN_MANIFEST)?;
    let decoded = STANDARD.decode(encoded).map_err(|_| FORBIDDEN_MANIFEST)?;
    if STANDARD.encode(&decoded) != encoded {
        return Err(FORBIDDEN_MANIFEST);
    }
    Ok(decoded)
}

pub(super) fn check(
    manifest: &Value,
    policy: &Value,
    policy_b64: &str,
    policy_bytes: &[u8],
    encrypted: &[u8],
    envelope_keys: &EnvelopeKeys,
    kas_urls: &[String],
) -> Result<CheckedPolicy, LicenseError> {
    let ei = &manifest["encryptionInformation"];
    if policy["arkavo:fpsProfile"] != PROFILE
        || manifest["schemaVersion"] != "4.3.0"
        || manifest["payload"]["type"] != "reference"
        || !manifest["payload"]["url"]
            .as_str()
            .is_some_and(payload_entry_name)
        || manifest["payload"]["protocol"] != "zip"
        || manifest["payload"]["isEncrypted"] != true
        || manifest["payload"]["mimeType"] != "application/json"
        || ei["type"] != "split"
        || ei["method"]["algorithm"] != "AES-256-GCM"
        || ei["method"]["isStreamable"] != true
        || ei["method"]["iv"] != ""
    {
        return Err(FORBIDDEN_MANIFEST);
    }
    if !(29..=MAX_ENCRYPTED_PAYLOAD).contains(&encrypted.len()) {
        return Err(FORBIDDEN_MANIFEST);
    }
    let kaos = ei["keyAccess"].as_array().ok_or(FORBIDDEN_MANIFEST)?;
    let [kao] = kaos.as_slice() else {
        return Err(FORBIDDEN_MANIFEST);
    };
    if kao["protocol"] != "kas"
        || kao["policyBinding"]["alg"] != "HS256"
        || kao.get("encryptedMetadata").is_some()
        || kao.get("sid").is_some_and(|s| s != "")
    {
        return Err(FORBIDDEN_MANIFEST);
    }
    let dek = envelope_keys.unwrap(kao, kas_urls)?;
    verify_policy_binding(kao, &dek, policy_b64)?;
    let integrity = &ei["integrityInformation"];
    let segments = integrity["segments"].as_array().ok_or(FORBIDDEN_MANIFEST)?;
    let [segment] = segments.as_slice() else {
        return Err(FORBIDDEN_MANIFEST);
    };
    if integrity["segmentHashAlg"] != "GMAC"
        || integrity["rootSignature"]["alg"] != "HS256"
        || integrity["segmentSizeDefault"] != MAX_PLAINTEXT
        || integrity["encryptedSegmentSizeDefault"] != MAX_ENCRYPTED_PAYLOAD
        || segment["segmentSize"] != encrypted.len() - 28
        || segment["encryptedSegmentSize"] != encrypted.len()
    {
        return Err(FORBIDDEN_MANIFEST);
    }
    let hash = bytes(&segment["hash"])?;
    if hash.as_slice() != &encrypted[encrypted.len() - 16..] {
        return Err(FORBIDDEN_MANIFEST);
    }
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&dek).map_err(|_| FORBIDDEN_MANIFEST)?;
    mac.update(&hash);
    mac.verify_slice(&bytes(&integrity["rootSignature"]["sig"])?)
        .map_err(|_| FORBIDDEN_MANIFEST)?;
    let cipher = Aes256Gcm::new_from_slice(&dek).map_err(|_| FORBIDDEN_MANIFEST)?;
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(Nonce::from_slice(&encrypted[..12]), &encrypted[12..])
            .map_err(|_| FORBIDDEN_MANIFEST)?,
    );
    if !has_unique_keys(&plaintext) {
        return Err(FORBIDDEN_MANIFEST);
    }
    let envelope: Envelope = serde_json::from_slice(&plaintext).map_err(|_| FORBIDDEN_MANIFEST)?;
    // A hyphenated UUID in either case, lowercased by `policy_subject`; the
    // envelope names the same uuid, compared without case.
    let (policy_uuid, fqns) = policy_subject(policy)?;
    if envelope.profile != PROFILE
        || !envelope.content_key_id.eq_ignore_ascii_case(&policy_uuid)
        || envelope.asset_id.is_empty()
        || envelope.asset_id.len() > 1024
    {
        return Err(FORBIDDEN_MANIFEST);
    }
    let device_signature = envelope
        .device_signature
        .map(check_device_signature)
        .transpose()?;
    let files: Vec<MediaFile> =
        serde_json::from_value(policy["arkavo:media"].clone()).map_err(|_| FORBIDDEN_MANIFEST)?;
    if files.is_empty() || files.len() > 8191 || envelope.files != files {
        return Err(FORBIDDEN_MANIFEST);
    }
    let mut names = HashSet::new();
    for f in files {
        if !safe_name(&f.name)
            || !names.insert(f.name)
            || bytes(&Value::String(f.sha256))?.len() != 32
        {
            return Err(FORBIDDEN_MANIFEST);
        }
    }
    if !names.contains("master.m3u8") {
        return Err(FORBIDDEN_MANIFEST);
    }
    let shape = component_shape(&policy[COMPONENTS_KEY])?;
    let ivs: BTreeMap<String, String> = serde_json::from_value(policy["arkavo:mediaIVs"].clone())
        .map_err(|_| FORBIDDEN_MANIFEST)?;
    if shape.len() != envelope.tracks.len() || ivs.len() != shape.len() {
        return Err(FORBIDDEN_MANIFEST);
    }
    let mut components: Vec<CheckedComponent> = Vec::new();
    for ((kind, binding), track) in shape.into_iter().zip(envelope.tracks) {
        if track.id != kind.as_str() || ivs.get(&track.id) != Some(&track.iv) {
            return Err(FORBIDDEN_MANIFEST);
        }
        let key: [u8; 16] = bytes(&Value::String(track.key))?
            .try_into()
            .map_err(|_| FORBIDDEN_MANIFEST)?;
        let iv: [u8; 16] = bytes(&Value::String(track.iv))?
            .try_into()
            .map_err(|_| FORBIDDEN_MANIFEST)?;
        let mut mac =
            <Hmac<Sha256> as Mac>::new_from_slice(&key).map_err(|_| FORBIDDEN_MANIFEST)?;
        mac.update(KEY_BINDING_PREFIX.as_bytes());
        mac.update(track.id.as_bytes());
        mac.verify_slice(&binding).map_err(|_| FORBIDDEN_MANIFEST)?;
        if components.iter().any(|c| c.key == key) {
            return Err(FORBIDDEN_MANIFEST);
        }
        components.push(CheckedComponent {
            id: track.id,
            kind,
            key,
            content_iv: iv,
        });
    }
    Ok(CheckedPolicy {
        keys: PolicyKeys::Components(components),
        policy_uuid,
        fqns,
        policy_bindings: vec![policy_binding(kao)?],
        session_bound: true,
        evidence: Some(Evidence {
            dek,
            payload_tag: hash,
            assertions: manifest["assertions"].clone(),
            policy_digest: Sha256::digest(policy_bytes).into(),
            device_signature,
            mlkem: kao["type"] == "mlkem-wrapped",
        }),
    })
}

/// `payload.url` locates the payload's ZIP entry; `0.payload` is only the
/// usual name (OpenTDF `payload.md`). arks never opens the ZIP, so any
/// root-level entry is accepted that cannot be the manifest or HLS media.
fn payload_entry_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 255
        && name != "."
        && name != ".."
        && !name.contains(['/', '\\'])
        && name != "manifest.json"
        && !safe_name(name)
}

fn safe_name(name: &str) -> bool {
    if name == "master.m3u8" {
        return true;
    }
    for track in ["video", "audio"] {
        if name == format!("{track}.m3u8") || name == format!("{track}-init.mp4") {
            return true;
        }
        if let Some(index) = name
            .strip_prefix(&format!("{track}-segment"))
            .and_then(|s| s.strip_suffix(".m4s"))
            && let Ok(number) = index.parse::<u32>()
        {
            return number <= 4092 && number.to_string() == index;
        }
    }
    false
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::modules::license::fixtures::fixtures;
    use crate::modules::license::tdf_policy::check_manifest_with_payload;
    use rand_core::OsRng;
    use serde_json::json;

    use rand_core::RngCore;
    use std::sync::OnceLock;

    // Shared only within this test process so mutation tests can rebind/reseal fixtures.
    fn dek() -> &'static [u8; 32] {
        static DEK: OnceLock<[u8; 32]> = OnceLock::new();
        DEK.get_or_init(|| {
            let mut key = [0; 32];
            OsRng.fill_bytes(&mut key);
            key
        })
    }
    fn hmac(key: &[u8], data: &[u8]) -> String {
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).unwrap();
        mac.update(data);
        STANDARD.encode(mac.finalize().into_bytes())
    }
    /// The KSM-only envelope wrapping key the fixture DEK is wrapped to.
    fn key() -> RsaPrivateKey {
        RsaPrivateKey::from_pkcs8_pem(&fixtures().envelope_key_pem).unwrap()
    }
    fn kas_key() -> RsaPrivateKey {
        RsaPrivateKey::from_pkcs8_pem(&fixtures().key_pem).unwrap()
    }
    fn seal(manifest: &mut Value, plaintext: &Value) -> Vec<u8> {
        let plaintext = serde_json::to_vec(plaintext).unwrap();
        let cipher = Aes256Gcm::new_from_slice(dek()).unwrap();
        let mut nonce = [0; 12];
        OsRng.fill_bytes(&mut nonce);
        let mut payload = nonce.to_vec();
        payload.extend(
            cipher
                .encrypt(Nonce::from_slice(&nonce), plaintext.as_slice())
                .unwrap(),
        );
        let tag = &payload[payload.len() - 16..];
        manifest["encryptionInformation"]["integrityInformation"] = json!({
            "segmentHashAlg":"GMAC", "segmentSizeDefault":MAX_PLAINTEXT,
            "encryptedSegmentSizeDefault":MAX_PLAINTEXT+28,
            "rootSignature":{"alg":"HS256", "sig":hmac(dek(),tag)},
            "segments":[{"hash":STANDARD.encode(tag),"segmentSize":plaintext.len(),"encryptedSegmentSize":payload.len()}]
        });
        payload
    }
    fn bind(manifest: &mut Value, policy: &Value) {
        let b64 = STANDARD.encode(serde_json::to_vec(policy).unwrap());
        manifest["encryptionInformation"]["keyAccess"][0]["policyBinding"]["hash"] =
            json!(hmac(dek(), b64.as_bytes()));
        manifest["encryptionInformation"]["policy"] = json!(b64);
    }
    /// Manifest, policy, envelope and sealed `0.payload`.
    pub(crate) fn fixture() -> (Value, Value, Value, Vec<u8>) {
        let uuid = "3f1c9e2a-7b4d-4e8f-9a21-5c6d7e8f9a0b";
        let files = json!([{"name":"master.m3u8","sha256":STANDARD.encode([0x11;32])}]);
        let tracks = json!([
            {"id":"video","key":STANDARD.encode([1;16]),"iv":STANDARD.encode([3;16])},
            {"id":"audio","key":STANDARD.encode([2;16]),"iv":STANDARD.encode([4;16])}
        ]);
        let policy = json!({"uuid":uuid,"body":{"dataAttributes":[{"attribute":"https://patreon.arkavo.com/attr/campaign/value/1"}],"dissem":[]},
        "arkavo:fpsProfile":PROFILE, "arkavo:media":files,
        "arkavo:mediaIVs":{"video":STANDARD.encode([3;16]),"audio":STANDARD.encode([4;16])},
        "arkavo:components":[
            {"id":"video","kind":"video","keyBinding":hmac(&[1;16],format!("{KEY_BINDING_PREFIX}video").as_bytes())},
            {"id":"audio","kind":"audio","keyBinding":hmac(&[2;16],format!("{KEY_BINDING_PREFIX}audio").as_bytes())}
        ]});
        let envelope = json!({"profile":PROFILE,"assetId":"recording-1","contentKeyId":uuid,"tracks":tracks,"files":files});
        let wrapped = RsaPublicKey::from(&key()).encrypt_oaep_sha1(dek()).unwrap();
        let mut manifest = json!({"schemaVersion":"4.3.0", "payload":{"type":"reference","url":"0.payload","protocol":"zip","isEncrypted":true,"mimeType":"application/json"},
            "encryptionInformation":{"type":"split", "method":{"algorithm":"AES-256-GCM","isStreamable":true,"iv":""},
            "keyAccess":[{"type":"wrapped","protocol":"kas","url":"https://platform.arkavo.net","wrappedKey":STANDARD.encode(wrapped),"policyBinding":{"alg":"HS256","hash":""}}]}});
        bind(&mut manifest, &policy);
        let payload = seal(&mut manifest, &envelope);
        (manifest, policy, envelope, payload)
    }
    fn envelope_keys() -> EnvelopeKeys {
        EnvelopeKeys::new(key(), vec![]).unwrap()
    }
    fn verify_with(
        manifest: &Value,
        payload: Option<&[u8]>,
        keys: &EnvelopeKeys,
    ) -> Result<CheckedPolicy, LicenseError> {
        check_manifest_with_payload(
            &serde_json::to_vec(manifest).unwrap(),
            payload,
            Some(&kas_key()),
            Some(keys),
            &["https://platform.arkavo.net".into()],
        )
    }
    fn verify(manifest: &Value, payload: Option<&[u8]>) -> Result<CheckedPolicy, LicenseError> {
        check_manifest_with_payload(
            &serde_json::to_vec(manifest).unwrap(),
            payload,
            Some(&kas_key()),
            Some(&envelope_keys()),
            &["https://platform.arkavo.net".into()],
        )
    }
    /// Run against the Swift packager's exported test fixture; no test key is committed.
    #[test]
    #[ignore = "requires ARKAVO_ENVELOPE_FIXTURE_DIR from ArkavoMediaKit exporter"]
    fn producer_generated_archive() {
        let directory =
            std::path::PathBuf::from(std::env::var("ARKAVO_ENVELOPE_FIXTURE_DIR").unwrap());
        let pem = std::fs::read_to_string(directory.join("test-kas-private.pem")).unwrap();
        let key = RsaPrivateKey::from_pkcs8_pem(&pem)
            .or_else(|_| RsaPrivateKey::from_pkcs1_pem(&pem))
            .unwrap();
        let manifest = std::fs::read(directory.join("manifest.json")).unwrap();
        let encrypted = std::fs::read(directory.join("0.payload")).unwrap();
        let checked = check_manifest_with_payload(
            &manifest,
            Some(&encrypted),
            Some(&key),
            Some(&EnvelopeKeys::new(key.clone(), vec![]).unwrap()),
            &["https://platform.arkavo.net".into()],
        )
        .unwrap();
        let PolicyKeys::Components(tracks) = checked.keys else {
            panic!("expected components")
        };
        let expected: Envelope =
            serde_json::from_slice(&std::fs::read(directory.join("test-envelope.json")).unwrap())
                .unwrap();
        assert_eq!(tracks.len(), expected.tracks.len());
        for (actual, expected) in tracks.iter().zip(expected.tracks) {
            assert_eq!(actual.id, expected.id);
            assert_eq!(
                actual.key.as_slice(),
                STANDARD.decode(expected.key).unwrap()
            );
            assert_eq!(
                actual.content_iv.as_slice(),
                STANDARD.decode(expected.iv).unwrap()
            );
        }
    }

    #[test]
    fn envelope_selects_distinct_keys_and_ivs_without_returning_dek() {
        let (manifest, _, _, payload) = fixture();
        let policy = verify(&manifest, Some(&payload)).unwrap();
        let PolicyKeys::Components(tracks) = policy.keys else {
            panic!("envelope must yield components")
        };
        assert_eq!(tracks.len(), 2);
        assert_eq!(tracks[0].key, [1; 16]);
        assert_eq!(tracks[1].key, [2; 16]);
        assert_eq!(tracks[0].content_iv, [3; 16]);
        assert_eq!(tracks[1].content_iv, [4; 16]);
    }
    /// The fixture envelope with `deviceSignature` set to `value`.
    fn verify_device_signature(value: Value) -> Result<CheckedPolicy, LicenseError> {
        let (mut manifest, _, mut envelope, _) = fixture();
        envelope["deviceSignature"] = value;
        let payload = seal(&mut manifest, &envelope);
        verify(&manifest, Some(&payload))
    }
    #[test]
    fn a_well_formed_device_signature_is_accepted() {
        let key_id = STANDARD.encode([0xfb; 32]);
        let longest = "A".repeat(MAX_DEVICE_SIGNATURE - key_id.len());
        for assertion in [STANDARD.encode([0xa2; 150]), longest] {
            let value = json!({"keyId": key_id, "assertion": assertion});
            assert!(verify_device_signature(value).is_ok());
        }
    }
    #[test]
    fn a_malformed_device_signature_is_refused() {
        let key_id = STANDARD.encode([0xfb; 32]);
        let assertion = STANDARD.encode([0xa2; 150]);
        let too_long = "A".repeat(MAX_DEVICE_SIGNATURE - key_id.len() + 4);
        for (label, value) in [
            ("null", Value::Null),
            ("string", json!(assertion)),
            ("array", json!([key_id, assertion])),
            ("empty object", json!({})),
            ("no keyId", json!({"assertion": assertion})),
            ("no assertion", json!({"keyId": key_id})),
            (
                "another member",
                json!({"keyId": key_id, "assertion": assertion, "x": "y"}),
            ),
            (
                "short keyId",
                json!({"keyId": STANDARD.encode([1; 31]), "assertion": assertion}),
            ),
            (
                "unpadded keyId",
                json!({"keyId": key_id.trim_end_matches('='), "assertion": assertion}),
            ),
            (
                "base64url keyId",
                json!({"keyId": key_id.replace('+', "-").replace('/', "_"), "assertion": assertion}),
            ),
            ("empty assertion", json!({"keyId": key_id, "assertion": ""})),
            (
                "assertion not base64",
                json!({"keyId": key_id, "assertion": "@@@@"}),
            ),
            ("too long", json!({"keyId": key_id, "assertion": too_long})),
        ] {
            assert_eq!(
                verify_device_signature(value).err(),
                Some(FORBIDDEN_MANIFEST),
                "{label}"
            );
        }
    }
    #[test]
    fn rejects_missing_truncated_tampered_and_oversized_payload() {
        let (manifest, _, _, payload) = fixture();
        assert_eq!(
            verify(&manifest, None).err(),
            Some(LicenseError::BadRequest("tdfPayload is required"))
        );
        assert!(verify(&manifest, Some(&payload[..payload.len() - 1])).is_err());
        for index in [0, 12, payload.len() - 1] {
            let mut tampered = payload.clone();
            tampered[index] ^= 1;
            assert!(verify(&manifest, Some(&tampered)).is_err());
        }
        assert!(verify(&manifest, Some(&vec![0; MAX_PLAINTEXT + 29])).is_err());
    }
    fn retired_key() -> RsaPrivateKey {
        RsaPrivateKey::from_pkcs8_pem(&fixtures().envelope_retired_key_pem).unwrap()
    }
    fn with_kid(manifest: &Value, kid: Value) -> Value {
        let mut m = manifest.clone();
        m["encryptionInformation"]["keyAccess"][0]["kid"] = kid;
        m
    }
    #[test]
    fn kid_is_the_public_key_fingerprint() {
        let keys = envelope_keys();
        // The packager's openssl one-liner derives the same kid.
        assert_eq!(keys.current_kid(), fixtures().envelope_kid);
        assert_eq!(keys.current_kid().len(), 32);
    }
    #[test]
    fn kid_selects_the_current_or_a_retired_key() {
        let (manifest, _, _, payload) = fixture();
        let id = json!(kid(&RsaPublicKey::from(&key())).unwrap());
        // The fixture is wrapped to key(): current here...
        assert!(verify(&with_kid(&manifest, id.clone()), Some(&payload)).is_ok());
        // ...and retired after a rotation to another current key.
        let rotated = EnvelopeKeys::new(retired_key(), vec![key()]).unwrap();
        assert!(verify_with(&with_kid(&manifest, id), Some(&payload), &rotated).is_ok());
    }
    #[test]
    fn kid_less_key_access_uses_only_the_current_key() {
        let (manifest, _, _, payload) = fixture();
        assert!(verify(&manifest, Some(&payload)).is_ok());
        let rotated = EnvelopeKeys::new(retired_key(), vec![key()]).unwrap();
        assert!(verify_with(&manifest, Some(&payload), &rotated).is_err());
    }
    #[test]
    fn unknown_or_malformed_kid_is_refused() {
        let (manifest, _, _, payload) = fixture();
        let other = json!(kid(&RsaPublicKey::from(&retired_key())).unwrap());
        for (label, value) in [
            ("unloaded", other),
            ("empty", json!("")),
            ("null", Value::Null),
            ("number", json!(1)),
        ] {
            assert!(
                verify(&with_kid(&manifest, value), Some(&payload)).is_err(),
                "{label}"
            );
        }
    }
    #[test]
    fn a_key_configured_twice_is_refused() {
        assert!(EnvelopeKeys::new(key(), vec![key()]).is_err());
        assert!(EnvelopeKeys::new(key(), vec![retired_key()]).is_ok());
    }
    #[test]
    fn refused_without_a_ksm_envelope_key() {
        let (manifest, _, _, payload) = fixture();
        let err = check_manifest_with_payload(
            &serde_json::to_vec(&manifest).unwrap(),
            Some(&payload),
            Some(&kas_key()),
            None,
            &["https://platform.arkavo.net".into()],
        )
        .err();
        assert_eq!(
            err,
            Some(LicenseError::Forbidden(
                "key-envelope profile not configured"
            ))
        );
    }
    /// A DEK the platform KAS key can unwrap is one a viewer could rewrap
    /// themselves; only the KSM-only key is accepted.
    #[test]
    fn refuses_a_dek_wrapped_to_the_platform_kas_key() {
        let (mut manifest, _, _, payload) = fixture();
        let wrapped = RsaPublicKey::from(&kas_key())
            .encrypt_oaep_sha1(dek())
            .unwrap();
        manifest["encryptionInformation"]["keyAccess"][0]["wrappedKey"] =
            json!(STANDARD.encode(wrapped));
        assert!(verify(&manifest, Some(&payload)).is_err());
    }
    /// The fixture re-wrapped to an ML-KEM-1024 key, as new packages are.
    fn mlkem_manifest(manifest: &Value, key: &MlKemEnvelopeKey) -> Value {
        let mut m = manifest.clone();
        let kao = &mut m["encryptionInformation"]["keyAccess"][0];
        kao["type"] = json!("mlkem-wrapped");
        kao["wrappedKey"] = json!(STANDARD.encode(key.wrap(dek())));
        kao["kid"] = json!(kid_of_spki(key.spki_der()));
        m
    }
    /// ML-KEM current, the old RSA key retired.
    fn cutover_keys(mlkem: MlKemEnvelopeKey) -> EnvelopeKeys {
        EnvelopeKeys::with_keys(EnvelopeKey::MlKem(mlkem), vec![EnvelopeKey::Rsa(key())]).unwrap()
    }
    #[test]
    fn after_the_cutover_new_and_old_packages_both_open() {
        let (manifest, _, _, payload) = fixture();
        let mlkem = MlKemEnvelopeKey::generate();
        let new = mlkem_manifest(&manifest, &mlkem);
        let keys = cutover_keys(mlkem);
        assert_eq!(keys.current_alg(), "ML-KEM-1024");
        assert_eq!(keys.kids().count(), 2);
        assert!(
            keys.current_public_pem()
                .unwrap()
                .starts_with("-----BEGIN PUBLIC KEY-----\nMIIGMjAL")
        );
        let tracks = |r: Result<CheckedPolicy, LicenseError>| match r.unwrap().keys {
            PolicyKeys::Components(t) => t.into_iter().map(|c| c.key).collect::<Vec<_>>(),
            _ => panic!("expected components"),
        };
        assert_eq!(
            tracks(verify_with(&new, Some(&payload), &keys)),
            [[1; 16], [2; 16]]
        );
        // Packages made before the cutover: kid-less, and with the RSA kid.
        assert!(verify_with(&manifest, Some(&payload), &keys).is_ok());
        let rsa_kid = json!(kid(&RsaPublicKey::from(&key())).unwrap());
        assert!(verify_with(&with_kid(&manifest, rsa_kid), Some(&payload), &keys).is_ok());
    }
    #[test]
    fn mlkem_key_access_needs_its_own_key_and_kid() {
        let (manifest, _, _, payload) = fixture();
        let mlkem = MlKemEnvelopeKey::generate();
        let mlkem_kid = json!(kid_of_spki(mlkem.spki_der()));
        let new = mlkem_manifest(&manifest, &mlkem);
        let stranger = mlkem_manifest(&manifest, &MlKemEnvelopeKey::generate());
        let keys = cutover_keys(mlkem);
        let rsa_kid = json!(kid(&RsaPublicKey::from(&key())).unwrap());
        let mut no_kid = new.clone();
        no_kid["encryptionInformation"]["keyAccess"][0]
            .as_object_mut()
            .unwrap()
            .remove("kid");
        let mut other_kas = new.clone();
        other_kas["encryptionInformation"]["keyAccess"][0]["url"] = json!("https://evil.example");
        let mut truncated = new.clone();
        let der = STANDARD
            .decode(
                new["encryptionInformation"]["keyAccess"][0]["wrappedKey"]
                    .as_str()
                    .unwrap(),
            )
            .unwrap();
        truncated["encryptionInformation"]["keyAccess"][0]["wrappedKey"] =
            json!(STANDARD.encode(&der[..der.len() - 1]));
        let mut unknown_type = new.clone();
        unknown_type["encryptionInformation"]["keyAccess"][0]["type"] = json!("ec-wrapped");
        for (label, bad) in [
            ("no kid", no_kid),
            ("RSA kid on an ML-KEM key access", with_kid(&new, rsa_kid)),
            (
                "ML-KEM kid on an RSA key access",
                with_kid(&manifest, mlkem_kid),
            ),
            ("wrapped to another ML-KEM key", stranger),
            ("another KAS", other_kas),
            ("truncated envelope", truncated),
            ("unknown type", unknown_type),
        ] {
            assert!(verify_with(&bad, Some(&payload), &keys).is_err(), "{label}");
        }
        // Without an ML-KEM key, new packages are refused.
        assert!(verify(&new, Some(&payload)).is_err());
    }
    #[test]
    fn the_same_mlkem_key_twice_is_refused() {
        let mlkem = MlKemEnvelopeKey::generate();
        let copy = mlkem.duplicate();
        assert!(
            EnvelopeKeys::with_keys(EnvelopeKey::MlKem(mlkem), vec![EnvelopeKey::MlKem(copy)])
                .is_err()
        );
        let mlkem = MlKemEnvelopeKey::generate();
        let spki_kid = kid_of_spki(mlkem.spki_der());
        let keys = cutover_keys(mlkem);
        assert_eq!(keys.current_kid(), spki_kid);
        assert_eq!(keys.rsa_keys().count(), 1);
    }
    #[test]
    fn an_uppercase_policy_uuid_is_accepted_and_lowercased() {
        let uuid = "3f1c9e2a-7b4d-4e8f-9a21-5c6d7e8f9a0b";
        let (mut manifest, mut policy, mut envelope, _) = fixture();
        policy["uuid"] = json!(uuid.to_uppercase());
        envelope["contentKeyId"] = json!(uuid.to_uppercase());
        bind(&mut manifest, &policy);
        let payload = seal(&mut manifest, &envelope);
        assert_eq!(verify(&manifest, Some(&payload)).unwrap().policy_uuid, uuid);
    }

    #[test]
    fn refuses_non_canonical_policy_uuids() {
        let uuid = "3f1c9e2a-7b4d-4e8f-9a21-5c6d7e8f9a0b";
        for (label, variant) in [
            ("urn", format!("urn:uuid:{uuid}")),
            ("braced", format!("{{{uuid}}}")),
            ("simple", uuid.replace('-', "")),
        ] {
            let (mut manifest, mut policy, mut envelope, _) = fixture();
            policy["uuid"] = json!(variant);
            envelope["contentKeyId"] = json!(variant);
            bind(&mut manifest, &policy);
            let payload = seal(&mut manifest, &envelope);
            assert!(verify(&manifest, Some(&payload)).is_err(), "{label}");
        }
    }
    #[test]
    fn payload_url_is_any_root_level_entry() {
        let (manifest, _, _, payload) = fixture();
        for good in ["0.payload", "payload.bin", "1.payload"] {
            let mut m = manifest.clone();
            m["payload"]["url"] = json!(good);
            assert!(verify(&m, Some(&payload)).is_ok(), "{good}");
        }
        for (label, bad) in [
            ("empty", json!("")),
            ("dot", json!(".")),
            ("dotdot", json!("..")),
            ("nested", json!("a/0.payload")),
            ("backslash", json!("a\\0.payload")),
            ("manifest", json!("manifest.json")),
            ("hls", json!("master.m3u8")),
            ("segment", json!("video-segment0.m4s")),
            ("long", json!("a".repeat(256))),
            ("number", json!(0)),
        ] {
            let mut m = manifest.clone();
            m["payload"]["url"] = bad;
            assert!(verify(&m, Some(&payload)).is_err(), "{label}");
        }
    }
    #[test]
    fn binds_the_session_to_the_policy() {
        let (manifest, _, _, payload) = fixture();
        let policy = verify(&manifest, Some(&payload)).unwrap();
        assert!(policy.session_bound);
        assert_eq!(policy.policy_uuid, "3f1c9e2a-7b4d-4e8f-9a21-5c6d7e8f9a0b");
    }
    #[test]
    fn rejects_invalid_standard_manifest_fields() {
        let (manifest, _, _, payload) = fixture();
        for (pointer, value) in [
            ("/schemaVersion", json!("4.2.2")),
            ("/payload/url", json!("a/0.payload")),
            (
                "/encryptionInformation/method/algorithm",
                json!("AES-128-CBC"),
            ),
            (
                "/encryptionInformation/integrityInformation/rootSignature/sig",
                json!(STANDARD.encode([0; 32])),
            ),
            (
                "/encryptionInformation/integrityInformation/segmentSizeDefault",
                json!(1),
            ),
            (
                "/encryptionInformation/integrityInformation/segments/0/segmentSize",
                json!(1),
            ),
            (
                "/encryptionInformation/keyAccess/0/policyBinding/hash",
                json!(STANDARD.encode([0; 32])),
            ),
        ] {
            let mut bad = manifest.clone();
            *bad.pointer_mut(pointer).unwrap() = value;
            assert!(verify(&bad, Some(&payload)).is_err(), "{pointer}");
        }
        let mut bad = manifest.clone();
        bad["encryptionInformation"]["keyAccess"][0]["encryptedMetadata"] = json!("plaintext");
        assert!(verify(&bad, Some(&payload)).is_err());
        let mut bad = manifest.clone();
        let kao = bad["encryptionInformation"]["keyAccess"][0].clone();
        bad["encryptionInformation"]["keyAccess"]
            .as_array_mut()
            .unwrap()
            .push(kao);
        assert!(verify(&bad, Some(&payload)).is_err());
    }
    #[test]
    fn authenticated_envelope_must_match_bound_policy() {
        let (manifest, _, envelope, _) = fixture();
        for (pointer, value) in [
            ("/profile", json!("unsupported")),
            ("/contentKeyId", json!("different")),
            ("/tracks/0/id", json!("audio")),
            ("/tracks/0/key", json!(STANDARD.encode([9; 16]))),
            ("/tracks/0/iv", json!(STANDARD.encode([9; 16]))),
            ("/files/0/sha256", json!(STANDARD.encode([9; 32]))),
        ] {
            let mut bad = manifest.clone();
            let mut altered = envelope.clone();
            *altered.pointer_mut(pointer).unwrap() = value;
            let payload = seal(&mut bad, &altered);
            assert!(verify(&bad, Some(&payload)).is_err(), "{pointer}");
        }
    }
    #[test]
    fn inventory_refuses_unsafe_names_and_unknown_profile() {
        let (mut manifest, mut policy, mut envelope, _) = fixture();
        policy["arkavo:media"][0]["name"] = json!("../master.m3u8");
        envelope["files"] = policy["arkavo:media"].clone();
        bind(&mut manifest, &policy);
        let payload = seal(&mut manifest, &envelope);
        assert!(verify(&manifest, Some(&payload)).is_err());
        for bad in [
            "../video.m3u8",
            "video-segment00.m4s",
            "video-segment4093.m4s",
            "evil.mp4",
        ] {
            assert!(!safe_name(bad));
        }
        for good in [
            "master.m3u8",
            "video.m3u8",
            "audio-init.mp4",
            "video-segment4092.m4s",
        ] {
            assert!(safe_name(good));
        }
        policy["arkavo:fpsProfile"] = json!("unknown");
        bind(&mut manifest, &policy);
        assert!(verify(&manifest, Some(&payload)).is_err());
    }
}
