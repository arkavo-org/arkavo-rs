//! What a person signs with their Arkavo passkey, as Creator signs a catalog
//! (tdf-iroh-s3 `catalog_v2`): a WebAuthn assertion whose challenge is the
//! SHA-256 of the signed bytes, and identity's COSE_Sign1 statement of which
//! account the passkey belongs to (authnz-rs
//! `docs/passkey-credential-attestation.md`).

use crate::modules::authzen::cose_keys::{CoseKeyCache, p256_from_cose_key};
use crate::modules::authzen::cwt_verify::VerifyError;
use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ciborium::value::Value;
use coset::{AsCborValue, CborSerializable, TaggedCborSerializable};
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, VerifyingKey};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::time::Duration;

pub const CREDENTIAL_CONTENT_TYPE: &str = "application/arkavo-passkey-credential+cbor";
const CREDENTIAL_TYP: &str = "arkavo-passkey-credential";

const MAX_CREDENTIAL_ID_BYTES: usize = 1023;
const MAX_AUTHENTICATOR_DATA_BYTES: usize = 4096;
const MAX_CLIENT_DATA_BYTES: usize = 4096;
const MAX_SIGNATURE_BYTES: usize = 80;
/// An ML-DSA-87 attestation is about 5 KB; identity guarantees 8,192 at most.
const MAX_ATTESTATION_BYTES: usize = 16384;

/// WebAuthn authenticator data flags (WebAuthn L2 §6.1).
const FLAG_UP: u8 = 0x01;
const FLAG_UV: u8 = 0x04;
/// Clock skew allowed on the attestation's `iat`.
const SKEW_SECS: i64 = 60;
const STATUS_TIMEOUT: Duration = Duration::from_secs(5);

/// The signature as carried. Every binary field is unpadded base64url.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PasskeySignature {
    pub assertion: Assertion,
    pub credential: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Assertion {
    #[serde(rename = "credentialId")]
    pub credential_id: String,
    #[serde(rename = "authenticatorData")]
    pub authenticator_data: String,
    #[serde(rename = "clientDataJSON")]
    pub client_data_json: String,
    pub signature: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PasskeyError {
    /// The signature does not hold.
    Invalid(String),
    /// It holds, but the passkey is another account's or was revoked.
    Refused(&'static str),
    /// identity could not be asked.
    Unavailable(String),
}

fn invalid(reason: impl Into<String>) -> PasskeyError {
    PasskeyError::Invalid(reason.into())
}

/// Whether identity still stands behind a passkey.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Status {
    /// Held by this account.
    Held(String),
    /// Revoked, or never attested.
    Gone,
}

#[async_trait]
pub trait CredentialStatus: Send + Sync {
    /// `credential_id` is unpadded base64url. `Err`: no answer.
    async fn status(&self, credential_id: &str) -> Result<Status, String>;
}

/// `GET {identity}/passkeys/credentials/{id}/status`, public.
pub struct IdentityStatus {
    base: String,
    http: reqwest::Client,
}

impl IdentityStatus {
    pub fn new(issuer: &str) -> Self {
        Self {
            base: issuer.trim_end_matches('/').to_string(),
            http: crate::modules::http_client::builder()
                .timeout(STATUS_TIMEOUT)
                .build()
                .expect("reqwest client"),
        }
    }
}

#[async_trait]
impl CredentialStatus for IdentityStatus {
    async fn status(&self, credential_id: &str) -> Result<Status, String> {
        #[derive(Deserialize)]
        struct Answer {
            sub: String,
            revoked: bool,
        }
        let url = format!("{}/passkeys/credentials/{credential_id}/status", self.base);
        let res = self
            .http
            .get(url)
            .send()
            .await
            .map_err(|e| e.without_url().to_string())?;
        match res.status().as_u16() {
            200 => {
                let a: Answer = res.json().await.map_err(|e| e.without_url().to_string())?;
                Ok(if a.revoked {
                    Status::Gone
                } else {
                    Status::Held(a.sub)
                })
            }
            404 => Ok(Status::Gone),
            code => Err(format!("HTTP {code}")),
        }
    }
}

/// Checks signatures made at one relying party.
pub struct PasskeyVerifier {
    /// `https://identity.arkavo.net`: the attestation's `iss` and the origin.
    issuer: String,
    /// `identity.arkavo.net`.
    rp_id: String,
    status: Box<dyn CredentialStatus>,
}

/// identity's attestation, after its signature verified.
#[derive(Debug, Clone)]
struct Credential {
    sub: String,
    credential_id: Vec<u8>,
    public_key: VerifyingKey,
    rp_id: String,
    iss: String,
    iat: i64,
}

fn b64(field: &str, value: &str, max: usize) -> Result<Vec<u8>, PasskeyError> {
    // A decoded length of at most `max` needs at most 4/3 of it encoded.
    if value.len() > max.div_ceil(3) * 4 {
        return Err(invalid(format!("{field} too large")));
    }
    let bytes = URL_SAFE_NO_PAD
        .decode(value)
        .map_err(|_| invalid(format!("{field} is not unpadded base64url")))?;
    if bytes.is_empty() || bytes.len() > max {
        return Err(invalid(format!("{field} must be 1-{max} bytes")));
    }
    Ok(bytes)
}

impl PasskeyVerifier {
    pub fn new(issuer: &str, status: Box<dyn CredentialStatus>) -> Result<Self, String> {
        let issuer = issuer.trim_end_matches('/').to_string();
        let rp_id = url::Url::parse(&issuer)
            .ok()
            .and_then(|u| u.host_str().map(str::to_string))
            .ok_or_else(|| format!("no host in the identity URL {issuer}"))?;
        Ok(Self {
            issuer,
            rp_id,
            status,
        })
    }

    /// Verify that `account` signed `signed` with a passkey identity attests
    /// and has not revoked: the attestation, its account and passkey, the
    /// assertion, then identity's status. `keys` is identity's key set.
    pub async fn verify(
        &self,
        signed: &[u8],
        signature: &PasskeySignature,
        account: &str,
        keys: &CoseKeyCache,
        now: i64,
    ) -> Result<(), PasskeyError> {
        let credential_id = self.signed(signed, signature, account, keys, now).await?;
        self.held(&credential_id, account).await
    }

    /// The part of [`Self::verify`] that needs only identity's key set. Answers
    /// with the passkey's credential ID, for [`Self::held`].
    pub async fn signed(
        &self,
        signed: &[u8],
        signature: &PasskeySignature,
        account: &str,
        keys: &CoseKeyCache,
        now: i64,
    ) -> Result<Vec<u8>, PasskeyError> {
        let attestation = b64("credential", &signature.credential, MAX_ATTESTATION_BYTES)?;
        let credential = self.credential(&attestation, keys, now).await?;
        let credential_id = b64(
            "assertion.credentialId",
            &signature.assertion.credential_id,
            MAX_CREDENTIAL_ID_BYTES,
        )?;
        if credential_id != credential.credential_id {
            return Err(invalid(
                "assertion credentialId does not match the attested credential",
            ));
        }
        self.assertion(signed, &signature.assertion, &credential.public_key)?;
        if credential.sub != account {
            return Err(PasskeyError::Refused("the passkey is another account's"));
        }
        Ok(credential_id)
    }

    /// Whether `account` still holds the passkey, by identity.
    pub async fn held(&self, credential_id: &[u8], account: &str) -> Result<(), PasskeyError> {
        // Encoded again rather than passed on: only base64url reaches the URL.
        match self
            .status
            .status(&URL_SAFE_NO_PAD.encode(credential_id))
            .await
        {
            Ok(Status::Held(sub)) if sub == account => Ok(()),
            Ok(_) => Err(PasskeyError::Refused("the passkey was revoked")),
            Err(e) => Err(PasskeyError::Unavailable(format!("passkey status: {e}"))),
        }
    }

    /// identity's COSE_Sign1 attestation (tagged 18 or untagged).
    async fn credential(
        &self,
        bytes: &[u8],
        keys: &CoseKeyCache,
        now: i64,
    ) -> Result<Credential, PasskeyError> {
        let sign1 = if bytes.first() == Some(&0xD2) {
            coset::CoseSign1::from_tagged_slice(bytes)
        } else {
            coset::CoseSign1::from_slice(bytes)
        }
        .map_err(|_| invalid("credential is not a COSE_Sign1"))?;
        let header = &sign1.protected.header;
        // Keeps a CWT, signed with the same keys, from passing.
        if header.content_type != Some(coset::ContentType::Text(CREDENTIAL_CONTENT_TYPE.into())) {
            return Err(invalid(format!(
                "credential content type must be \"{CREDENTIAL_CONTENT_TYPE}\""
            )));
        }
        if !header.crit.is_empty() {
            return Err(invalid("credential has critical headers"));
        }
        let key = keys.resolve(&header.key_id).await.map_err(|e| match e {
            VerifyError::KeySet => PasskeyError::Unavailable("identity's key set".into()),
            _ => invalid("credential signed by an unknown key"),
        })?;
        key.verify_sign1(&sign1).map_err(|e| match e {
            VerifyError::UnsupportedAlg => invalid("credential alg is not its key's"),
            _ => invalid("credential signature does not verify"),
        })?;
        let payload = sign1
            .payload
            .as_deref()
            .ok_or_else(|| invalid("credential has no payload"))?;
        let credential = parse_credential(payload).map_err(invalid)?;
        if credential.iss != self.issuer {
            return Err(invalid("credential issuer mismatch"));
        }
        if credential.rp_id != self.rp_id {
            return Err(invalid("credential rpId is not this relying party"));
        }
        if credential.iat > now.saturating_add(SKEW_SECS) {
            return Err(invalid("credential issued in the future"));
        }
        Ok(credential)
    }

    /// The WebAuthn assertion over `signed` (WebAuthn L2 §7.2, the steps that
    /// apply to a stored-key check). The signature counter is ignored: synced
    /// passkeys report 0.
    fn assertion(
        &self,
        signed: &[u8],
        assertion: &Assertion,
        key: &VerifyingKey,
    ) -> Result<(), PasskeyError> {
        let auth_data = b64(
            "assertion.authenticatorData",
            &assertion.authenticator_data,
            MAX_AUTHENTICATOR_DATA_BYTES,
        )?;
        let client_data = b64(
            "assertion.clientDataJSON",
            &assertion.client_data_json,
            MAX_CLIENT_DATA_BYTES,
        )?;
        let signature = b64(
            "assertion.signature",
            &assertion.signature,
            MAX_SIGNATURE_BYTES,
        )?;

        let cd: serde_json::Value = serde_json::from_slice(&client_data)
            .map_err(|_| invalid("clientDataJSON is not JSON"))?;
        let text = |k: &str| cd.get(k).and_then(|v| v.as_str());
        if text("type") != Some("webauthn.get") {
            return Err(invalid("clientDataJSON type must be webauthn.get"));
        }
        let challenge = text("challenge")
            .and_then(|c| URL_SAFE_NO_PAD.decode(c).ok())
            .ok_or_else(|| invalid("clientDataJSON challenge missing or not base64url"))?;
        if challenge != Sha256::digest(signed).as_slice() {
            return Err(invalid(
                "assertion challenge is not SHA-256 of the signed bytes",
            ));
        }
        if text("origin") != Some(self.issuer.as_str()) {
            return Err(invalid("clientDataJSON origin is not this relying party"));
        }
        if !matches!(
            cd.get("crossOrigin"),
            None | Some(serde_json::Value::Bool(false))
        ) {
            return Err(invalid("cross-origin assertions are refused"));
        }

        // rpIdHash (32) | flags (1) | signCount (4) | extensions...
        if auth_data.len() < 37 {
            return Err(invalid("authenticatorData too short"));
        }
        if auth_data[..32] != Sha256::digest(self.rp_id.as_bytes())[..] {
            return Err(invalid(
                "authenticatorData rpIdHash is not this relying party",
            ));
        }
        if auth_data[32] & FLAG_UP == 0 || auth_data[32] & FLAG_UV == 0 {
            return Err(invalid(
                "assertion must have user presence and verification",
            ));
        }

        let signature = Signature::from_der(&signature)
            .map_err(|_| invalid("assertion signature is not DER ECDSA"))?;
        let mut data = auth_data;
        data.extend_from_slice(&Sha256::digest(&client_data));
        // `verify` hashes `data` with SHA-256 itself (ES256).
        key.verify(&data, &signature)
            .map_err(|_| invalid("assertion signature does not verify"))
    }
}

/// The attestation payload: a CBOR map with exactly the text keys `typ`,
/// `iss`, `sub`, `credentialId`, `publicKey`, `rpId` and `iat`.
fn parse_credential(payload: &[u8]) -> Result<Credential, String> {
    let value: Value =
        ciborium::de::from_reader(payload).map_err(|_| "credential payload is not CBOR")?;
    let Value::Map(entries) = value else {
        return Err("credential payload is not a map".into());
    };
    let mut seen = HashSet::new();
    let (mut typ, mut iss, mut sub, mut id, mut key, mut rp, mut iat) =
        (None, None, None, None, None, None, None);
    for (k, v) in entries {
        let Value::Text(k) = k else {
            return Err("credential keys must be text".into());
        };
        if !seen.insert(k.clone()) {
            return Err(format!("credential repeats {k}"));
        }
        match (k.as_str(), v) {
            ("typ", Value::Text(s)) => typ = Some(s),
            ("iss", Value::Text(s)) => iss = Some(s),
            ("sub", Value::Text(s)) => sub = Some(s),
            ("credentialId", Value::Bytes(b)) => id = Some(b),
            ("publicKey", m @ Value::Map(_)) => {
                let cose = coset::CoseKey::from_cbor_value(m)
                    .map_err(|_| "credential publicKey is not a COSE_Key")?;
                key = Some(
                    p256_from_cose_key(&cose).map_err(|e| format!("credential publicKey: {e}"))?,
                );
            }
            ("rpId", Value::Text(s)) => rp = Some(s),
            ("iat", Value::Integer(n)) => {
                iat = Some(i64::try_from(i128::from(n)).map_err(|_| "credential iat")?);
            }
            (other, _) => return Err(format!("credential has unexpected or mistyped {other}")),
        }
    }
    if typ.as_deref() != Some(CREDENTIAL_TYP) {
        return Err(format!("credential typ must be \"{CREDENTIAL_TYP}\""));
    }
    let missing = |name: &str| format!("credential is missing {name}");
    Ok(Credential {
        iss: iss.ok_or_else(|| missing("iss"))?,
        sub: sub
            .filter(|s| !s.is_empty())
            .ok_or_else(|| missing("sub"))?,
        credential_id: id
            .filter(|b| !b.is_empty())
            .ok_or_else(|| missing("credentialId"))?,
        public_key: key.ok_or_else(|| missing("publicKey"))?,
        rp_id: rp.ok_or_else(|| missing("rpId"))?,
        iat: iat.ok_or_else(|| missing("iat"))?,
    })
}

#[cfg(test)]
pub(crate) mod test_support {
    //! Signed fixtures: identity's key, a passkey, and signatures built from
    //! them the way the apps and authnz-rs build them.
    use super::*;
    use crate::modules::authzen::cwt_verify::test_support::keypair;
    use coset::{CoseSign1Builder, HeaderBuilder, iana};
    use p256::ecdsa::SigningKey;
    use p256::ecdsa::signature::Signer;
    use serde_json::json;
    use std::sync::{Arc, Mutex};

    pub const ISS: &str = "https://identity.arkavo.net";
    pub const RP: &str = "identity.arkavo.net";
    pub const KID: &[u8] = b"kid-1";
    pub const CREDENTIAL_ID: &[u8] = b"cred-1";

    pub fn passkey(seed: u8) -> SigningKey {
        SigningKey::from_slice(&[seed; 32]).unwrap()
    }

    /// Answers with whatever the test last set.
    #[derive(Clone)]
    pub struct FakeStatus(
        pub Arc<Mutex<Result<Status, String>>>,
        /// How often it was asked.
        pub Arc<std::sync::atomic::AtomicUsize>,
    );

    impl FakeStatus {
        pub fn held(sub: &str) -> Self {
            Self(
                Arc::new(Mutex::new(Ok(Status::Held(sub.into())))),
                Arc::default(),
            )
        }

        pub fn set(&self, answer: Result<Status, String>) {
            *self.0.lock().unwrap() = answer;
        }
    }

    #[async_trait]
    impl CredentialStatus for FakeStatus {
        async fn status(&self, _: &str) -> Result<Status, String> {
            self.1.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.0.lock().unwrap().clone()
        }
    }

    pub fn cose_key(vk: &VerifyingKey) -> Value {
        let point = vk.to_sec1_point(false);
        let int = |n: i64| Value::Integer(n.into());
        Value::Map(vec![
            (int(1), int(2)),
            (int(-1), int(1)),
            (int(-2), Value::Bytes(point.x().unwrap().to_vec())),
            (int(-3), Value::Bytes(point.y().unwrap().to_vec())),
        ])
    }

    /// The attestation payload; `extra` entries are appended as-is.
    pub fn credential_payload(
        sub: &str,
        key: &VerifyingKey,
        extra: Vec<(Value, Value)>,
    ) -> Vec<u8> {
        let text = |s: &str| Value::Text(s.into());
        let mut map = vec![
            (text("typ"), text(CREDENTIAL_TYP)),
            (text("iss"), text(ISS)),
            (text("sub"), text(sub)),
            (text("credentialId"), Value::Bytes(CREDENTIAL_ID.to_vec())),
            (text("publicKey"), cose_key(key)),
            (text("rpId"), text(RP)),
            (text("iat"), Value::Integer(1_700_000_000.into())),
        ];
        map.extend(extra);
        let mut out = Vec::new();
        ciborium::ser::into_writer(&Value::Map(map), &mut out).unwrap();
        out
    }

    /// A COSE_Sign1 over `payload`, tagged 18.
    pub fn sign_credential(
        payload: Vec<u8>,
        signer: &SigningKey,
        kid: &[u8],
        content_type: Option<&str>,
    ) -> Vec<u8> {
        let mut protected = HeaderBuilder::new()
            .algorithm(iana::Algorithm::ES256)
            .key_id(kid.to_vec());
        if let Some(ct) = content_type {
            protected = protected.content_type(ct.to_string());
        }
        CoseSign1Builder::new()
            .protected(protected.build())
            .payload(payload)
            .create_signature(b"", |data| {
                let sig: Signature = signer.sign(data);
                sig.to_bytes().to_vec()
            })
            .build()
            .to_tagged_vec()
            .unwrap()
    }

    /// identity's attestation that passkey `seed` belongs to `sub`.
    pub fn attestation(sub: &str, seed: u8) -> Vec<u8> {
        sign_credential(
            credential_payload(sub, passkey(seed).verifying_key(), vec![]),
            &keypair().0,
            KID,
            Some(CREDENTIAL_CONTENT_TYPE),
        )
    }

    /// Fields of a passkey assertion, overridable per test.
    pub struct AssertionParts {
        pub client_data: Vec<u8>,
        pub auth_data: Vec<u8>,
    }

    impl AssertionParts {
        pub fn over(signed: &[u8]) -> Self {
            let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(signed));
            let client_data = format!(
                r#"{{"type":"webauthn.get","challenge":"{challenge}","origin":"https://{RP}"}}"#
            )
            .into_bytes();
            let mut auth_data = Sha256::digest(RP.as_bytes()).to_vec();
            auth_data.push(FLAG_UP | FLAG_UV);
            auth_data.extend_from_slice(&[0, 0, 0, 0]);
            Self {
                client_data,
                auth_data,
            }
        }

        pub fn sign(&self, key: &SigningKey, credential_id: &[u8]) -> Assertion {
            let mut data = self.auth_data.clone();
            data.extend_from_slice(&Sha256::digest(&self.client_data));
            let sig: Signature = key.sign(&data);
            Assertion {
                credential_id: URL_SAFE_NO_PAD.encode(credential_id),
                authenticator_data: URL_SAFE_NO_PAD.encode(&self.auth_data),
                client_data_json: URL_SAFE_NO_PAD.encode(&self.client_data),
                signature: URL_SAFE_NO_PAD.encode(sig.to_der().as_bytes()),
            }
        }
    }

    /// `sub`'s valid signature over `signed`.
    pub fn sign(sub: &str, signed: &[u8]) -> PasskeySignature {
        PasskeySignature {
            assertion: AssertionParts::over(signed).sign(&passkey(9), CREDENTIAL_ID),
            credential: URL_SAFE_NO_PAD.encode(attestation(sub, 9)),
        }
    }

    /// The signature as a report's assertion binding carries it.
    pub fn encode(s: &PasskeySignature) -> String {
        URL_SAFE_NO_PAD.encode(
            json!({
                "assertion": {
                    "credentialId": s.assertion.credential_id,
                    "authenticatorData": s.assertion.authenticator_data,
                    "clientDataJSON": s.assertion.client_data_json,
                    "signature": s.assertion.signature,
                },
                "credential": s.credential,
            })
            .to_string(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::*;
    use super::*;
    use crate::modules::authzen::cwt_verify::test_support::keypair;

    const NOW: i64 = 1_800_000_000;
    const SIGNED: &[u8] = br#"{"schema":"x"}"#;

    fn keys() -> CoseKeyCache {
        CoseKeyCache::with_static_keys(vec![(KID.to_vec(), keypair().1)])
    }

    async fn verify_with(
        s: &PasskeySignature,
        status: Result<Status, String>,
    ) -> Result<(), PasskeyError> {
        let fake = FakeStatus::held("u1");
        fake.set(status);
        PasskeyVerifier::new(ISS, Box::new(fake))
            .unwrap()
            .verify(SIGNED, s, "u1", &keys(), NOW)
            .await
    }

    async fn verify(s: &PasskeySignature) -> Result<(), PasskeyError> {
        verify_with(s, Ok(Status::Held("u1".into()))).await
    }

    async fn reason(s: &PasskeySignature) -> String {
        match verify(s).await {
            Err(PasskeyError::Invalid(why)) => why,
            other => panic!("expected Invalid, got {other:?}"),
        }
    }

    fn with_assertion(edit: impl FnOnce(&mut AssertionParts)) -> PasskeySignature {
        let mut parts = AssertionParts::over(SIGNED);
        edit(&mut parts);
        PasskeySignature {
            assertion: parts.sign(&passkey(9), CREDENTIAL_ID),
            ..sign("u1", SIGNED)
        }
    }

    fn with_credential(bytes: Vec<u8>) -> PasskeySignature {
        PasskeySignature {
            credential: URL_SAFE_NO_PAD.encode(bytes),
            ..sign("u1", SIGNED)
        }
    }

    fn payload(extra: Vec<(Value, Value)>) -> Vec<u8> {
        credential_payload("u1", passkey(9).verifying_key(), extra)
    }

    fn signed_payload(payload: Vec<u8>) -> PasskeySignature {
        with_credential(sign_credential(
            payload,
            &keypair().0,
            KID,
            Some(CREDENTIAL_CONTENT_TYPE),
        ))
    }

    #[tokio::test]
    async fn a_valid_chain_verifies() {
        verify(&sign("u1", SIGNED)).await.unwrap();
        // Untagged, and with extension data after the counter.
        let tagged = attestation("u1", 9);
        assert_eq!(tagged[0], 0xD2);
        verify(&with_credential(tagged[1..].to_vec()))
            .await
            .unwrap();
        verify(&with_assertion(|p| p.auth_data.push(0xA0)))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn another_accounts_or_a_revoked_passkey_is_refused() {
        let other = sign("u2", SIGNED);
        assert!(matches!(
            verify(&other).await,
            Err(PasskeyError::Refused(_))
        ));
        let mine = sign("u1", SIGNED);
        for status in [Status::Gone, Status::Held("u2".into())] {
            assert!(matches!(
                verify_with(&mine, Ok(status)).await,
                Err(PasskeyError::Refused(_))
            ));
        }
        assert!(matches!(
            verify_with(&mine, Err("HTTP 429".into())).await,
            Err(PasskeyError::Unavailable(_))
        ));
    }

    #[tokio::test]
    async fn the_assertion_must_be_by_the_attested_passkey() {
        let mut s = sign("u1", SIGNED);
        s.assertion.credential_id = URL_SAFE_NO_PAD.encode(b"cred-2");
        assert!(reason(&s).await.contains("credentialId"));
        let mut s = sign("u1", SIGNED);
        s.assertion = AssertionParts::over(SIGNED).sign(&passkey(10), CREDENTIAL_ID);
        assert!(reason(&s).await.contains("signature does not verify"));
    }

    #[tokio::test]
    async fn client_data_is_checked() {
        let good = String::from_utf8(AssertionParts::over(SIGNED).client_data).unwrap();
        for (from, to, want) in [
            (
                "https://identity.arkavo.net",
                "https://evil.example",
                "origin",
            ),
            ("webauthn.get", "webauthn.create", "type"),
            ("\"}", "\",\"crossOrigin\":true}", "cross-origin"),
            ("\"}", "\",\"crossOrigin\":\"no\"}", "cross-origin"),
        ] {
            let bad = good.replacen(from, to, 1);
            assert_ne!(bad, good);
            let s = with_assertion(|p| p.client_data = bad.into_bytes());
            assert!(reason(&s).await.contains(want), "{want}");
        }
        let s = with_assertion(|p| *p = AssertionParts::over(b"other"));
        assert!(reason(&s).await.contains("challenge"));
    }

    #[tokio::test]
    async fn rp_id_hash_and_flags_are_checked() {
        let s = with_assertion(|p| p.auth_data[0] ^= 1);
        assert!(reason(&s).await.contains("rpIdHash"));
        for flags in [FLAG_UP, FLAG_UV] {
            let s = with_assertion(|p| p.auth_data[32] = flags);
            assert!(reason(&s).await.contains("user presence"));
        }
        let s = with_assertion(|p| p.auth_data.truncate(36));
        assert!(reason(&s).await.contains("too short"));
    }

    #[tokio::test]
    async fn a_raw_signature_is_not_der() {
        let mut s = sign("u1", SIGNED);
        let der = URL_SAFE_NO_PAD.decode(&s.assertion.signature).unwrap();
        let raw = Signature::from_der(&der).unwrap().to_bytes();
        s.assertion.signature = URL_SAFE_NO_PAD.encode(raw);
        assert!(reason(&s).await.contains("DER"));
    }

    #[tokio::test]
    async fn the_attestation_must_be_identitys() {
        let ct = Some(CREDENTIAL_CONTENT_TYPE);
        let forged = sign_credential(payload(vec![]), &passkey(3), KID, ct);
        assert!(reason(&with_credential(forged)).await.contains("signature"));
        let unknown = sign_credential(payload(vec![]), &keypair().0, b"other", ct);
        assert!(
            reason(&with_credential(unknown))
                .await
                .contains("unknown key")
        );
        for ct in [None, Some("application/cwt")] {
            let s = sign_credential(payload(vec![]), &keypair().0, KID, ct);
            assert!(reason(&with_credential(s)).await.contains("content type"));
        }
    }

    #[tokio::test]
    async fn the_attestation_payload_is_strict() {
        let text = |s: &str| Value::Text(s.into());
        let extra = payload(vec![(text("exp"), Value::Integer(1.into()))]);
        assert!(reason(&signed_payload(extra)).await.contains("exp"));
        let dup = payload(vec![(text("sub"), text("u1"))]);
        assert!(reason(&signed_payload(dup)).await.contains("repeats"));
        let mut cwt = Vec::new();
        ciborium::ser::into_writer(
            &Value::Map(vec![(Value::Integer(1.into()), text(ISS))]),
            &mut cwt,
        )
        .unwrap();
        assert!(reason(&signed_payload(cwt)).await.contains("text"));
    }

    /// authnz-rs's golden attestation (`golden_vector` in its
    /// `src/credential_attestation.rs`): bytes from its real encoder. The
    /// attested key is the scalar 0x07….
    const GOLDEN: &str = "d2845846a3012603782a6170706c69636174696f6e2f61726b61766f2d706173736b65792d63726564656e7469616c2b63626f72045461726b61766f2d666978747572652d6b69642d31a0590100a763747970781961726b61766f2d706173736b65792d63726564656e7469616c63697373781b68747470733a2f2f6964656e746974792e61726b61766f2e6e657463737562782430613162326333642d303030302d343030302d383030302d3030303030303030303030316c63726564656e7469616c496450000102030405060708090a0b0c0d0e0f697075626c69634b6579a4010220012158201e18532fd4754c02f3041d9c75ceb33b83ffd81ac7ce4fe882ccb1c98bc5896e225820a46c311c4e2ff40dd96a3653e6e45445d32dfe486eced75c7a90c6a18881c0a36472704964736964656e746974792e61726b61766f2e6e6574636961741a68e778005840f568be35ab831986618bee8fc0b863cbb02169a3b8e870cc4a02a96982387707e21a8551a68a3f9c7349042b24bde95cba23692298a8df9760407c49d5821557";
    const GOLDEN_KEY: &str = "043ad3861a95621392516bb593ef05583ed2e5866f5cb6260a3017237fd89b90afd0961c7e37075a6791a39c61f56295b02b6d26567b615e60aa41ee1c8e83388d";

    #[tokio::test]
    async fn authnz_rs_golden_attestation_verifies() {
        const SUB: &str = "0a1b2c3d-0000-4000-8000-000000000001";
        let vk = VerifyingKey::from_sec1_bytes(&hex::decode(GOLDEN_KEY).unwrap()).unwrap();
        let keys = CoseKeyCache::with_static_keys(vec![(b"arkavo-fixture-kid-1".to_vec(), vk)]);
        let id: Vec<u8> = (0u8..16).collect();
        let v = PasskeyVerifier::new(ISS, Box::new(FakeStatus::held(SUB))).unwrap();
        let mut bytes = hex::decode(GOLDEN).unwrap();
        let mut s = PasskeySignature {
            assertion: AssertionParts::over(SIGNED).sign(&passkey(7), &id),
            credential: URL_SAFE_NO_PAD.encode(&bytes),
        };
        v.verify(SIGNED, &s, SUB, &keys, NOW).await.unwrap();
        *bytes.last_mut().unwrap() ^= 1;
        s.credential = URL_SAFE_NO_PAD.encode(&bytes);
        assert!(v.verify(SIGNED, &s, SUB, &keys, NOW).await.is_err());
    }

    /// The attestation under identity's ML-DSA-87 key, past the old 4 KB cap.
    /// The passkey itself stays P-256.
    #[tokio::test]
    async fn an_ml_dsa_87_attestation_verifies() {
        use crate::modules::authzen::identity_key::test_support::{PQ_KID, ml_dsa_keypair, resign};
        let sign1 = coset::CoseSign1::from_tagged_slice(&attestation("u1", 9)).unwrap();
        let credential = resign(sign1).to_tagged_vec().unwrap();
        assert!(credential.len() > 4096);
        let s = PasskeySignature {
            credential: URL_SAFE_NO_PAD.encode(credential),
            ..sign("u1", SIGNED)
        };
        let check = |keys: CoseKeyCache, s: PasskeySignature| async move {
            PasskeyVerifier::new(ISS, Box::new(FakeStatus::held("u1")))
                .unwrap()
                .verify(SIGNED, &s, "u1", &keys, NOW)
                .await
        };
        let pq = CoseKeyCache::with_static_keys(vec![(PQ_KID.to_vec(), ml_dsa_keypair().1)]);
        assert_eq!(check(pq, s.clone()).await, Ok(()));
        // The same kid naming an ES256 key.
        let es = CoseKeyCache::with_static_keys(vec![(PQ_KID.to_vec(), keypair().1)]);
        assert_eq!(
            check(es, s).await,
            Err(invalid("credential alg is not its key's"))
        );
    }
}
