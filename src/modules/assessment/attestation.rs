//! The record's attestation token, behind a trait. The implementation here
//! follows identity's assessment-record token contract (authnz-rs #195):
//! identity verifies Creator's App Attest assertion over one record digest and
//! mints a 5-minute CWT with content type `application/arkavo-assessment+cwt`,
//! which no other verifier accepts.

use crate::modules::authzen::cose_keys::CoseKeyCache;
use crate::modules::authzen::cwt_subject::Aud;
use crate::modules::authzen::cwt_verify::{
    VerifyError, VerifyOpts, header_kid, verify_content_typed_header_token,
};
use async_trait::async_trait;
use ciborium::value::Value;

/// The COSE content type (label 3) of an assessment-record token.
pub const RECORD_TOKEN_CONTENT_TYPE: &str = "application/arkavo-assessment+cwt";
/// `exp` is `iat` + 300.
pub const MAX_LIFETIME_SECS: u64 = 300;
const CTI_BYTES: usize = 16;

/// What a verified token says about the record's producer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attested {
    /// The account, a bare UUID.
    pub sub: String,
    /// `arkavo_device.device_id`: the App Attest key id. Not compared yet.
    pub device_id: String,
    /// `arkavo_device.app_id_hash`: App Attest `rpIdHash`, 32 bytes. Not
    /// compared yet.
    pub app_id_hash: Vec<u8>,
    /// `production` or `development`.
    pub app_env: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttestError {
    /// 401 `invalid_token`.
    Invalid(&'static str),
    /// 503: identity's keys could not be read.
    Unavailable,
}

#[async_trait]
pub trait RecordAttestation: Send + Sync {
    /// Verifies `token` and that it names the record whose SHA-256 (over its
    /// canonical bytes) is `record_digest`. The caller compares the result
    /// with the record (`sub`) and requires `app_env == "production"`.
    async fn verify(
        &self,
        token: &str,
        record_digest: &[u8; 32],
        now: i64,
    ) -> Result<Attested, AttestError>;
}

/// Identity's assessment-record token: issuer `OIDC_ISSUER`, a key from
/// `{OIDC_ISSUER}/.well-known/cose-keys`, `aud` exactly `audience`.
pub struct IdentityRecordToken {
    pub keys: CoseKeyCache,
    pub issuer: String,
    pub audience: String,
}

#[async_trait]
impl RecordAttestation for IdentityRecordToken {
    async fn verify(
        &self,
        token: &str,
        record_digest: &[u8; 32],
        now: i64,
    ) -> Result<Attested, AttestError> {
        let kid = header_kid(token).map_err(|_| AttestError::Invalid("malformed token"))?;
        let key = match self.keys.resolve(&kid).await {
            Ok(k) => k,
            Err(VerifyError::KeySet) => return Err(AttestError::Unavailable),
            Err(_) => return Err(AttestError::Invalid("unknown signing key")),
        };
        let (claims, entries) = verify_content_typed_header_token(
            token,
            &key,
            VerifyOpts {
                expected_iss: Some(&self.issuer),
                expected_aud: Some(&self.audience),
                expected_kid: Some(kid.as_slice()),
                now,
            },
            RECORD_TOKEN_CONTENT_TYPE,
        )
        .map_err(|_| AttestError::Invalid("invalid token"))?;
        // Exactly the contract's claims: no `nbf`, `cnf`, entitlements or others.
        if !entries.iter().all(|(k, _)| is_contract_claim(k)) {
            return Err(AttestError::Invalid("unexpected claim"));
        }
        // One CBOR text value under label 3; an array, even of one, is refused.
        let one_aud = matches!(&claims.aud, Aud::One(a) if a == &self.audience);
        if !one_aud {
            return Err(AttestError::Invalid(
                "token audience is not this intake alone",
            ));
        }
        if claims.exp <= claims.iat || claims.exp - claims.iat > MAX_LIFETIME_SECS {
            return Err(AttestError::Invalid("token lifetime is not 300 s"));
        }
        if claims.cti.len() != CTI_BYTES {
            return Err(AttestError::Invalid("cti is not 16 bytes"));
        }
        if !is_bare_uuid(&claims.sub) {
            return Err(AttestError::Invalid("sub is not a bare account uuid"));
        }
        match claim(&entries, "arkavo_record") {
            Some(Value::Bytes(b)) if b.len() == 32 => {
                if b.as_slice() != record_digest.as_slice() {
                    return Err(AttestError::Invalid("token is for another record"));
                }
            }
            _ => return Err(AttestError::Invalid("arkavo_record is not 32 bytes")),
        }
        let device = device(claim(&entries, "arkavo_device"))?;
        Ok(Attested {
            sub: claims.sub,
            device_id: device.0,
            app_id_hash: device.1,
            app_env: device.2,
        })
    }
}

fn is_contract_claim(k: &Value) -> bool {
    match k {
        Value::Integer(i) => matches!(i128::from(*i), 1 | 2 | 3 | 4 | 6 | 7),
        Value::Text(t) => t == "arkavo_record" || t == "arkavo_device",
        _ => false,
    }
}

fn is_bare_uuid(s: &str) -> bool {
    s.len() == 36 && uuid::Uuid::parse_str(s).is_ok()
}

fn claim<'a>(entries: &'a [(Value, Value)], name: &str) -> Option<&'a Value> {
    entries
        .iter()
        .find(|(k, _)| k.as_text() == Some(name))
        .map(|(_, v)| v)
}

/// `arkavo_device`: a map of exactly `device_id` (text), `app_id_hash` (hex
/// text of 32 bytes) and `app_env` (`production` or `development`).
fn device(v: Option<&Value>) -> Result<(String, Vec<u8>, String), AttestError> {
    let bad = AttestError::Invalid("arkavo_device is malformed");
    let Some(Value::Map(members)) = v else {
        return Err(bad);
    };
    let text = |name: &str| {
        let mut found = members.iter().filter(|(k, _)| k.as_text() == Some(name));
        match (found.next(), found.next()) {
            (Some((_, Value::Text(t))), None) if !t.is_empty() => Some(t.clone()),
            _ => None,
        }
    };
    let (Some(device_id), Some(hash), Some(env)) =
        (text("device_id"), text("app_id_hash"), text("app_env"))
    else {
        return Err(bad);
    };
    if members.len() != 3 {
        return Err(bad);
    }
    // SHA-256 of `TeamID.BundleID`: exactly 64 lowercase hex characters.
    let lower_hex = hash.len() == 64
        && hash
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    if !lower_hex {
        return Err(AttestError::Invalid("app_id_hash is not 64 lowercase hex"));
    }
    let app_id_hash = hex::decode(&hash)
        .map_err(|_| AttestError::Invalid("app_id_hash is not 64 lowercase hex"))?;
    if env != "production" && env != "development" {
        return Err(AttestError::Invalid(
            "app_env is not production or development",
        ));
    }
    Ok((device_id, app_id_hash, env))
}

#[cfg(test)]
pub mod test_support {
    use super::*;
    use crate::modules::authzen::cwt_verify::test_support::mint_with_protected;
    use p256::ecdsa::SigningKey;

    pub const ISS: &str = "https://identity.test";
    pub const KID: &[u8] = b"kid-1";
    pub const NOW: i64 = 1_900_000_000;
    pub const AUD: &str = "arks:assessment-records";

    /// The `arkavo_device` map with `app_env`.
    pub fn device_map(app_env: &str) -> Value {
        Value::Map(vec![
            (Value::Text("device_id".into()), Value::Text("key-1".into())),
            (
                Value::Text("app_id_hash".into()),
                Value::Text("a5".repeat(32)),
            ),
            (Value::Text("app_env".into()), Value::Text(app_env.into())),
        ])
    }

    /// Claims of a record token for `digest`; `extra` replaces or adds entries.
    pub fn record_claims(
        sub: &str,
        digest: &[u8; 32],
        extra: Vec<(Value, Value)>,
    ) -> Vec<(Value, Value)> {
        let mut v = vec![
            (Value::Integer(1.into()), Value::Text(ISS.into())),
            (Value::Integer(2.into()), Value::Text(sub.into())),
            (Value::Integer(3.into()), Value::Text(AUD.into())),
            (Value::Integer(4.into()), Value::Integer((NOW + 300).into())),
            (Value::Integer(6.into()), Value::Integer(NOW.into())),
            (Value::Integer(7.into()), Value::Bytes(vec![9u8; 16])),
            (
                Value::Text("arkavo_record".into()),
                Value::Bytes(digest.to_vec()),
            ),
            (
                Value::Text("arkavo_device".into()),
                device_map("production"),
            ),
        ];
        for (k, val) in extra {
            v.retain(|(existing, _)| *existing != k);
            v.push((k, val));
        }
        v
    }

    /// Mints with the protected content type `ct` (none when `None`).
    pub fn mint_typed(sk: &SigningKey, ct: Option<&str>, entries: Vec<(Value, Value)>) -> String {
        let mut h = coset::HeaderBuilder::new()
            .algorithm(coset::iana::Algorithm::ES256)
            .key_id(KID.to_vec());
        if let Some(t) = ct {
            h = h.content_type(t.to_string());
        }
        mint_with_protected(sk, h.build(), entries)
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::*;
    use super::*;
    use crate::modules::authzen::cwt_verify::test_support::{keypair, other_keypair};
    use crate::modules::authzen::cwt_verify::{VerifyOpts, verify_header_token};

    const DIGEST: [u8; 32] = [0x42; 32];
    const SUB: &str = "0715eaff-3d61-49e0-b553-c0cda78410b0";

    fn verifier() -> (IdentityRecordToken, p256::ecdsa::SigningKey) {
        let (sk, vk) = keypair();
        (
            IdentityRecordToken {
                keys: CoseKeyCache::with_static_keys(vec![(KID.to_vec(), vk)]),
                issuer: ISS.into(),
                audience: AUD.into(),
            },
            sk,
        )
    }

    fn mint(sk: &p256::ecdsa::SigningKey, extra: Vec<(Value, Value)>) -> String {
        mint_typed(
            sk,
            Some(RECORD_TOKEN_CONTENT_TYPE),
            record_claims(SUB, &DIGEST, extra),
        )
    }

    #[tokio::test]
    async fn a_good_token_verifies() {
        let (v, sk) = verifier();
        let a = v.verify(&mint(&sk, vec![]), &DIGEST, NOW).await.unwrap();
        assert_eq!(a.sub, SUB);
        assert_eq!(a.device_id, "key-1");
        assert_eq!(a.app_id_hash, vec![0xA5; 32]);
        assert_eq!(a.app_env, "production");
        // A development token verifies; the intake refuses it.
        let dev = mint(
            &sk,
            vec![(
                Value::Text("arkavo_device".into()),
                device_map("development"),
            )],
        );
        assert_eq!(
            v.verify(&dev, &DIGEST, NOW).await.unwrap().app_env,
            "development"
        );
    }

    #[tokio::test]
    async fn an_untyped_session_token_or_another_type_is_refused() {
        let (v, sk) = verifier();
        for ct in [
            None,
            Some("application/owner-kas+cwt"),
            Some("application/cwt"),
        ] {
            let t = mint_typed(&sk, ct, record_claims(SUB, &DIGEST, vec![]));
            assert_eq!(
                v.verify(&t, &DIGEST, NOW).await,
                Err(AttestError::Invalid("invalid token")),
                "{ct:?}"
            );
        }
    }

    #[tokio::test]
    async fn the_session_verifier_refuses_a_record_token() {
        let (sk, vk) = keypair();
        let opts = VerifyOpts {
            expected_iss: Some(ISS),
            expected_aud: Some(AUD),
            expected_kid: Some(KID),
            now: NOW,
        };
        assert_eq!(
            verify_header_token(&mint(&sk, vec![]), &vk, opts).unwrap_err(),
            VerifyError::ContentType
        );
    }

    #[tokio::test]
    async fn bad_tokens_are_invalid() {
        let (v, sk) = verifier();
        let (other, _) = other_keypair();
        let t = |k: &str| Value::Text(k.into());
        let i = |n: i64| Value::Integer(n.into());
        let cases: Vec<(&str, String)> = vec![
            (
                "wrong digest",
                mint(
                    &sk,
                    vec![(t("arkavo_record"), Value::Bytes(vec![0x43; 32]))],
                ),
            ),
            (
                "digest as text",
                mint(&sk, vec![(t("arkavo_record"), t(&"42".repeat(32)))]),
            ),
            (
                "short digest",
                mint(
                    &sk,
                    vec![(t("arkavo_record"), Value::Bytes(vec![0x42; 31]))],
                ),
            ),
            ("lifetime over 300", mint(&sk, vec![(i(4), i(NOW + 301))])),
            ("wrong aud", mint(&sk, vec![(i(3), t("arks"))])),
            (
                "one-element aud array",
                mint(&sk, vec![(i(3), Value::Array(vec![t(AUD)]))]),
            ),
            (
                "uppercase app_id_hash",
                mint(
                    &sk,
                    vec![(
                        t("arkavo_device"),
                        Value::Map(vec![
                            (t("device_id"), t("key-1")),
                            (t("app_id_hash"), t(&"A5".repeat(32))),
                            (t("app_env"), t("production")),
                        ]),
                    )],
                ),
            ),
            (
                "short app_id_hash",
                mint(
                    &sk,
                    vec![(
                        t("arkavo_device"),
                        Value::Map(vec![
                            (t("device_id"), t("key-1")),
                            (t("app_id_hash"), t(&"a5".repeat(31))),
                            (t("app_env"), t("production")),
                        ]),
                    )],
                ),
            ),
            (
                "two auds",
                mint(
                    &sk,
                    vec![(
                        i(3),
                        Value::Array(vec![t(AUD), t("https://platform.arkavo.net")]),
                    )],
                ),
            ),
            ("wrong issuer", mint(&sk, vec![(i(1), t("https://evil"))])),
            (
                "prefixed sub",
                mint(&sk, vec![(i(2), t(&format!("arkavo:{SUB}")))]),
            ),
            (
                "short cti",
                mint(&sk, vec![(i(7), Value::Bytes(vec![1; 8]))]),
            ),
            (
                "extra claim",
                mint(&sk, vec![(t("arkavo_entitlements"), Value::Array(vec![]))]),
            ),
            ("cnf", mint(&sk, vec![(i(8), Value::Map(vec![]))])),
            ("nbf", mint(&sk, vec![(i(5), i(NOW))])),
            (
                "no device",
                mint(&sk, vec![(t("arkavo_device"), Value::Null)]),
            ),
            (
                "device app_id_hash as bytes",
                mint(
                    &sk,
                    vec![(
                        t("arkavo_device"),
                        Value::Map(vec![
                            (t("device_id"), t("key-1")),
                            (t("app_id_hash"), Value::Bytes(vec![0xA5; 32])),
                            (t("app_env"), t("production")),
                        ]),
                    )],
                ),
            ),
            (
                "device without device_id",
                mint(
                    &sk,
                    vec![(
                        t("arkavo_device"),
                        Value::Map(vec![
                            (t("app_id_hash"), t(&"a5".repeat(32))),
                            (t("app_env"), t("production")),
                        ]),
                    )],
                ),
            ),
            (
                "device with an extra member",
                mint(
                    &sk,
                    vec![(
                        t("arkavo_device"),
                        Value::Map(vec![
                            (t("device_id"), t("key-1")),
                            (t("app_id_hash"), t(&"a5".repeat(32))),
                            (t("app_env"), t("production")),
                            (t("counter"), i(1)),
                        ]),
                    )],
                ),
            ),
            (
                "unknown app_env",
                mint(&sk, vec![(t("arkavo_device"), device_map("staging"))]),
            ),
            (
                "other signer",
                mint_typed(
                    &other,
                    Some(RECORD_TOKEN_CONTENT_TYPE),
                    record_claims(SUB, &DIGEST, vec![]),
                ),
            ),
            ("not a cwt", "not-a-cwt".to_string()),
        ];
        for (name, token) in cases {
            assert!(
                matches!(
                    v.verify(&token, &DIGEST, NOW).await,
                    Err(AttestError::Invalid(_))
                ),
                "{name}"
            );
        }
        // expired (past exp plus the 60 s skew)
        assert!(matches!(
            v.verify(&mint(&sk, vec![]), &DIGEST, NOW + 400).await,
            Err(AttestError::Invalid(_))
        ));
    }
}
