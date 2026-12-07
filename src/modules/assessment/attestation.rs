//! The record's attestation token, behind a trait: the handoff between
//! Creator's App Attest assertion and arks is not decided yet
//! (`docs/assessment-records.md`). The one implementation here is the current
//! proposal: a short-lived CWT minted by identity after it checked the
//! assertion, typed `arkavo:assessment-record` (COSE `typ`, label 16) so it
//! never passes as a session token, and binding the record by its digest.

use crate::modules::authzen::cose_keys::CoseKeyCache;
use crate::modules::authzen::cwt_verify::{
    VerifyError, VerifyOpts, header_kid, verify_typed_header_token,
};
use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ciborium::value::Value;

/// The COSE `typ` of a record attestation token.
pub const RECORD_TOKEN_TYP: &str = "arkavo:assessment-record";
/// Longest accepted lifetime, `exp - iat`.
pub const MAX_LIFETIME_SECS: u64 = 300;

/// What a verified attestation says about the record's producer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attested {
    pub sub: String,
    pub account_id: String,
    /// The App Attest key id the assertion was made with.
    pub key_id: String,
    /// App Attest `rpIdHash`: SHA-256 of `<TeamID>.<bundle id>`.
    pub app_id_hash: Vec<u8>,
    /// `production` or `development` (App Attest environment).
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
    /// Verifies `token` and that it attests the record whose domain-separated
    /// digest is `record_digest`. The caller compares the result with the
    /// record (`sub`, `keyId`) and requires `app_env == "production"`.
    async fn verify(
        &self,
        token: &str,
        record_digest: &[u8; 32],
        now: i64,
    ) -> Result<Attested, AttestError>;
}

/// An identity-minted record token: issuer `OIDC_ISSUER`, signed with a key
/// from `{OIDC_ISSUER}/.well-known/cose-keys`, `aud` containing `audience`.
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
        let (claims, entries) = verify_typed_header_token(
            token,
            &key,
            VerifyOpts {
                expected_iss: Some(&self.issuer),
                expected_aud: Some(&self.audience),
                expected_kid: Some(kid.as_slice()),
                now,
            },
            RECORD_TOKEN_TYP,
        )
        .map_err(|_| AttestError::Invalid("invalid token"))?;
        if claims.exp - claims.iat > MAX_LIFETIME_SECS {
            return Err(AttestError::Invalid("token lifetime too long"));
        }
        let attested = attested_claims(&claims.sub, &entries)?;
        let digest = bytes_claim(&entries, "record_digest")
            .ok_or(AttestError::Invalid("token has no record_digest"))?;
        if digest.as_slice() != record_digest.as_slice() {
            return Err(AttestError::Invalid("token is for another record"));
        }
        Ok(attested)
    }
}

fn claim<'a>(entries: &'a [(Value, Value)], name: &str) -> Option<&'a Value> {
    entries
        .iter()
        .find(|(k, _)| k.as_text() == Some(name))
        .map(|(_, v)| v)
}

/// A byte claim, as CBOR bytes or base64url (no padding) text.
fn bytes_claim(entries: &[(Value, Value)], name: &str) -> Option<Vec<u8>> {
    match claim(entries, name)? {
        Value::Bytes(b) => Some(b.clone()),
        Value::Text(t) => URL_SAFE_NO_PAD.decode(t).ok(),
        _ => None,
    }
    .filter(|b| !b.is_empty())
}

fn text_claim(entries: &[(Value, Value)], name: &str) -> Option<String> {
    match claim(entries, name)? {
        Value::Text(t) if !t.is_empty() => Some(t.clone()),
        _ => None,
    }
}

fn attested_claims(sub: &str, entries: &[(Value, Value)]) -> Result<Attested, AttestError> {
    Ok(Attested {
        sub: sub.to_string(),
        account_id: text_claim(entries, "arkavo_account_id")
            .ok_or(AttestError::Invalid("token has no arkavo_account_id"))?,
        key_id: text_claim(entries, "key_id").ok_or(AttestError::Invalid("token has no key_id"))?,
        app_id_hash: bytes_claim(entries, "app_id_hash")
            .filter(|b| b.len() == 32)
            .ok_or(AttestError::Invalid("token has no app_id_hash"))?,
        app_env: text_claim(entries, "app_env")
            .ok_or(AttestError::Invalid("token has no app_env"))?,
    })
}

#[cfg(test)]
pub mod test_support {
    use super::*;
    use crate::modules::authzen::cwt_verify::COSE_TYP_LABEL;
    use crate::modules::authzen::cwt_verify::test_support::mint_with_protected;
    use p256::ecdsa::SigningKey;

    pub const ISS: &str = "https://identity.test";
    pub const KID: &[u8] = b"kid-1";
    pub const NOW: i64 = 1_900_000_000;

    /// Claims of a record token for `digest`; `extra` replaces or adds entries.
    pub fn record_claims(
        sub: &str,
        key_id: &str,
        digest: &[u8; 32],
        extra: Vec<(Value, Value)>,
    ) -> Vec<(Value, Value)> {
        let mut v = vec![
            (Value::Integer(1.into()), Value::Text(ISS.into())),
            (Value::Integer(2.into()), Value::Text(sub.into())),
            (
                Value::Integer(3.into()),
                Value::Array(vec![Value::Text("arks".into())]),
            ),
            (Value::Integer(4.into()), Value::Integer((NOW + 300).into())),
            (Value::Integer(6.into()), Value::Integer(NOW.into())),
            (Value::Integer(7.into()), Value::Bytes(vec![9u8; 16])),
            (
                Value::Text("record_digest".into()),
                Value::Bytes(digest.to_vec()),
            ),
            (
                Value::Text("arkavo_account_id".into()),
                Value::Text("acct-1".into()),
            ),
            (Value::Text("key_id".into()), Value::Text(key_id.into())),
            (
                Value::Text("app_id_hash".into()),
                Value::Bytes(vec![0xA5; 32]),
            ),
            (
                Value::Text("app_env".into()),
                Value::Text("production".into()),
            ),
        ];
        for (k, val) in extra {
            v.retain(|(existing, _)| *existing != k);
            v.push((k, val));
        }
        v
    }

    pub fn mint_typed(sk: &SigningKey, typ: Option<&str>, entries: Vec<(Value, Value)>) -> String {
        let mut h = coset::HeaderBuilder::new()
            .algorithm(coset::iana::Algorithm::ES256)
            .key_id(KID.to_vec());
        if let Some(t) = typ {
            h = h.value(COSE_TYP_LABEL, Value::Text(t.into()));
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

    fn verifier() -> (IdentityRecordToken, p256::ecdsa::SigningKey) {
        let (sk, vk) = keypair();
        (
            IdentityRecordToken {
                keys: CoseKeyCache::with_static_keys(vec![(KID.to_vec(), vk)]),
                issuer: ISS.into(),
                audience: "arks".into(),
            },
            sk,
        )
    }

    fn mint(sk: &p256::ecdsa::SigningKey, extra: Vec<(Value, Value)>) -> String {
        mint_typed(
            sk,
            Some(RECORD_TOKEN_TYP),
            record_claims("arkavo:u1", "key-1", &DIGEST, extra),
        )
    }

    #[tokio::test]
    async fn a_record_token_verifies() {
        let (v, sk) = verifier();
        let a = v.verify(&mint(&sk, vec![]), &DIGEST, NOW).await.unwrap();
        assert_eq!(a.sub, "arkavo:u1");
        assert_eq!(a.account_id, "acct-1");
        assert_eq!(a.key_id, "key-1");
        assert_eq!(a.app_id_hash, vec![0xA5; 32]);
        assert_eq!(a.app_env, "production");
        // record_digest and app_id_hash may also be base64url text.
        let t = mint(
            &sk,
            vec![
                (
                    Value::Text("record_digest".into()),
                    Value::Text(URL_SAFE_NO_PAD.encode(DIGEST)),
                ),
                (
                    Value::Text("app_id_hash".into()),
                    Value::Text(URL_SAFE_NO_PAD.encode([0xA5; 32])),
                ),
            ],
        );
        assert!(v.verify(&t, &DIGEST, NOW).await.is_ok());
    }

    #[tokio::test]
    async fn a_session_token_is_not_a_record_token() {
        // Same claims, no typ: refused by the record verifier.
        let (v, sk) = verifier();
        let untyped = mint_typed(
            &sk,
            None,
            record_claims("arkavo:u1", "key-1", &DIGEST, vec![]),
        );
        assert_eq!(
            v.verify(&untyped, &DIGEST, NOW).await,
            Err(AttestError::Invalid("invalid token"))
        );
        let other = mint_typed(
            &sk,
            Some("arkavo:session"),
            record_claims("arkavo:u1", "key-1", &DIGEST, vec![]),
        );
        assert!(v.verify(&other, &DIGEST, NOW).await.is_err());
    }

    #[tokio::test]
    async fn a_record_token_is_not_a_session_token() {
        let (sk, vk) = keypair();
        let t = mint(&sk, vec![]);
        let opts = VerifyOpts {
            expected_iss: Some(ISS),
            expected_aud: Some("arks"),
            expected_kid: Some(KID),
            now: NOW,
        };
        assert_eq!(
            verify_header_token(&t, &vk, opts).unwrap_err(),
            VerifyError::Typ
        );
    }

    #[tokio::test]
    async fn bad_tokens_are_invalid() {
        let (v, sk) = verifier();
        let (other, _) = other_keypair();
        let cases = vec![
            // another record
            mint(
                &sk,
                vec![(
                    Value::Text("record_digest".into()),
                    Value::Bytes(vec![0x43; 32]),
                )],
            ),
            // lifetime over 300 s
            mint(
                &sk,
                vec![(Value::Integer(4.into()), Value::Integer((NOW + 301).into()))],
            ),
            // wrong audience
            mint(
                &sk,
                vec![(Value::Integer(3.into()), Value::Text("arkavo".into()))],
            ),
            // wrong issuer
            mint(
                &sk,
                vec![(Value::Integer(1.into()), Value::Text("https://evil".into()))],
            ),
            // missing claims
            mint(
                &sk,
                vec![(Value::Text("key_id".into()), Value::Integer(1.into()))],
            ),
            mint(
                &sk,
                vec![(Value::Text("app_id_hash".into()), Value::Bytes(vec![1; 3]))],
            ),
            mint(&sk, vec![(Value::Text("app_env".into()), Value::Null)]),
            mint(
                &sk,
                vec![(
                    Value::Text("arkavo_account_id".into()),
                    Value::Text("".into()),
                )],
            ),
            mint(
                &sk,
                vec![(
                    Value::Text("record_digest".into()),
                    Value::Text("!!".into()),
                )],
            ),
            // signed by another key
            mint_typed(
                &other,
                Some(RECORD_TOKEN_TYP),
                record_claims("arkavo:u1", "key-1", &DIGEST, vec![]),
            ),
            "not-a-cwt".to_string(),
        ];
        for t in cases {
            assert!(
                matches!(
                    v.verify(&t, &DIGEST, NOW).await,
                    Err(AttestError::Invalid(_))
                ),
                "{t}"
            );
        }
        // expired
        assert!(matches!(
            v.verify(&mint(&sk, vec![]), &DIGEST, NOW + 400).await,
            Err(AttestError::Invalid(_))
        ));
    }
}
