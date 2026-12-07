//! Union CWT verifier (draft-arkavo-authzen-cwt-00 PR 2b).
//! Stricter than either `authnz-rs::cwt::verify` or catalog `CwtVerifier`.
//! Wired by the AuthZEN facade; clippy `--bin arks` without `--tests` would
//! otherwise treat these as dead.

#![allow(dead_code)]

use crate::modules::authzen::cwt_subject::{Aud, DecodedClaims};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ciborium::value::Value;
use coset::{CborSerializable, CoseSign1, TaggedCborSerializable};
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, VerifyingKey};
use std::collections::HashSet;

const CWT_TAG_PREFIX: [u8; 2] = [0xD8, 0x3D];
pub const SKEW_SECS: i64 = 60;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifyError {
    Malformed,
    UnsupportedAlg,
    UnsupportedCritical,
    /// The token carries a COSE content type the caller did not ask for (a
    /// typed token for another verifier, e.g. `application/owner-kas+cwt`, is
    /// never a general CWT), or lacks the one the caller asked for (a session
    /// token is never an `application/arkavo-assessment+cwt` token).
    ContentType,
    /// The token carries a COSE `typ` (header label 16, RFC 9596). No verifier
    /// here asks for one, so any `typ` marks a token minted for someone else.
    Typ,
    MissingProtectedKid,
    UnknownKid,
    Signature,
    Expired,
    NotYetValid,
    MissingClaim(&'static str),
    DuplicateKey,
    Issuer,
    Audience,
    KeySet,
}

#[derive(Debug, Clone, Copy)]
pub struct VerifyOpts<'a> {
    pub expected_iss: Option<&'a str>,
    pub expected_aud: Option<&'a str>,
    pub expected_kid: Option<&'a [u8]>,
    pub now: i64,
}

/// Protected-header `kid` from an unpadded-base64url tagged CWT.
pub fn header_kid(token_b64: &str) -> Result<Vec<u8>, VerifyError> {
    let bytes = URL_SAFE_NO_PAD
        .decode(token_b64.trim())
        .map_err(|_| VerifyError::Malformed)?;
    let inner = bytes
        .strip_prefix(&CWT_TAG_PREFIX)
        .ok_or(VerifyError::Malformed)?;
    let sign1 = CoseSign1::from_slice(inner).map_err(|_| VerifyError::Malformed)?;
    if sign1.protected.header.key_id.is_empty() {
        return Err(VerifyError::MissingProtectedKid);
    }
    Ok(sign1.protected.header.key_id.clone())
}

/// Verify unpadded-base64url CWT (tag 61 + COSE_Sign1 ES256).
pub fn verify_header_token(
    token_b64: &str,
    key: &VerifyingKey,
    opts: VerifyOpts<'_>,
) -> Result<DecodedClaims, VerifyError> {
    let bytes = URL_SAFE_NO_PAD
        .decode(token_b64.trim())
        .map_err(|_| VerifyError::Malformed)?;
    verify_tagged_bytes(&bytes, key, opts)
}

pub fn verify_tagged_bytes(
    bytes: &[u8],
    key: &VerifyingKey,
    opts: VerifyOpts<'_>,
) -> Result<DecodedClaims, VerifyError> {
    verify_tagged(bytes, key, opts, None).map(|(claims, _)| claims)
}

/// COSE header parameter `typ` (RFC 9596).
pub const COSE_TYP_LABEL: i64 = 16;

/// Verify a CWT typed by its content type: the same checks as
/// [`verify_header_token`], except that the protected header must carry the
/// COSE content type (label 3) as exactly the text `content_type`, with none
/// in the unprotected header. Returns the claims and the verified payload
/// map, for the caller's own claims. The only path that accepts a content
/// type.
pub fn verify_content_typed_header_token(
    token_b64: &str,
    key: &VerifyingKey,
    opts: VerifyOpts<'_>,
    content_type: &str,
) -> Result<(DecodedClaims, Vec<(Value, Value)>), VerifyError> {
    let bytes = URL_SAFE_NO_PAD
        .decode(token_b64.trim())
        .map_err(|_| VerifyError::Malformed)?;
    verify_tagged(&bytes, key, opts, Some(content_type))
}

fn header_typ(header: &coset::Header) -> Option<&Value> {
    header
        .rest
        .iter()
        .find(|(label, _)| *label == coset::Label::Int(COSE_TYP_LABEL))
        .map(|(_, v)| v)
}

fn verify_tagged(
    bytes: &[u8],
    key: &VerifyingKey,
    opts: VerifyOpts<'_>,
    want_content_type: Option<&str>,
) -> Result<(DecodedClaims, Vec<(Value, Value)>), VerifyError> {
    let inner = bytes
        .strip_prefix(&CWT_TAG_PREFIX)
        .ok_or(VerifyError::Malformed)?;
    let sign1 = parse_sign1(inner)?;
    match sign1.protected.header.alg {
        Some(coset::Algorithm::Assigned(coset::iana::Algorithm::ES256)) => {}
        _ => return Err(VerifyError::UnsupportedAlg),
    }
    // RFC 9052 3.1: a recipient MUST reject a message carrying a `crit` label
    // it does not understand. This verifier processes only `alg` and `kid`.
    if !sign1.protected.header.crit.is_empty() {
        return Err(VerifyError::UnsupportedCritical);
    }
    // A content type marks a token minted for one verifier (the owner-KAS
    // token, the game-server token, the assessment-record token). Identity's
    // verifier refuses any; so does this one unless the caller asked for that
    // exact type, so audience is never the only thing keeping a typed token
    // out. Only the protected header can carry the wanted type: the
    // unprotected one is unsigned, so any content type there is refused.
    let content_type_ok = sign1.unprotected.content_type.is_none()
        && match (want_content_type, &sign1.protected.header.content_type) {
            (None, None) => true,
            (Some(want), Some(coset::RegisteredLabel::Text(got))) => got == want,
            _ => false,
        };
    if !content_type_ok {
        return Err(VerifyError::ContentType);
    }
    // No verifier asks for a `typ`; any, in either header, is refused.
    if header_typ(&sign1.protected.header).is_some() || header_typ(&sign1.unprotected).is_some() {
        return Err(VerifyError::Typ);
    }
    if sign1.protected.header.key_id.is_empty() {
        return Err(VerifyError::MissingProtectedKid);
    }
    if let Some(want) = opts.expected_kid
        && sign1.protected.header.key_id.as_slice() != want
    {
        return Err(VerifyError::UnknownKid);
    }
    sign1
        .verify_signature(b"", |sig, data| {
            let sig = Signature::from_slice(sig).map_err(|_| ())?;
            // Deliberately accept both low-S and high-S. ECDSA does not mandate
            // low-S (that is a BIP-62 convention) and the RustCrypto signer does
            // not normalize, so rejecting high-S would reject tokens this repo's
            // own minter produces. The consequence is that a token is malleable
            // into a byte-distinct form with identical claims, so replay and
            // dedup MUST key on `cti` (required non-empty above), never on the
            // token string or its hash.
            key.verify(data, &sig).map_err(|_| ())
        })
        .map_err(|_| VerifyError::Signature)?;
    let payload = sign1.payload.as_deref().ok_or(VerifyError::Malformed)?;
    let claims = parse_claims(payload)?;
    let Ok(Value::Map(entries)) = ciborium::de::from_reader::<Value, _>(payload) else {
        return Err(VerifyError::Malformed);
    };
    if let Some(want) = opts.expected_iss
        && claims.iss != want
    {
        return Err(VerifyError::Issuer);
    }
    if let Some(want) = opts.expected_aud
        && !claims.aud.contains(want)
    {
        return Err(VerifyError::Audience);
    }
    if claims.iat > claims.exp {
        return Err(VerifyError::Malformed);
    }
    if (claims.exp as i64) <= opts.now - SKEW_SECS {
        return Err(VerifyError::Expired);
    }
    if (claims.iat as i64) > opts.now + SKEW_SECS {
        return Err(VerifyError::NotYetValid);
    }
    if let Some(nbf) = claims.nbf
        && (nbf as i64) > opts.now + SKEW_SECS
    {
        return Err(VerifyError::NotYetValid);
    }
    Ok((claims, entries))
}

/// The claims of an unpadded-base64url CWT **without verifying it**: no
/// signature, issuer, audience or time check. Only for choosing which rule
/// applies to a request that a verifier downstream (the platform) checks in
/// full; never for granting anything.
pub fn claims_for_routing_unverified(token_b64: &str) -> Result<DecodedClaims, VerifyError> {
    let bytes = URL_SAFE_NO_PAD
        .decode(token_b64.trim())
        .map_err(|_| VerifyError::Malformed)?;
    let inner = bytes
        .strip_prefix(&CWT_TAG_PREFIX)
        .ok_or(VerifyError::Malformed)?;
    let sign1 = parse_sign1(inner)?;
    parse_claims(sign1.payload.as_deref().ok_or(VerifyError::Malformed)?)
}

fn parse_claims(payload: &[u8]) -> Result<DecodedClaims, VerifyError> {
    let value: Value = ciborium::de::from_reader(payload).map_err(|_| VerifyError::Malformed)?;
    let Value::Map(entries) = value else {
        return Err(VerifyError::Malformed);
    };
    let mut seen = HashSet::new();
    let mut iss = None;
    let mut sub = None;
    let mut aud = None;
    let mut exp = None;
    let mut nbf = None;
    let mut iat = None;
    let mut cti = None;
    let mut email = None;
    let mut email_verified = None;
    let mut idp = None;
    let mut arkavo_account_id = None;
    let mut arkavo_roles = None;
    let mut arkavo_entitlements = None;
    let mut client_id = None;
    let mut arkavo_patreon = None;
    let mut scope = None;
    let mut auth_time = None;
    let mut agent_marker = false;
    let mut non_device_agent_marker = false;
    let mut arkavo_npe = None;
    let mut cnf = false;
    for (k, v) in entries {
        let key_id = match &k {
            Value::Integer(i) => format!("i:{}", i128::from(*i)),
            Value::Text(t) => format!("t:{t}"),
            _ => return Err(VerifyError::Malformed),
        };
        if !seen.insert(key_id) {
            return Err(VerifyError::DuplicateKey);
        }
        match k {
            Value::Integer(key) => match (i128::from(key), v) {
                (1, Value::Text(s)) => iss = Some(s),
                (2, Value::Text(s)) => sub = Some(s),
                (3, Value::Text(s)) => aud = Some(Aud::One(s)),
                (3, Value::Array(a)) => {
                    let mut v = Vec::new();
                    for item in a {
                        let Value::Text(s) = item else {
                            return Err(VerifyError::Malformed);
                        };
                        v.push(s);
                    }
                    aud = Some(Aud::Many(v));
                }
                (4, ref v) => {
                    exp = numeric_date(v);
                }
                (5, ref v) => {
                    // Present-but-unparseable must fail closed. exp/iat get this
                    // for free via ok_or below; nbf is an Option, so without an
                    // explicit check a Text/Tag nbf would skip enforcement.
                    nbf = Some(numeric_date(v).ok_or(VerifyError::Malformed)?);
                }
                (6, ref v) => {
                    iat = numeric_date(v);
                }
                (7, Value::Bytes(b)) => cti = Some(b),
                (8, _) => cnf = true,
                _ => {}
            },
            Value::Text(key) => match (key.as_str(), v) {
                ("email", Value::Text(s)) => email = Some(s),
                ("email_verified", Value::Bool(b)) => email_verified = Some(b),
                ("idp", Value::Text(s)) => idp = Some(s),
                ("arkavo_account_id", Value::Text(s)) => arkavo_account_id = Some(s),
                ("client_id", Value::Text(s)) => client_id = Some(s),
                ("arkavo_roles", Value::Array(a)) => {
                    let roles = text_array(a)?;
                    if roles.iter().any(|r| r == "agent") {
                        agent_marker = true;
                        non_device_agent_marker = true;
                    }
                    arkavo_roles = Some(roles);
                }
                // The platform also reads a lone string role.
                ("arkavo_roles", Value::Text(r)) if r == "agent" => {
                    non_device_agent_marker = true;
                }
                ("arkavo_entitlements", Value::Array(a)) => {
                    arkavo_entitlements = Some(text_array(a)?);
                }
                ("arkavo_patreon", m @ Value::Map(_)) => {
                    arkavo_patreon = Some(cbor_to_json(&m));
                }
                // Presence is what matters, so a non-text `scope` still counts.
                ("scope", v) => {
                    scope = Some(match v {
                        Value::Text(s) => s,
                        _ => String::new(),
                    })
                }
                ("auth_time", ref v) => {
                    auth_time = Some(numeric_date(v).ok_or(VerifyError::Malformed)?);
                }
                ("arkavo_npe", ref npe) => {
                    agent_marker = true;
                    if !is_device_npe(npe) {
                        non_device_agent_marker = true;
                    }
                    arkavo_npe = Some(cbor_to_json(npe));
                }
                ("arkavo_swarm", _) | ("arkavo_state_version", _) => {
                    agent_marker = true;
                    non_device_agent_marker = true;
                }
                _ => {}
            },
            _ => {}
        }
    }
    // Presence is not enough: an empty cti collapses every token onto one
    // replay identifier, and an empty sub yields a subject id of "".
    let non_empty_str = |v: Option<String>, name: &'static str| {
        v.filter(|s| !s.is_empty())
            .ok_or(VerifyError::MissingClaim(name))
    };
    Ok(DecodedClaims {
        iss: non_empty_str(iss, "iss")?,
        sub: non_empty_str(sub, "sub")?,
        aud: aud
            .filter(|a| match a {
                Aud::One(s) => !s.is_empty(),
                Aud::Many(v) => !v.is_empty() && v.iter().all(|s| !s.is_empty()),
            })
            .ok_or(VerifyError::MissingClaim("aud"))?,
        exp: exp.ok_or(VerifyError::MissingClaim("exp"))?,
        nbf,
        iat: iat.ok_or(VerifyError::MissingClaim("iat"))?,
        cti: cti
            .filter(|c| !c.is_empty())
            .ok_or(VerifyError::MissingClaim("cti"))?,
        email,
        email_verified,
        idp,
        arkavo_account_id,
        arkavo_roles,
        arkavo_entitlements,
        client_id,
        arkavo_patreon,
        scope,
        auth_time,
        agent_marker,
        non_device_agent_marker,
        arkavo_npe,
        cnf,
    })
}

/// An `arkavo_npe` the platform's `KindOf` reads as a device's: a map with
/// one `type`, the text `device`.
fn is_device_npe(npe: &Value) -> bool {
    let Value::Map(members) = npe else {
        return false;
    };
    let mut types = members
        .iter()
        .filter(|(k, _)| k.as_text() == Some("type"))
        .map(|(_, v)| v.as_text());
    matches!((types.next(), types.next()), (Some(Some("device")), None))
}

/// The CWT tag may wrap either a bare COSE_Sign1 array or a tagged one —
/// RFC 8392 6 permits `61(18([...]))`. coset's `from_slice` accepts only the
/// bare form, so an issuer that tags the inner message would otherwise be
/// rejected as `Malformed` with no hint as to why.
fn parse_sign1(inner: &[u8]) -> Result<CoseSign1, VerifyError> {
    CoseSign1::from_slice(inner)
        .or_else(|_| CoseSign1::from_tagged_slice(inner))
        .map_err(|_| VerifyError::Malformed)
}

/// RFC 8392 NumericDate: a CBOR integer or float. Fractional seconds truncate.
fn numeric_date(v: &Value) -> Option<u64> {
    match v {
        Value::Integer(n) => u64::try_from(i128::from(*n)).ok(),
        Value::Float(f) if f.is_finite() && *f >= 0.0 => Some(f.trunc() as u64),
        _ => None,
    }
}

fn text_array(a: Vec<Value>) -> Result<Vec<String>, VerifyError> {
    a.into_iter()
        .map(|v| match v {
            Value::Text(s) => Ok(s),
            _ => Err(VerifyError::Malformed),
        })
        .collect()
}

fn cbor_to_json(v: &Value) -> serde_json::Value {
    match v {
        Value::Null => serde_json::Value::Null,
        Value::Bool(b) => serde_json::Value::Bool(*b),
        Value::Integer(i) => {
            // serde_json numbers are i64/u64; anything wider would panic through
            // `json!`, so fall back to the decimal string rather than dropping it.
            let n = i128::from(*i);
            i64::try_from(n)
                .map(serde_json::Value::from)
                .or_else(|_| u64::try_from(n).map(serde_json::Value::from))
                .unwrap_or_else(|_| serde_json::Value::String(n.to_string()))
        }
        Value::Float(f) => serde_json::Number::from_f64(*f)
            .map(serde_json::Value::Number)
            .unwrap_or(serde_json::Value::Null),
        Value::Text(s) => serde_json::Value::String(s.clone()),
        Value::Array(a) => serde_json::Value::Array(a.iter().map(cbor_to_json).collect()),
        Value::Map(m) => {
            let mut obj = serde_json::Map::new();
            for (k, val) in m {
                if let Value::Text(ks) = k {
                    obj.insert(ks.clone(), cbor_to_json(val));
                }
            }
            serde_json::Value::Object(obj)
        }
        Value::Bytes(b) => serde_json::Value::String(URL_SAFE_NO_PAD.encode(b)),
        _ => serde_json::Value::Null,
    }
}

#[cfg(test)]
pub mod test_support {
    use super::*;
    use coset::{CoseSign1Builder, HeaderBuilder, iana};
    use p256::ecdsa::SigningKey;
    use p256::ecdsa::signature::Signer;

    pub fn keypair() -> (SigningKey, VerifyingKey) {
        let sk = SigningKey::from_slice(&[0x17u8; 32]).expect("scalar");
        let vk = *sk.verifying_key();
        (sk, vk)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn mint(
        key: &SigningKey,
        kid: &[u8],
        iss: &str,
        sub: &str,
        aud: &str,
        iat: i64,
        exp: i64,
        cti: &[u8],
    ) -> String {
        mint_map(
            key,
            kid,
            vec![
                (Value::Integer(1.into()), Value::Text(iss.into())),
                (Value::Integer(2.into()), Value::Text(sub.into())),
                (Value::Integer(3.into()), Value::Text(aud.into())),
                (Value::Integer(4.into()), Value::Integer(exp.into())),
                (Value::Integer(6.into()), Value::Integer(iat.into())),
                (Value::Integer(7.into()), Value::Bytes(cti.to_vec())),
            ],
        )
    }

    pub fn other_keypair() -> (SigningKey, VerifyingKey) {
        let sk = SigningKey::from_slice(&[0x29u8; 32]).expect("scalar");
        let vk = *sk.verifying_key();
        (sk, vk)
    }

    /// Mint with a caller-supplied protected header (alg / kid / crit tests).
    pub fn mint_with_protected(
        key: &SigningKey,
        protected: coset::Header,
        entries: Vec<(Value, Value)>,
    ) -> String {
        let mut payload = Vec::new();
        ciborium::ser::into_writer(&Value::Map(entries), &mut payload).unwrap();
        let sign1 = CoseSign1Builder::new()
            .protected(protected)
            .payload(payload)
            .create_signature(b"", |to_sign| {
                let sig: Signature = key.sign(to_sign);
                sig.to_bytes().to_vec()
            })
            .build();
        let inner = sign1.to_vec().unwrap();
        let mut out = Vec::with_capacity(CWT_TAG_PREFIX.len() + inner.len());
        out.extend_from_slice(&CWT_TAG_PREFIX);
        out.extend_from_slice(&inner);
        URL_SAFE_NO_PAD.encode(out)
    }

    pub fn mint_map(key: &SigningKey, kid: &[u8], entries: Vec<(Value, Value)>) -> String {
        let mut payload = Vec::new();
        ciborium::ser::into_writer(&Value::Map(entries), &mut payload).unwrap();
        let protected = HeaderBuilder::new()
            .algorithm(iana::Algorithm::ES256)
            .key_id(kid.to_vec())
            .build();
        let sign1 = CoseSign1Builder::new()
            .protected(protected)
            .payload(payload)
            .create_signature(b"", |to_sign| {
                let sig: Signature = key.sign(to_sign);
                sig.to_bytes().to_vec()
            })
            .build();
        let inner = sign1.to_vec().unwrap();
        let mut out = Vec::with_capacity(CWT_TAG_PREFIX.len() + inner.len());
        out.extend_from_slice(&CWT_TAG_PREFIX);
        out.extend_from_slice(&inner);
        URL_SAFE_NO_PAD.encode(out)
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::{keypair, mint, mint_map};
    use super::*;
    use ciborium::value::Value;

    const NOW: i64 = 1_900_000_000;
    const KID: &[u8] = b"kid-1";

    fn opts() -> VerifyOpts<'static> {
        VerifyOpts {
            expected_iss: Some("https://identity.test"),
            expected_aud: Some("arkavo"),
            expected_kid: Some(KID),
            now: NOW,
        }
    }

    fn token(sk: &p256::ecdsa::SigningKey) -> String {
        mint(
            sk,
            KID,
            "https://identity.test",
            "arkavo:u1",
            "arkavo",
            NOW,
            NOW + 3600,
            &[7u8; 16],
        )
    }

    #[test]
    fn verify_roundtrip() {
        let (sk, vk) = keypair();
        let claims = verify_header_token(&token(&sk), &vk, opts()).unwrap();
        assert_eq!(claims.sub, "arkavo:u1");
        assert_eq!(claims.cti, vec![7u8; 16]);
        match claims.aud {
            Aud::One(s) => assert_eq!(s, "arkavo"),
            Aud::Many(_) => panic!("expected single aud"),
        }
    }

    #[test]
    fn reject_untagged() {
        let (sk, vk) = keypair();
        let t = token(&sk);
        let raw = URL_SAFE_NO_PAD.decode(&t).unwrap();
        let inner = &raw[2..];
        let b64 = URL_SAFE_NO_PAD.encode(inner);
        assert!(matches!(
            verify_header_token(&b64, &vk, opts()),
            Err(VerifyError::Malformed)
        ));
    }

    #[test]
    fn reject_expired_inclusive_skew() {
        let (sk, vk) = keypair();
        let t = mint(
            &sk,
            KID,
            "https://identity.test",
            "arkavo:u1",
            "arkavo",
            NOW - 120,
            NOW - 60,
            &[1u8; 16],
        );
        // exp == now - 60 → Expired (union uses <=)
        assert!(matches!(
            verify_header_token(&t, &vk, opts()),
            Err(VerifyError::Expired)
        ));
    }

    #[test]
    fn reject_iat_after_exp() {
        let (sk, vk) = keypair();
        let t = mint(
            &sk,
            KID,
            "https://identity.test",
            "arkavo:u1",
            "arkavo",
            NOW + 10,
            NOW,
            &[1u8; 16],
        );
        assert!(matches!(
            verify_header_token(&t, &vk, opts()),
            Err(VerifyError::Malformed)
        ));
    }

    #[test]
    fn reject_missing_cti() {
        let (sk, vk) = keypair();
        let t = mint_map(
            &sk,
            KID,
            vec![
                (
                    Value::Integer(1.into()),
                    Value::Text("https://identity.test".into()),
                ),
                (Value::Integer(2.into()), Value::Text("arkavo:u1".into())),
                (Value::Integer(3.into()), Value::Text("arkavo".into())),
                (
                    Value::Integer(4.into()),
                    Value::Integer((NOW + 3600).into()),
                ),
                (Value::Integer(6.into()), Value::Integer(NOW.into())),
            ],
        );
        assert!(matches!(
            verify_header_token(&t, &vk, opts()),
            Err(VerifyError::MissingClaim("cti"))
        ));
    }

    #[test]
    fn reject_unknown_kid() {
        let (sk, vk) = keypair();
        let t = token(&sk);
        let mut o = opts();
        o.expected_kid = Some(b"other");
        assert!(matches!(
            verify_header_token(&t, &vk, o),
            Err(VerifyError::UnknownKid)
        ));
    }

    #[test]
    fn reject_wrong_aud() {
        let (sk, vk) = keypair();
        let t = mint(
            &sk,
            KID,
            "https://identity.test",
            "arkavo:u1",
            "other",
            NOW,
            NOW + 3600,
            &[1u8; 16],
        );
        assert!(matches!(
            verify_header_token(&t, &vk, opts()),
            Err(VerifyError::Audience)
        ));
    }

    #[test]
    fn reject_duplicate_integer_keys() {
        let (sk, vk) = keypair();
        let t = mint_map(
            &sk,
            KID,
            vec![
                (
                    Value::Integer(1.into()),
                    Value::Text("https://identity.test".into()),
                ),
                (
                    Value::Integer(1.into()),
                    Value::Text("https://evil.test".into()),
                ),
                (Value::Integer(2.into()), Value::Text("arkavo:u1".into())),
                (Value::Integer(3.into()), Value::Text("arkavo".into())),
                (
                    Value::Integer(4.into()),
                    Value::Integer((NOW + 3600).into()),
                ),
                (Value::Integer(6.into()), Value::Integer(NOW.into())),
                (Value::Integer(7.into()), Value::Bytes(vec![1u8; 16])),
            ],
        );
        assert!(matches!(
            verify_header_token(&t, &vk, opts()),
            Err(VerifyError::DuplicateKey)
        ));
    }

    fn base_entries() -> Vec<(Value, Value)> {
        vec![
            (
                Value::Integer(1.into()),
                Value::Text("https://identity.test".into()),
            ),
            (Value::Integer(2.into()), Value::Text("arkavo:u1".into())),
            (Value::Integer(3.into()), Value::Text("arkavo".into())),
            (
                Value::Integer(4.into()),
                Value::Integer((NOW + 3600).into()),
            ),
            (Value::Integer(6.into()), Value::Integer(NOW.into())),
            (Value::Integer(7.into()), Value::Bytes(vec![7u8; 16])),
        ]
    }

    fn es256_header() -> coset::Header {
        coset::HeaderBuilder::new()
            .algorithm(coset::iana::Algorithm::ES256)
            .key_id(KID.to_vec())
            .build()
    }

    // --- signature / header rejection branches (previously untested) ---

    #[test]
    fn reject_signature_from_other_key() {
        let (_, vk) = keypair();
        let (other_sk, _) = super::test_support::other_keypair();
        assert!(matches!(
            verify_header_token(&token(&other_sk), &vk, opts()),
            Err(VerifyError::Signature)
        ));
    }

    #[test]
    fn reject_non_es256_alg() {
        let (sk, vk) = keypair();
        let protected = coset::HeaderBuilder::new()
            .algorithm(coset::iana::Algorithm::ES384)
            .key_id(KID.to_vec())
            .build();
        let t = super::test_support::mint_with_protected(&sk, protected, base_entries());
        assert!(matches!(
            verify_header_token(&t, &vk, opts()),
            Err(VerifyError::UnsupportedAlg)
        ));
    }

    #[test]
    fn reject_missing_protected_kid() {
        let (sk, vk) = keypair();
        let protected = coset::HeaderBuilder::new()
            .algorithm(coset::iana::Algorithm::ES256)
            .build();
        let t = super::test_support::mint_with_protected(&sk, protected, base_entries());
        assert!(matches!(
            verify_header_token(&t, &vk, opts()),
            Err(VerifyError::MissingProtectedKid)
        ));
    }

    #[test]
    fn reject_issuer_mismatch() {
        let (sk, vk) = keypair();
        let mut e = base_entries();
        e[0] = (
            Value::Integer(1.into()),
            Value::Text("https://evil.test".into()),
        );
        let t = super::test_support::mint_with_protected(&sk, es256_header(), e);
        assert!(matches!(
            verify_header_token(&t, &vk, opts()),
            Err(VerifyError::Issuer)
        ));
    }

    /// RFC 9052 3.1: reject a message marking a header critical we do not process.
    #[test]
    fn reject_unknown_critical_header() {
        let (sk, vk) = keypair();
        let protected = coset::HeaderBuilder::new()
            .algorithm(coset::iana::Algorithm::ES256)
            .key_id(KID.to_vec())
            .add_critical(coset::iana::HeaderParameter::ContentType)
            .build();
        let t = super::test_support::mint_with_protected(&sk, protected, base_entries());
        assert!(matches!(
            verify_header_token(&t, &vk, opts()),
            Err(VerifyError::UnsupportedCritical)
        ));
    }

    /// A typed token (owner-KAS, game server) is refused whatever its claims.
    #[test]
    fn reject_protected_content_type() {
        let (sk, vk) = keypair();
        let protected = coset::HeaderBuilder::new()
            .algorithm(coset::iana::Algorithm::ES256)
            .key_id(KID.to_vec())
            .content_type("application/owner-kas+cwt".to_string())
            .build();
        let t = super::test_support::mint_with_protected(&sk, protected, base_entries());
        assert!(matches!(
            verify_header_token(&t, &vk, opts()),
            Err(VerifyError::ContentType)
        ));
    }

    /// The unprotected header is unsigned, but a content type there is refused too.
    #[test]
    fn reject_unprotected_content_type() {
        use p256::ecdsa::{Signature, signature::Signer};
        let (sk, vk) = keypair();
        let mut payload = Vec::new();
        ciborium::ser::into_writer(&Value::Map(base_entries()), &mut payload).unwrap();
        let sign1 = coset::CoseSign1Builder::new()
            .protected(
                coset::HeaderBuilder::new()
                    .algorithm(coset::iana::Algorithm::ES256)
                    .key_id(KID.to_vec())
                    .build(),
            )
            .unprotected(
                coset::HeaderBuilder::new()
                    .content_format(coset::iana::CoapContentFormat::Cwt)
                    .build(),
            )
            .payload(payload)
            .create_signature(b"", |to_sign| {
                let sig: Signature = sk.sign(to_sign);
                sig.to_bytes().to_vec()
            })
            .build();
        let mut out = CWT_TAG_PREFIX.to_vec();
        out.extend_from_slice(&sign1.to_vec().unwrap());
        assert!(matches!(
            verify_header_token(&URL_SAFE_NO_PAD.encode(out), &vk, opts()),
            Err(VerifyError::ContentType)
        ));
    }

    fn typed_header(typ: Value) -> coset::Header {
        coset::HeaderBuilder::new()
            .algorithm(coset::iana::Algorithm::ES256)
            .key_id(KID.to_vec())
            .value(COSE_TYP_LABEL, typ)
            .build()
    }

    const ASSESSMENT_CT: &str = "application/arkavo-assessment+cwt";

    fn content_typed_header(ct: &str) -> coset::Header {
        coset::HeaderBuilder::new()
            .algorithm(coset::iana::Algorithm::ES256)
            .key_id(KID.to_vec())
            .content_type(ct.to_string())
            .build()
    }

    /// Any COSE `typ` (label 16) marks a token for someone else: refused on
    /// both paths.
    #[test]
    fn any_typ_is_refused() {
        let (sk, vk) = keypair();
        for typ in [
            Value::Text("arkavo:assessment-record".into()),
            Value::Integer(61.into()),
        ] {
            let t = super::test_support::mint_with_protected(
                &sk,
                typed_header(typ.clone()),
                base_entries(),
            );
            assert!(matches!(
                verify_header_token(&t, &vk, opts()),
                Err(VerifyError::Typ)
            ));
            let both = super::test_support::mint_with_protected(
                &sk,
                coset::HeaderBuilder::new()
                    .algorithm(coset::iana::Algorithm::ES256)
                    .key_id(KID.to_vec())
                    .content_type(ASSESSMENT_CT.to_string())
                    .value(COSE_TYP_LABEL, typ)
                    .build(),
                base_entries(),
            );
            assert!(matches!(
                verify_content_typed_header_token(&both, &vk, opts(), ASSESSMENT_CT),
                Err(VerifyError::Typ)
            ));
        }
    }

    /// The content-typed path accepts only its own type, as protected text,
    /// and refuses an untyped (session) token; the general path refuses it.
    #[test]
    fn content_typed_path_requires_its_type() {
        let (sk, vk) = keypair();
        let typed = super::test_support::mint_with_protected(
            &sk,
            content_typed_header(ASSESSMENT_CT),
            base_entries(),
        );
        let (claims, entries) =
            verify_content_typed_header_token(&typed, &vk, opts(), ASSESSMENT_CT).unwrap();
        assert_eq!(claims.sub, "arkavo:u1");
        assert!(!entries.is_empty());
        assert!(matches!(
            verify_header_token(&typed, &vk, opts()),
            Err(VerifyError::ContentType)
        ));
        // A session token (no content type) is not a typed token.
        assert!(matches!(
            verify_content_typed_header_token(&token(&sk), &vk, opts(), ASSESSMENT_CT),
            Err(VerifyError::ContentType)
        ));
        // Another type, or a CoAP numeric content format, is refused.
        let other = super::test_support::mint_with_protected(
            &sk,
            content_typed_header("application/owner-kas+cwt"),
            base_entries(),
        );
        let numeric = super::test_support::mint_with_protected(
            &sk,
            coset::HeaderBuilder::new()
                .algorithm(coset::iana::Algorithm::ES256)
                .key_id(KID.to_vec())
                .content_format(coset::iana::CoapContentFormat::Cwt)
                .build(),
            base_entries(),
        );
        for t in [other, numeric] {
            assert!(matches!(
                verify_content_typed_header_token(&t, &vk, opts(), ASSESSMENT_CT),
                Err(VerifyError::ContentType)
            ));
        }
    }

    /// The content type only counts in the signed header.
    #[test]
    fn unprotected_content_type_never_types_a_token() {
        use p256::ecdsa::{Signature, signature::Signer};
        let (sk, vk) = keypair();
        let mut payload = Vec::new();
        ciborium::ser::into_writer(&Value::Map(base_entries()), &mut payload).unwrap();
        let mint = |protected: coset::Header| {
            let sign1 = coset::CoseSign1Builder::new()
                .protected(protected)
                .unprotected(
                    coset::HeaderBuilder::new()
                        .content_type(ASSESSMENT_CT.to_string())
                        .build(),
                )
                .payload(payload.clone())
                .create_signature(b"", |to_sign| {
                    let sig: Signature = sk.sign(to_sign);
                    sig.to_bytes().to_vec()
                })
                .build();
            let mut out = CWT_TAG_PREFIX.to_vec();
            out.extend_from_slice(&sign1.to_vec().unwrap());
            URL_SAFE_NO_PAD.encode(out)
        };
        let unsigned_only = mint(
            coset::HeaderBuilder::new()
                .algorithm(coset::iana::Algorithm::ES256)
                .key_id(KID.to_vec())
                .build(),
        );
        assert!(matches!(
            verify_content_typed_header_token(&unsigned_only, &vk, opts(), ASSESSMENT_CT),
            Err(VerifyError::ContentType)
        ));
        let both = mint(content_typed_header(ASSESSMENT_CT));
        assert!(matches!(
            verify_content_typed_header_token(&both, &vk, opts(), ASSESSMENT_CT),
            Err(VerifyError::ContentType)
        ));
    }

    // --- nbf (RFC 8392 claim 5) ---

    #[test]
    fn reject_nbf_in_future() {
        let (sk, vk) = keypair();
        let mut e = base_entries();
        e.push((
            Value::Integer(5.into()),
            Value::Integer((NOW + 86_400).into()),
        ));
        let t = super::test_support::mint_with_protected(&sk, es256_header(), e);
        assert!(matches!(
            verify_header_token(&t, &vk, opts()),
            Err(VerifyError::NotYetValid)
        ));
    }

    #[test]
    fn accept_nbf_in_past() {
        let (sk, vk) = keypair();
        let mut e = base_entries();
        e.push((
            Value::Integer(5.into()),
            Value::Integer((NOW - 3600).into()),
        ));
        let t = super::test_support::mint_with_protected(&sk, es256_header(), e);
        assert!(verify_header_token(&t, &vk, opts()).is_ok());
    }

    // --- NumericDate may be a CBOR float (RFC 8392) ---

    #[test]
    fn accept_float_numeric_dates() {
        let (sk, vk) = keypair();
        let mut e = base_entries();
        e[3] = (Value::Integer(4.into()), Value::Float((NOW + 3600) as f64));
        e[4] = (Value::Integer(6.into()), Value::Float(NOW as f64));
        let t = super::test_support::mint_with_protected(&sk, es256_header(), e);
        let claims = verify_header_token(&t, &vk, opts()).expect("float NumericDate is valid");
        assert_eq!(claims.exp, (NOW + 3600) as u64);
        assert_eq!(claims.iat, NOW as u64);
    }

    // --- cbor_to_json robustness ---

    #[test]
    fn out_of_range_cbor_integer_does_not_panic() {
        let (sk, vk) = keypair();
        let mut e = base_entries();
        e.push((
            Value::Text("arkavo_patreon".into()),
            Value::Map(vec![(
                Value::Text("huge".into()),
                Value::Integer(
                    i128::from(i64::MIN)
                        .checked_sub(1)
                        .unwrap()
                        .try_into()
                        .unwrap(),
                ),
            )]),
        ));
        let t = super::test_support::mint_with_protected(&sk, es256_header(), e);
        let claims = verify_header_token(&t, &vk, opts()).expect("must not panic");
        let p = claims.arkavo_patreon.expect("patreon present");
        assert_eq!(p["huge"], serde_json::json!("-9223372036854775809"));
    }

    #[test]
    fn cbor_float_survives_json_conversion() {
        let (sk, vk) = keypair();
        let mut e = base_entries();
        e.push((
            Value::Text("arkavo_patreon".into()),
            Value::Map(vec![(
                Value::Text("verified_at".into()),
                Value::Float(1779996400.5),
            )]),
        ));
        let t = super::test_support::mint_with_protected(&sk, es256_header(), e);
        let claims = verify_header_token(&t, &vk, opts()).expect("float value is valid");
        let p = claims.arkavo_patreon.expect("patreon present");
        assert_eq!(p["verified_at"].as_f64(), Some(1779996400.5));
    }

    #[test]
    fn reject_nbf_of_wrong_type() {
        let (sk, vk) = keypair();
        let mut e = base_entries();
        e.push((Value::Integer(5.into()), Value::Text("1900086400".into())));
        let t = super::test_support::mint_with_protected(&sk, es256_header(), e);
        assert!(
            verify_header_token(&t, &vk, opts()).is_err(),
            "a present-but-unparseable nbf must fail closed, not be ignored"
        );
    }

    #[test]
    fn reject_empty_cti() {
        let (sk, vk) = keypair();
        let mut e = base_entries();
        e[5] = (Value::Integer(7.into()), Value::Bytes(Vec::new()));
        let t = super::test_support::mint_with_protected(&sk, es256_header(), e);
        assert!(matches!(
            verify_header_token(&t, &vk, opts()),
            Err(VerifyError::MissingClaim("cti"))
        ));
    }

    #[test]
    fn reject_empty_sub() {
        let (sk, vk) = keypair();
        let mut e = base_entries();
        e[1] = (Value::Integer(2.into()), Value::Text(String::new()));
        let t = super::test_support::mint_with_protected(&sk, es256_header(), e);
        assert!(matches!(
            verify_header_token(&t, &vk, opts()),
            Err(VerifyError::MissingClaim("sub"))
        ));
    }

    /// A malleated (high-S) token still verifies — see the comment in
    /// `verify_tagged_bytes`. This pins the property that makes that safe:
    /// the claims, and therefore `cti`, are identical, so cti-keyed replay
    /// detection is unaffected by the malleation.
    #[test]
    fn malleated_signature_yields_the_same_cti() {
        use p256::ecdsa::Signature;
        let (sk, vk) = keypair();
        let t = token(&sk);
        let raw = URL_SAFE_NO_PAD.decode(&t).unwrap();
        let inner = raw.strip_prefix(&CWT_TAG_PREFIX).unwrap();
        let mut sign1 = CoseSign1::from_slice(inner).unwrap();
        let sig = Signature::from_slice(&sign1.signature).unwrap();
        let low = sig.normalize_s();
        let flipped = if low == sig {
            Signature::from_scalars(sig.r().to_owned(), -sig.s()).unwrap()
        } else {
            low
        };
        sign1.signature = flipped.to_bytes().to_vec();
        let mut out = CWT_TAG_PREFIX.to_vec();
        out.extend_from_slice(&sign1.to_vec().unwrap());
        let malleated = URL_SAFE_NO_PAD.encode(out);
        assert_ne!(malleated, t, "malleation must produce a distinct token");
        let a = verify_header_token(&t, &vk, opts()).unwrap();
        let b = verify_header_token(&malleated, &vk, opts()).unwrap();
        assert_eq!(a.cti, b.cti);
    }

    /// RFC 8392 6: the CWT tag may wrap a *tagged* COSE_Sign1, i.e. 61(18([...])).
    #[test]
    fn accept_tagged_inner_cose_sign1() {
        let (sk, vk) = keypair();
        let t = token(&sk);
        let raw = URL_SAFE_NO_PAD.decode(&t).unwrap();
        let inner = raw.strip_prefix(&CWT_TAG_PREFIX).unwrap();
        use coset::TaggedCborSerializable;
        let sign1 = CoseSign1::from_slice(inner).unwrap();
        let mut out = CWT_TAG_PREFIX.to_vec();
        out.extend_from_slice(&sign1.to_tagged_vec().unwrap());
        let tagged = URL_SAFE_NO_PAD.encode(out);
        assert_ne!(tagged, t);
        let claims = verify_header_token(&tagged, &vk, opts())
            .expect("61(18(COSE_Sign1)) is RFC 8392 legal");
        assert_eq!(claims.sub, "arkavo:u1");
    }

    fn base_entries_with(extra: Vec<(Value, Value)>) -> Vec<(Value, Value)> {
        let mut v = vec![
            (
                Value::Integer(1.into()),
                Value::Text("https://identity.test".into()),
            ),
            (
                Value::Integer(2.into()),
                Value::Text("550e8400-e29b-41d4-a716-446655440000".into()),
            ),
            (Value::Integer(3.into()), Value::Text("arkavo".into())),
            (
                Value::Integer(4.into()),
                Value::Integer((NOW + 3600).into()),
            ),
            (Value::Integer(6.into()), Value::Integer(NOW.into())),
            (Value::Integer(7.into()), Value::Bytes(vec![9u8; 16])),
        ];
        v.extend(extra);
        v
    }

    #[test]
    fn agent_marker_false_for_plain_person() {
        let (sk, vk) = keypair();
        let t = mint_map(&sk, KID, base_entries_with(vec![]));
        assert!(!verify_header_token(&t, &vk, opts()).unwrap().agent_marker);
    }

    #[test]
    fn agent_marker_set_by_each_claim() {
        let cases: Vec<(Value, Value)> = vec![
            (
                Value::Text("arkavo_npe".into()),
                Value::Map(vec![(
                    Value::Text("type".into()),
                    Value::Text("agent".into()),
                )]),
            ),
            (
                Value::Text("arkavo_npe".into()),
                Value::Text("garbage".into()),
            ),
            (Value::Text("arkavo_swarm".into()), Value::Text("s1".into())),
            (
                Value::Text("arkavo_state_version".into()),
                Value::Integer(0.into()),
            ),
            (
                Value::Text("arkavo_roles".into()),
                Value::Array(vec![
                    Value::Text("reader".into()),
                    Value::Text("agent".into()),
                ]),
            ),
        ];
        let (sk, vk) = keypair();
        for (k, v) in cases {
            let t = mint_map(&sk, KID, base_entries_with(vec![(k.clone(), v)]));
            assert!(
                verify_header_token(&t, &vk, opts()).unwrap().agent_marker,
                "{k:?}"
            );
        }
    }

    /// The platform's `KindOf` reads a DeviceCheck token's `arkavo_npe` of
    /// `type: device` as a device; any other agent marker makes the token an
    /// agent's.
    #[test]
    fn non_device_agent_marker_spares_only_a_device_npe() {
        let npe = |entries: Vec<(&str, &str)>| {
            (
                Value::Text("arkavo_npe".into()),
                Value::Map(
                    entries
                        .into_iter()
                        .map(|(k, v)| (Value::Text(k.into()), Value::Text(v.into())))
                        .collect(),
                ),
            )
        };
        let device = npe(vec![("type", "device"), ("class", "attested")]);
        let (sk, vk) = keypair();
        let claims = |extra: Vec<(Value, Value)>| {
            verify_header_token(&mint_map(&sk, KID, base_entries_with(extra)), &vk, opts()).unwrap()
        };
        let plain_device = claims(vec![device.clone()]);
        assert!(plain_device.agent_marker);
        assert!(!plain_device.non_device_agent_marker);
        assert!(!claims(vec![]).non_device_agent_marker);

        let cases: Vec<(&str, Vec<(Value, Value)>)> = vec![
            ("npe type agent", vec![npe(vec![("type", "agent")])]),
            ("npe without type", vec![npe(vec![("class", "attested")])]),
            (
                "npe not a map",
                vec![(
                    Value::Text("arkavo_npe".into()),
                    Value::Text("device".into()),
                )],
            ),
            (
                "device npe and swarm",
                vec![
                    device.clone(),
                    (Value::Text("arkavo_swarm".into()), Value::Text("s1".into())),
                ],
            ),
            (
                "device npe and state version",
                vec![
                    device.clone(),
                    (
                        Value::Text("arkavo_state_version".into()),
                        Value::Integer(0.into()),
                    ),
                ],
            ),
            (
                "device npe and agent role",
                vec![
                    device.clone(),
                    (
                        Value::Text("arkavo_roles".into()),
                        Value::Array(vec![Value::Text("agent".into())]),
                    ),
                ],
            ),
            (
                "agent role as a string",
                vec![
                    device,
                    (
                        Value::Text("arkavo_roles".into()),
                        Value::Text("agent".into()),
                    ),
                ],
            ),
        ];
        for (why, extra) in cases {
            assert!(claims(extra).non_device_agent_marker, "{why}");
        }
    }
}
