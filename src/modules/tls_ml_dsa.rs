//! ML-DSA-44, ML-DSA-65 and ML-DSA-87 keys for the certificate in `TLS_MTC_*`.
//!
//! The listener's provider (`crypto-profile-awslc4`) loads ML-DSA-87 keys only.
//! Let's Encrypt issues Merkle Tree Certificates for ML-DSA-44 keys only, so the
//! two smaller parameter sets are signed here, with the same AWS-LC FIPS module
//! through `aws-lc-rs` (arkavo-rs#214). ML-DSA-87 stays with the provider. Which
//! sets a deployment accepts is `TLS_MTC_KEY_TYPES`; see docs/tls.md.

use std::sync::Arc;

use aws_lc_rs::signature::{
    KeyPair, ML_DSA_44_SIGNING, ML_DSA_65_SIGNING, PqdsaKeyPair, PqdsaSigningAlgorithm,
};
use der::{Decode, Reader, SliceReader, Tag};

use super::tls_profile::{self, crypto};
use crypto::rustls::pki_types::{AlgorithmIdentifier, SubjectPublicKeyInfoDer, alg_id};
use crypto::rustls::sign::{Signer, SigningKey, public_key_to_spki};
use crypto::rustls::{Error, SignatureAlgorithm, SignatureScheme};
use crypto::{SignatureAlgorithm as ProfileAlgorithm, fips, tls::CertificateKey};

/// An ML-DSA parameter set (FIPS 204).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MlDsa {
    L44,
    L65,
    L87,
}

impl MlDsa {
    const ALL: [Self; 3] = [Self::L44, Self::L65, Self::L87];

    /// The name in `TLS_MTC_KEY_TYPES`, the same as certark's `--key-type`.
    pub fn name(self) -> &'static str {
        match self {
            Self::L44 => "ml-dsa-44",
            Self::L65 => "ml-dsa-65",
            Self::L87 => "ml-dsa-87",
        }
    }

    /// The one scheme a key of this set signs a TLS 1.3 handshake with.
    pub fn scheme(self) -> SignatureScheme {
        match self {
            Self::L44 => SignatureScheme::ML_DSA_44,
            Self::L65 => SignatureScheme::ML_DSA_65,
            Self::L87 => SignatureScheme::ML_DSA_87,
        }
    }

    /// The parameter set a PKCS#8 key names (RFC 5958 §2, RFC 9881 §2), `None`
    /// if it is not an ML-DSA key. Only the algorithm is read here.
    pub fn of_pkcs8(der: &[u8]) -> Option<Self> {
        let mut reader = SliceReader::new(der).ok()?;
        let algorithm = reader
            .sequence(|key| {
                key.tlv_bytes()?; // version
                let algorithm = key.sequence(|algorithm| {
                    let header = der::Header::decode(algorithm)?;
                    header.tag().assert_eq(Tag::ObjectIdentifier)?;
                    let oid = algorithm.read_slice(header.length())?.to_vec();
                    algorithm.read_slice(algorithm.remaining_len())?;
                    Ok::<_, der::Error>(oid)
                })?;
                key.read_slice(key.remaining_len())?;
                Ok::<_, der::Error>(algorithm)
            })
            .ok()?;
        // id-ml-dsa-44, -65 and -87: 2.16.840.1.101.3.4.3.{17,18,19}
        match algorithm.as_slice() {
            [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, last] => match last {
                0x11 => Some(Self::L44),
                0x12 => Some(Self::L65),
                0x13 => Some(Self::L87),
                _ => None,
            },
            _ => None,
        }
    }

    /// Loads a PKCS#8 key of this set for the TLS handshake. The key must carry
    /// its seed (RFC 9881 §6 `seed` or `both`), as the provider requires.
    pub fn signing_key(self, pkcs8: &[u8]) -> Result<Arc<dyn SigningKey>, String> {
        let algorithm: &'static PqdsaSigningAlgorithm = match self {
            Self::L44 => &ML_DSA_44_SIGNING,
            Self::L65 => &ML_DSA_65_SIGNING,
            Self::L87 => return provider_key(pkcs8),
        };
        fips::assert_fips_module().map_err(|e| e.to_string())?;
        // Refuses a `both` key whose two halves disagree.
        let pair =
            PqdsaKeyPair::from_pkcs8(algorithm, pkcs8).map_err(|e| format!("not loaded: {e}"))?;
        // Serializes the seed, so it fails for a key loaded without one.
        pair.to_pkcs8v1()
            .map_err(|_| "the PKCS#8 must carry the seed, not only the expanded key".to_string())?;
        Ok(Arc::new(MlDsaKey {
            pair: Arc::new(pair),
            set: self,
        }))
    }
}

/// ML-DSA-87, through the provider and its policy.
fn provider_key(pkcs8: &[u8]) -> Result<Arc<dyn SigningKey>, String> {
    let resolved = tls_profile::resolve_policy(false).map_err(|e| e.to_string())?;
    // Checks the RFC 9881 form, which the provider's loader also does.
    CertificateKey::from_pkcs8_der(&resolved, ProfileAlgorithm::MlDsa87, pkcs8)
        .map_err(|e| format!("the PKCS#8 must carry the seed: {e}"))?;
    crypto::tls::crypto_provider(&resolved.tls)
        .map_err(|e| e.to_string())?
        .key_provider
        .load_private_key(
            crypto::rustls::pki_types::PrivatePkcs8KeyDer::from(pkcs8.to_vec()).into(),
        )
        .map_err(|e| e.to_string())
}

/// The parameter sets `TLS_MTC_KEY_TYPES` allows. The default is ML-DSA-87 alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyTypes(Vec<MlDsa>);

impl Default for KeyTypes {
    fn default() -> Self {
        Self(vec![MlDsa::L87])
    }
}

impl std::fmt::Display for KeyTypes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let names: Vec<_> = self.0.iter().map(|set| set.name()).collect();
        f.write_str(&names.join(","))
    }
}

impl KeyTypes {
    /// A comma list of `ml-dsa-44`, `ml-dsa-65` and `ml-dsa-87`; unset or empty is
    /// the default. An unknown or repeated name is refused, never skipped.
    pub fn parse(value: Option<&str>) -> Result<Self, String> {
        let Some(value) = value.filter(|v| !v.is_empty()) else {
            return Ok(Self::default());
        };
        let mut sets = Vec::new();
        for name in value.split(',').map(str::trim) {
            let set = MlDsa::ALL
                .into_iter()
                .find(|set| set.name() == name)
                .ok_or_else(|| {
                    format!(
                        "TLS_MTC_KEY_TYPES: {name:?} is not one of ml-dsa-44, ml-dsa-65, ml-dsa-87"
                    )
                })?;
            if sets.contains(&set) {
                return Err(format!("TLS_MTC_KEY_TYPES names {name} twice"));
            }
            sets.push(set);
        }
        Ok(Self(sets))
    }

    pub fn allows(&self, set: MlDsa) -> bool {
        self.0.contains(&set)
    }
}

/// An ML-DSA-44 or ML-DSA-65 key that signs with its own scheme and no other.
struct MlDsaKey {
    pair: Arc<PqdsaKeyPair>,
    set: MlDsa,
}

impl MlDsaKey {
    fn algorithm_id(&self) -> &'static AlgorithmIdentifier {
        match self.set {
            MlDsa::L44 => &alg_id::ML_DSA_44,
            MlDsa::L65 => &alg_id::ML_DSA_65,
            MlDsa::L87 => &alg_id::ML_DSA_87,
        }
    }
}

impl SigningKey for MlDsaKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        offered.contains(&self.set.scheme()).then(|| {
            Box::new(MlDsaSigner {
                pair: Arc::clone(&self.pair),
                scheme: self.set.scheme(),
            }) as Box<dyn Signer>
        })
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        Some(public_key_to_spki(
            self.algorithm_id(),
            self.pair.public_key(),
        ))
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        // As rustls's own ML-DSA key: TLS 1.2 has no codepoint for it.
        SignatureAlgorithm::Unknown(0)
    }
}

impl std::fmt::Debug for MlDsaKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MlDsaKey")
            .field("set", &self.set)
            .finish_non_exhaustive()
    }
}

struct MlDsaSigner {
    pair: Arc<PqdsaKeyPair>,
    scheme: SignatureScheme,
}

impl Signer for MlDsaSigner {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        let mut signature = vec![0; self.pair.algorithm().signature_len()];
        let len = self
            .pair
            .sign(message, &mut signature)
            .map_err(|_| Error::General("ML-DSA signing failed".into()))?;
        signature.truncate(len);
        Ok(signature)
    }

    fn scheme(&self) -> SignatureScheme {
        self.scheme
    }
}

impl std::fmt::Debug for MlDsaSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MlDsaSigner")
            .field("scheme", &self.scheme)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_lc_rs::encoding::AsRawBytes;
    use aws_lc_rs::signature::{ML_DSA_44, ML_DSA_65, ML_DSA_87_SIGNING, UnparsedPublicKey};

    fn generated(set: MlDsa) -> (PqdsaKeyPair, Vec<u8>) {
        let algorithm = match set {
            MlDsa::L44 => &ML_DSA_44_SIGNING,
            MlDsa::L65 => &ML_DSA_65_SIGNING,
            MlDsa::L87 => &ML_DSA_87_SIGNING,
        };
        let pair = PqdsaKeyPair::generate(algorithm).unwrap();
        let der = pair.to_pkcs8v1().unwrap().as_ref().to_vec();
        (pair, der)
    }

    fn tlv(tag: u8, value: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        match u16::try_from(value.len()).unwrap() {
            n @ 0..=0x7f => out.push(n as u8),
            n @ 0x80..=0xff => out.extend([0x81, n as u8]),
            n => {
                out.push(0x82);
                out.extend(n.to_be_bytes());
            }
        }
        out.extend(value);
        out
    }

    /// `der` with the privateKey contents replaced (all sets share this layout:
    /// version, a 13-byte AlgorithmIdentifier, privateKey).
    fn with_private_key(der: &[u8], private_key: &[u8]) -> Vec<u8> {
        let head = &der[2..18];
        tlv(0x30, &[head, &tlv(0x04, private_key)].concat())
    }

    #[test]
    fn a_key_signs_with_its_own_scheme_only() {
        for (set, verifier) in [(MlDsa::L44, &ML_DSA_44), (MlDsa::L65, &ML_DSA_65)] {
            let (pair, der) = generated(set);
            assert_eq!(MlDsa::of_pkcs8(&der), Some(set));
            let key = set.signing_key(&der).unwrap();
            for other in MlDsa::ALL.into_iter().filter(|other| *other != set) {
                assert!(key.choose_scheme(&[other.scheme()]).is_none());
                // A key of one set is not loaded as another.
                assert!(other.signing_key(&der).is_err());
            }
            let offered = MlDsa::ALL.map(MlDsa::scheme);
            let signer = key.choose_scheme(&offered).unwrap();
            assert_eq!(signer.scheme(), set.scheme());
            let signature = signer.sign(b"message").unwrap();
            let public = UnparsedPublicKey::new(verifier, pair.public_key().as_ref());
            assert!(public.verify(b"message", &signature).is_ok());
            assert!(public.verify(b"other", &signature).is_err());
            assert!(!format!("{key:?} {signer:?}").contains(&hex::encode(&der[22..])));
        }
    }

    #[test]
    fn the_seed_is_required_and_must_agree_with_the_expanded_key() {
        for set in MlDsa::ALL {
            let (pair, der) = generated(set);
            let seed = &der[22..];
            assert_eq!(seed.len(), 32);
            let raw = pair.private_key().as_raw_bytes().unwrap();
            let expanded = raw.as_ref();
            assert_eq!(with_private_key(&der, &tlv(0x80, seed)), der);

            let both = |seed: &[u8]| {
                let halves = [tlv(0x04, seed), tlv(0x04, expanded)].concat();
                with_private_key(&der, &tlv(0x30, &halves))
            };
            assert!(set.signing_key(&both(seed)).is_ok(), "{set:?}");
            let mut other_seed = seed.to_vec();
            other_seed[0] ^= 1;
            assert!(set.signing_key(&both(&other_seed)).is_err(), "{set:?}");

            let expanded_only = with_private_key(&der, &tlv(0x04, expanded));
            assert_eq!(MlDsa::of_pkcs8(&expanded_only), Some(set));
            let e = set.signing_key(&expanded_only).unwrap_err();
            assert!(e.contains("must carry the seed"), "{set:?}: {e}");
        }
    }

    #[test]
    fn a_key_that_is_not_ml_dsa_has_no_parameter_set() {
        let p256 = rcgen::KeyPair::generate().unwrap().serialize_der();
        assert_eq!(MlDsa::of_pkcs8(&p256), None);
        assert_eq!(MlDsa::of_pkcs8(b""), None);
        assert_eq!(MlDsa::of_pkcs8(&[0x30, 0x80, 0x02]), None);
        for set in MlDsa::ALL {
            assert!(set.signing_key(&p256).is_err());
        }
    }

    #[test]
    fn key_types_default_to_ml_dsa_87_and_refuse_unknown_names() {
        for unset in [None, Some("")] {
            let types = KeyTypes::parse(unset).unwrap();
            assert!(types.allows(MlDsa::L87));
            assert!(!types.allows(MlDsa::L65) && !types.allows(MlDsa::L44));
        }
        let types = KeyTypes::parse(Some("ml-dsa-87, ml-dsa-44")).unwrap();
        assert!(types.allows(MlDsa::L87) && types.allows(MlDsa::L44));
        assert!(!types.allows(MlDsa::L65));
        assert_eq!(types.to_string(), "ml-dsa-87,ml-dsa-44");
        // Naming only one set leaves the default out.
        assert!(
            !KeyTypes::parse(Some("ml-dsa-44"))
                .unwrap()
                .allows(MlDsa::L87)
        );
        for bad in [
            "ml-dsa-45",
            "ML-DSA-44",
            "ml-dsa-44,",
            ",",
            "true",
            "ml-dsa-44,ml-dsa-44",
        ] {
            let e = KeyTypes::parse(Some(bad)).unwrap_err();
            assert!(e.contains("TLS_MTC_KEY_TYPES"), "{bad}: {e}");
        }
    }
}
