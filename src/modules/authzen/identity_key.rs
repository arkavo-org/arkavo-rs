//! One of identity's token-signing keys, with the algorithm it signs under:
//! ES256 (EC2 P-256) or ML-DSA-87 (AKP, RFC 9964).
//!
//! The algorithm comes from the key, never from the token: a token whose
//! protected `alg` is not its key's is refused.

use crate::modules::authzen::cwt_verify::VerifyError;
use aws_lc_rs::signature::{ML_DSA_87, UnparsedPublicKey};
use ciborium::value::Value;
use coset::{CoseSign1, iana};
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, VerifyingKey};
use std::sync::Arc;

/// FIPS 204 ML-DSA-87 public key length.
const ML_DSA_87_PUBLIC_KEY_BYTES: usize = 2592;
/// COSE_Key AKP parameter `pub` (RFC 9964).
const AKP_PUB: i64 = -1;

#[derive(Debug, Clone, PartialEq)]
pub enum IdentityKey {
    Es256(VerifyingKey),
    /// The raw public key.
    MlDsa87(Arc<[u8]>),
}

impl From<VerifyingKey> for IdentityKey {
    fn from(key: VerifyingKey) -> Self {
        Self::Es256(key)
    }
}

impl IdentityKey {
    /// A key-set entry. An entry naming an algorithm other than its key type's
    /// is refused; an AKP entry must name ML-DSA-87 and carry only `pub`.
    pub fn from_cose_key(key: &coset::CoseKey) -> Result<Self, String> {
        let alg = |a: iana::Algorithm| Some(coset::Algorithm::Assigned(a));
        match key.kty {
            coset::KeyType::Assigned(iana::KeyType::EC2) => {
                if key.alg.is_some() && key.alg != alg(iana::Algorithm::ES256) {
                    return Err("an EC2 key for another algorithm than ES256".into());
                }
                super::cose_keys::p256_from_cose_key(key).map(Self::Es256)
            }
            coset::KeyType::Assigned(iana::KeyType::AKP) => {
                if key.alg != alg(iana::Algorithm::ML_DSA_87) {
                    return Err("an AKP key for another algorithm than ML-DSA-87".into());
                }
                match key.params.as_slice() {
                    [(coset::Label::Int(AKP_PUB), Value::Bytes(public))]
                        if public.len() == ML_DSA_87_PUBLIC_KEY_BYTES =>
                    {
                        Ok(Self::MlDsa87(public.as_slice().into()))
                    }
                    _ => Err("an AKP key without exactly a 2592-byte pub".into()),
                }
            }
            _ => Err("kty is neither EC2 nor AKP".into()),
        }
    }

    pub fn alg_name(&self) -> &'static str {
        match self {
            Self::Es256(_) => "ES256",
            Self::MlDsa87(_) => "ML-DSA-87",
        }
    }

    fn alg(&self) -> iana::Algorithm {
        match self {
            Self::Es256(_) => iana::Algorithm::ES256,
            Self::MlDsa87(_) => iana::Algorithm::ML_DSA_87,
        }
    }

    /// Verify `sign1`'s signature (no external data). Its protected `alg` must
    /// be this key's. ML-DSA is the pure form with an empty context; its
    /// tokens carry nothing in the unprotected header.
    pub fn verify_sign1(&self, sign1: &CoseSign1) -> Result<(), VerifyError> {
        if sign1.protected.header.alg != Some(coset::Algorithm::Assigned(self.alg())) {
            return Err(VerifyError::UnsupportedAlg);
        }
        if matches!(self, Self::MlDsa87(_)) && !sign1.unprotected.is_empty() {
            return Err(VerifyError::Malformed);
        }
        sign1
            .verify_signature(b"", |sig, data| match self {
                // Deliberately accept both low-S and high-S. ECDSA does not mandate
                // low-S (that is a BIP-62 convention) and the RustCrypto signer does
                // not normalize, so rejecting high-S would reject tokens this repo's
                // own minter produces. The consequence is that a token is malleable
                // into a byte-distinct form with identical claims, so replay and
                // dedup MUST key on `cti`, never on the token string or its hash.
                Self::Es256(key) => {
                    let sig = Signature::from_slice(sig).map_err(|_| ())?;
                    key.verify(data, &sig).map_err(|_| ())
                }
                Self::MlDsa87(key) => UnparsedPublicKey::new(&ML_DSA_87, key)
                    .verify(data, sig)
                    .map_err(|_| ()),
            })
            .map_err(|()| VerifyError::Signature)
    }
}

#[cfg(test)]
pub mod test_support {
    use super::*;
    use aws_lc_rs::signature::{KeyPair, ML_DSA_87_SIGNING, PqdsaKeyPair};

    pub const PQ_KID: &[u8] = b"identity-ml-dsa-87";

    /// A fixed test key.
    pub fn ml_dsa_keypair() -> (PqdsaKeyPair, IdentityKey) {
        let pair = PqdsaKeyPair::from_seed(&ML_DSA_87_SIGNING, &[7u8; 32]).unwrap();
        let public = pair.public_key().as_ref().into();
        (pair, IdentityKey::MlDsa87(public))
    }

    pub fn ml_dsa_sign(pair: &PqdsaKeyPair, data: &[u8]) -> Vec<u8> {
        let mut sig = vec![0u8; ML_DSA_87_SIGNING.signature_len()];
        let n = pair.sign(data, &mut sig).unwrap();
        sig.truncate(n);
        sig
    }

    /// `sign1` with its protected `alg` and `kid` made ML-DSA-87's, signed again.
    pub fn resign(mut sign1: CoseSign1) -> CoseSign1 {
        sign1.protected.original_data = None;
        sign1.protected.header.alg = Some(coset::Algorithm::Assigned(iana::Algorithm::ML_DSA_87));
        sign1.protected.header.key_id = PQ_KID.to_vec();
        sign1.signature = ml_dsa_sign(&ml_dsa_keypair().0, &sign1.tbs_data(b""));
        sign1
    }

    /// The key-set entry identity publishes.
    pub fn ml_dsa_cose_key() -> coset::CoseKey {
        let (_, IdentityKey::MlDsa87(public)) = ml_dsa_keypair() else {
            unreachable!()
        };
        coset::CoseKey {
            kty: coset::KeyType::Assigned(iana::KeyType::AKP),
            key_id: PQ_KID.to_vec(),
            alg: Some(coset::Algorithm::Assigned(iana::Algorithm::ML_DSA_87)),
            params: vec![(coset::Label::Int(AKP_PUB), Value::Bytes(public.to_vec()))],
            ..Default::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::*;
    use super::*;
    use crate::modules::authzen::cwt_verify::test_support::keypair;
    use coset::{CoseSign1Builder, HeaderBuilder};

    fn es256_sign1() -> CoseSign1 {
        use p256::ecdsa::signature::Signer;
        CoseSign1Builder::new()
            .protected(
                HeaderBuilder::new()
                    .algorithm(iana::Algorithm::ES256)
                    .key_id(b"kid-1".to_vec())
                    .build(),
            )
            .payload(b"payload".to_vec())
            .create_signature(b"", |d| {
                let s: Signature = keypair().0.sign(d);
                s.to_bytes().to_vec()
            })
            .build()
    }

    #[test]
    fn ml_dsa_verifies_and_any_change_fails() {
        let (_, key) = ml_dsa_keypair();
        let good = resign(es256_sign1());
        assert_eq!(good.signature.len(), 4627);
        assert_eq!(key.verify_sign1(&good), Ok(()));

        let mut flipped = good.clone();
        flipped.signature[100] ^= 1;
        assert_eq!(key.verify_sign1(&flipped), Err(VerifyError::Signature));
        let mut short = good.clone();
        short.signature.pop();
        assert_eq!(key.verify_sign1(&short), Err(VerifyError::Signature));
        let mut payload = good.clone();
        payload.payload = Some(b"Payload".to_vec());
        assert_eq!(key.verify_sign1(&payload), Err(VerifyError::Signature));
    }

    /// The key decides the algorithm; the token's header can't.
    #[test]
    fn alg_must_be_the_keys_own() {
        let (_, pq) = ml_dsa_keypair();
        let ec: IdentityKey = keypair().1.into();
        let es = es256_sign1();
        assert_eq!(ec.verify_sign1(&es), Ok(()));
        assert_eq!(pq.verify_sign1(&es), Err(VerifyError::UnsupportedAlg));
        assert_eq!(
            ec.verify_sign1(&resign(es.clone())),
            Err(VerifyError::UnsupportedAlg)
        );
        // alg -48 (ML-DSA-44) with the ML-DSA-87 key, and no alg at all.
        let (pair, _) = ml_dsa_keypair();
        for alg in [Some(iana::Algorithm::ML_DSA_44), None] {
            let mut t = resign(es.clone());
            t.protected.header.alg = alg.map(coset::Algorithm::Assigned);
            t.signature = ml_dsa_sign(&pair, &t.tbs_data(b""));
            assert_eq!(pq.verify_sign1(&t), Err(VerifyError::UnsupportedAlg));
        }
    }

    #[test]
    fn ml_dsa_refuses_an_unprotected_header() {
        let (_, key) = ml_dsa_keypair();
        let mut t = resign(es256_sign1());
        t.unprotected.alg = Some(coset::Algorithm::Assigned(iana::Algorithm::ML_DSA_87));
        assert_eq!(key.verify_sign1(&t), Err(VerifyError::Malformed));
    }

    #[test]
    fn key_set_entries() {
        let good = ml_dsa_cose_key();
        assert_eq!(IdentityKey::from_cose_key(&good), Ok(ml_dsa_keypair().1));

        let mut no_alg = good.clone();
        no_alg.alg = None;
        let mut other_alg = good.clone();
        other_alg.alg = Some(coset::Algorithm::Assigned(iana::Algorithm::ML_DSA_65));
        let mut short = good.clone();
        short.params[0].1 = Value::Bytes(vec![1; 2591]);
        let mut with_priv = good.clone();
        with_priv
            .params
            .push((coset::Label::Int(-2), Value::Bytes(vec![1; 32])));
        for bad in [no_alg, other_alg, short, with_priv] {
            assert!(IdentityKey::from_cose_key(&bad).is_err());
        }
    }
}
