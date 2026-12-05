//! ML-KEM-1024 KSM envelope key for the FairPlay key-envelope profile.
//!
//! New packages wrap the envelope DEK with an `mlkem-wrapped` key access
//! object, as OpenTDFKit's `TDFCrypto.wrapSymmetricKeyWithMLKEM1024` and the
//! OpenTDF platform do: `wrappedKey` is the DER
//!
//! ```text
//! MLKEMWrappedKey ::= SEQUENCE {
//!     [0] IMPLICIT OCTET STRING  -- ML-KEM-1024 ciphertext, 1,568 bytes
//!     [1] IMPLICIT OCTET STRING  -- nonce(12) || AES-256-GCM(DEK)(32) || tag(16)
//! }
//! ```
//!
//! and the ML-KEM shared secret is the AES-256-GCM key, with empty AAD.
//!
//! In production the private key stays in AWS KMS (`ML_KEM_1024`,
//! `ENCAPSULATE_DECAPSULATE`, tagged `service=ksm`): arks sends the
//! ciphertext to KMS `Decapsulate` and opens the DEK with the shared secret
//! it returns. The in-process backend exists for tests only.

use super::LicenseError;
use super::tdf_policy::FORBIDDEN_MANIFEST;
use aes_gcm::{Aes256Gcm, KeyInit, Nonce, aead::Aead};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use zeroize::Zeroizing;

/// ML-KEM-1024 ciphertext and encapsulation-key length (FIPS 203).
pub const CIPHERTEXT_LEN: usize = 1568;
const PUBLIC_KEY_LEN: usize = 1568;
/// nonce(12) || GCM ciphertext of a 32-byte DEK (32) || tag(16).
const SEALED_DEK_LEN: usize = 60;
/// The whole `MLKEMWrappedKey` DER for a 32-byte DEK.
pub const WRAPPED_KEY_LEN: usize = 1638;
/// `SEQUENCE (1634)`, then `[0] IMPLICIT OCTET STRING (1568)`.
const WRAPPED_KEY_HEADER: [u8; 8] = [0x30, 0x82, 0x06, 0x62, 0x80, 0x82, 0x06, 0x20];
/// `[1] IMPLICIT OCTET STRING (60)`.
const SEALED_DEK_HEADER: [u8; 2] = [0x81, 0x3C];
/// SubjectPublicKeyInfo for `id-alg-ml-kem-1024` (2.16.840.1.101.3.4.4.3),
/// up to the 1,568-byte key.
const SPKI_HEADER: [u8; 22] = [
    0x30, 0x82, 0x06, 0x32, 0x30, 0x0B, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04,
    0x03, 0x03, 0x82, 0x06, 0x21, 0x00,
];
/// The `alg` the envelope-key endpoint advertises for this key.
pub const ALG: &str = "ML-KEM-1024";

/// The ciphertext and sealed DEK of an exactly-shaped `MLKEMWrappedKey`, or
/// None. Anything else (another length, ML-KEM-768, extra or reordered
/// fields, long-form padding) is refused before KMS is called.
pub fn parse_wrapped_key(der: &[u8]) -> Option<(&[u8], &[u8])> {
    if der.len() != WRAPPED_KEY_LEN || der[..8] != WRAPPED_KEY_HEADER {
        return None;
    }
    let ciphertext = &der[8..8 + CIPHERTEXT_LEN];
    let rest = &der[8 + CIPHERTEXT_LEN..];
    if rest[..2] != SEALED_DEK_HEADER || rest.len() != 2 + SEALED_DEK_LEN {
        return None;
    }
    Some((ciphertext, &rest[2..]))
}

/// Checks that `spki` is an ML-KEM-1024 SubjectPublicKeyInfo in the one DER
/// form KMS and OpenTDFKit produce.
pub fn check_spki(spki: &[u8]) -> Result<(), String> {
    if spki.len() != SPKI_HEADER.len() + PUBLIC_KEY_LEN || spki[..SPKI_HEADER.len()] != SPKI_HEADER
    {
        return Err("public key is not an ML-KEM-1024 SubjectPublicKeyInfo".into());
    }
    Ok(())
}

fn pem(spki: &[u8]) -> String {
    let encoded = STANDARD.encode(spki);
    let mut out = String::from("-----BEGIN PUBLIC KEY-----\n");
    for line in encoded.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(line).expect("base64 is ASCII"));
        out.push('\n');
    }
    out.push_str("-----END PUBLIC KEY-----\n");
    out
}

enum Backend {
    /// Private key in this process (tests).
    #[cfg(test)]
    Local(aws_lc_rs::kem::DecapsulationKey<aws_lc_rs::kem::AlgorithmId>),
    /// Private key in AWS KMS; decapsulation is a KMS call.
    Kms(kms::KmsKey),
}

/// The KSM-only ML-KEM-1024 envelope key: its public key, read once when
/// arks starts, and where its private key lives.
pub struct MlKemEnvelopeKey {
    spki: Vec<u8>,
    backend: Backend,
}

impl MlKemEnvelopeKey {
    /// A key held in AWS KMS (`key_id` is a key id, ARN, alias or alias
    /// ARN). `GetPublicKey` runs once here and checks that it is an
    /// `ML_KEM_1024` `ENCAPSULATE_DECAPSULATE` key; key requests only call
    /// `Decapsulate`. Must be called inside the tokio runtime.
    pub async fn kms(key_id: String) -> Result<Self, String> {
        let (key, spki) = kms::KmsKey::open(key_id).await?;
        check_spki(&spki)?;
        Ok(Self {
            spki,
            backend: Backend::Kms(key),
        })
    }

    /// A fresh key held in this process.
    #[cfg(test)]
    pub fn generate() -> Self {
        use aws_lc_rs::kem::{DecapsulationKey, ML_KEM_1024};
        let key = DecapsulationKey::generate(&ML_KEM_1024).unwrap();
        let public = key.encapsulation_key().unwrap();
        let mut spki = SPKI_HEADER.to_vec();
        spki.extend_from_slice(public.key_bytes().unwrap().as_ref());
        Self {
            spki,
            backend: Backend::Local(key),
        }
    }

    /// SubjectPublicKeyInfo DER.
    pub fn spki_der(&self) -> &[u8] {
        &self.spki
    }

    /// SubjectPublicKeyInfo PEM, for producers.
    pub fn public_key_pem(&self) -> String {
        pem(&self.spki)
    }

    /// Wrap `dek` to this key, as a packager does (tests).
    #[cfg(test)]
    pub fn wrap(&self, dek: &[u8; 32]) -> Vec<u8> {
        use aws_lc_rs::kem::{EncapsulationKey, ML_KEM_1024};
        use rand_core::{OsRng, RngCore};
        let public = EncapsulationKey::new(&ML_KEM_1024, &self.spki[SPKI_HEADER.len()..]).unwrap();
        let (ciphertext, secret) = public.encapsulate().unwrap();
        let mut nonce = [0; 12];
        OsRng.fill_bytes(&mut nonce);
        let sealed = Aes256Gcm::new_from_slice(secret.as_ref())
            .unwrap()
            .encrypt(Nonce::from_slice(&nonce), dek.as_slice())
            .unwrap();
        let mut der = WRAPPED_KEY_HEADER.to_vec();
        der.extend_from_slice(ciphertext.as_ref());
        der.extend_from_slice(&SEALED_DEK_HEADER);
        der.extend_from_slice(&nonce);
        der.extend_from_slice(&sealed);
        der
    }

    /// The 32-byte DEK from a decoded `wrappedKey`. A malformed envelope or
    /// a failed GCM open (including ML-KEM's implicit rejection of a forged
    /// ciphertext) is a refused manifest; KMS being unreachable is a 503.
    /// Blocking: call it off the async workers (the manifest check runs in
    /// `spawn_blocking`).
    pub fn unwrap_dek(&self, der: &[u8]) -> Result<Zeroizing<Vec<u8>>, LicenseError> {
        let (ciphertext, sealed) = parse_wrapped_key(der).ok_or(FORBIDDEN_MANIFEST)?;
        let secret = self.decapsulate(ciphertext)?;
        let cipher =
            Aes256Gcm::new_from_slice(secret.as_slice()).map_err(|_| FORBIDDEN_MANIFEST)?;
        let dek = Zeroizing::new(
            cipher
                .decrypt(Nonce::from_slice(&sealed[..12]), &sealed[12..])
                .map_err(|_| LicenseError::Forbidden("key unwrap failed"))?,
        );
        if dek.len() != 32 {
            return Err(FORBIDDEN_MANIFEST);
        }
        Ok(dek)
    }

    fn decapsulate(&self, ciphertext: &[u8]) -> Result<Zeroizing<[u8; 32]>, LicenseError> {
        match &self.backend {
            #[cfg(test)]
            Backend::Local(key) => {
                let secret = key
                    .decapsulate(aws_lc_rs::kem::Ciphertext::from(ciphertext))
                    .map_err(|_| LicenseError::Forbidden("key unwrap failed"))?;
                let mut out = Zeroizing::new([0; 32]);
                out.copy_from_slice(secret.as_ref());
                Ok(out)
            }
            Backend::Kms(key) => key.decapsulate(ciphertext),
        }
    }
}

mod kms {
    use super::*;
    use aws_sdk_kms::primitives::Blob;
    use aws_sdk_kms::types::{EncapsulationAlgorithmSpec, KeySpec, KeyUsageType};
    use std::time::Duration;
    use tokio::runtime::Handle;

    const KMS_CALL_TIMEOUT: Duration = Duration::from_secs(5);

    pub struct KmsKey {
        client: aws_sdk_kms::Client,
        key_id: String,
        /// The runtime the client was built on; `decapsulate` blocks on it
        /// from the manifest check's blocking thread.
        runtime: Handle,
    }

    impl KmsKey {
        /// The key and its SubjectPublicKeyInfo DER.
        pub async fn open(key_id: String) -> Result<(Self, Vec<u8>), String> {
            let shared = crate::modules::aws::shared_config().await;
            let timeouts = aws_config::timeout::TimeoutConfig::builder()
                .operation_timeout(KMS_CALL_TIMEOUT)
                .build();
            let mut builder = aws_sdk_kms::config::Builder::from(shared).timeout_config(timeouts);
            // A key ARN names its region; the ambient region may be another one.
            if let Some(region) = crate::modules::aws::arn_region(&key_id) {
                builder = builder.region(aws_config::Region::new(region.to_string()));
            }
            let client = aws_sdk_kms::Client::from_conf(builder.build());
            let public_key = client
                .get_public_key()
                .key_id(&key_id)
                .send()
                .await
                .map_err(|e| {
                    format!(
                        "KMS GetPublicKey for the envelope key failed: {}",
                        aws_sdk_kms::error::DisplayErrorContext(e)
                    )
                })?;
            check_key_type(
                public_key.key_spec(),
                public_key.key_usage(),
                public_key.encapsulation_algorithms(),
            )?;
            let spki = public_key
                .public_key()
                .ok_or("KMS GetPublicKey returned no public key")?
                .as_ref()
                .to_vec();
            Ok((
                Self {
                    client,
                    key_id,
                    runtime: Handle::current(),
                },
                spki,
            ))
        }

        /// KMS `Decapsulate`: the 32-byte ML-KEM shared secret. KMS answers
        /// a forged ciphertext with a pseudorandom secret (implicit
        /// rejection), which then fails the GCM open.
        pub fn decapsulate(&self, ciphertext: &[u8]) -> Result<Zeroizing<[u8; 32]>, LicenseError> {
            let request = self
                .client
                .decapsulate()
                .key_id(&self.key_id)
                .shared_secret_ciphertext_blob(Blob::new(ciphertext.to_vec()))
                .encapsulation_algorithm(EncapsulationAlgorithmSpec::MlKem)
                .send();
            let output = self.runtime.block_on(request).map_err(|e| {
                nanotdf::warn!(
                    "envelope key: KMS Decapsulate failed: {}",
                    aws_sdk_kms::error::DisplayErrorContext(e)
                );
                LicenseError::Unavailable("envelope key unavailable")
            })?;
            let secret = output
                .shared_secret()
                .ok_or(LicenseError::Unavailable("envelope key unavailable"))?;
            let mut out = Zeroizing::new([0; 32]);
            if secret.as_ref().len() != out.len() {
                return Err(LicenseError::Unavailable("envelope key unavailable"));
            }
            out.copy_from_slice(secret.as_ref());
            Ok(out)
        }
    }

    /// An `ML_KEM_1024` key made for encapsulation: a key of another spec or
    /// usage would pass start-up and fail every key request.
    pub(super) fn check_key_type(
        spec: Option<&KeySpec>,
        usage: Option<&KeyUsageType>,
        algorithms: &[EncapsulationAlgorithmSpec],
    ) -> Result<(), String> {
        if spec != Some(&KeySpec::MlKem1024) {
            return Err(format!("The envelope KMS key is {spec:?}, not ML_KEM_1024"));
        }
        if usage != Some(&KeyUsageType::EncapsulateDecapsulate) {
            return Err(format!(
                "The envelope KMS key usage is {usage:?}, not ENCAPSULATE_DECAPSULATE"
            ));
        }
        if !algorithms.contains(&EncapsulationAlgorithmSpec::MlKem) {
            return Err("The envelope KMS key does not support ML_KEM encapsulation".into());
        }
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn only_an_mlkem_1024_encapsulation_key_is_accepted() {
            let ok = [EncapsulationAlgorithmSpec::MlKem];
            let kem = Some(&KeyUsageType::EncapsulateDecapsulate);
            assert!(check_key_type(Some(&KeySpec::MlKem1024), kem, &ok).is_ok());
            assert!(check_key_type(Some(&KeySpec::MlKem768), kem, &ok).is_err());
            assert!(check_key_type(Some(&KeySpec::Rsa4096), kem, &ok).is_err());
            assert!(
                check_key_type(
                    Some(&KeySpec::MlKem1024),
                    Some(&KeyUsageType::KeyAgreement),
                    &ok
                )
                .is_err()
            );
            assert!(check_key_type(Some(&KeySpec::MlKem1024), kem, &[]).is_err());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let key = MlKemEnvelopeKey::generate();
        let der = key.wrap(&[7; 32]);
        assert_eq!(der.len(), WRAPPED_KEY_LEN);
        assert_eq!(key.unwrap_dek(&der).unwrap().as_slice(), &[7; 32]);
        assert!(check_spki(key.spki_der()).is_ok());
        assert!(
            key.public_key_pem()
                .starts_with("-----BEGIN PUBLIC KEY-----\nMIIGMjAL")
        );
    }

    #[test]
    fn another_key_or_a_tampered_envelope_is_refused() {
        let key = MlKemEnvelopeKey::generate();
        let der = key.wrap(&[7; 32]);
        assert!(MlKemEnvelopeKey::generate().unwrap_dek(&der).is_err());
        // Ciphertext (implicit rejection), nonce, sealed DEK and tag.
        for index in [8, 8 + CIPHERTEXT_LEN - 1, 1578, 1600, WRAPPED_KEY_LEN - 1] {
            let mut bad = der.clone();
            bad[index] ^= 1;
            assert_eq!(
                key.unwrap_dek(&bad).err(),
                Some(LicenseError::Forbidden("key unwrap failed")),
                "{index}"
            );
        }
    }

    #[test]
    fn only_the_exact_der_shape_reaches_decapsulation() {
        let key = MlKemEnvelopeKey::generate();
        let der = key.wrap(&[7; 32]);
        assert!(parse_wrapped_key(&der).is_some());
        let mut longer = der.clone();
        longer.push(0);
        let mut retagged = der.clone();
        retagged[8 + CIPHERTEXT_LEN] = 0x04;
        let mut resized = der.clone();
        resized[3] = 0x63;
        for (label, bad) in [
            ("empty", vec![]),
            ("short", der[..WRAPPED_KEY_LEN - 1].to_vec()),
            ("long", longer),
            ("retagged", retagged),
            ("resized", resized),
        ] {
            assert!(parse_wrapped_key(&bad).is_none(), "{label}");
            assert_eq!(
                key.unwrap_dek(&bad).err(),
                Some(FORBIDDEN_MANIFEST),
                "{label}"
            );
        }
    }

    #[test]
    fn spki_must_be_mlkem_1024() {
        let key = MlKemEnvelopeKey::generate();
        assert!(check_spki(&key.spki_der()[1..]).is_err());
        let mut other_oid = key.spki_der().to_vec();
        other_oid[16] = 0x02; // id-alg-ml-kem-768
        assert!(check_spki(&other_oid).is_err());
    }
}
