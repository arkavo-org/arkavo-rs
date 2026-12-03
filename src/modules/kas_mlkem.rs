//! ML-KEM-1024 KAS key for Standard TDF `mlkem-wrapped` key access objects.
//!
//! Wire format: the OpenTDF platform's direct ML-KEM wrap (TDF-JSON draft-01
//! §3.3.2). The key access object's `wrappedKey` is the DER `MLKEMWrappedKey`
//! envelope; the ML-KEM shared secret keys AES-256-GCM directly.
//!
//! In production the private key stays in AWS KMS (`ML_KEM_1024`,
//! `ENCAPSULATE_DECAPSULATE`): arks sends the ML-KEM ciphertext to KMS
//! `Decapsulate` and opens the DEK with the 32-byte shared secret it returns.
//! The in-process backend is for tests and local development.

use opentdf_crypto::MlKemLevel;
use opentdf_kas::{KasMlKemKeypair, KasServerError};
use zeroize::Zeroizing;

/// Default `kid` for the key, in the form the public key endpoint already
/// uses for its other keys (`ec:secp256r1`, `rsa:2048`).
pub const DEFAULT_KID: &str = "mlkem:1024";

/// Where the ML-KEM-1024 private key lives.
enum Backend {
    /// Private key in this process (tests, local development).
    #[cfg_attr(not(test), allow(dead_code))]
    Local(KasMlKemKeypair),
    /// Private key in AWS KMS; decapsulation is a KMS call.
    #[cfg(feature = "kas_kms")]
    Kms(kms::KmsMlKemKey),
}

/// The KAS ML-KEM-1024 key: its `kid`, public key PEM and private-key backend.
pub struct MlKemKasKey {
    kid: String,
    public_key_pem: String,
    backend: Backend,
}

impl MlKemKasKey {
    /// A key held in this process.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn local(kid: impl Into<String>, keypair: KasMlKemKeypair) -> Result<Self, String> {
        if keypair.level() != MlKemLevel::Kem1024 {
            return Err(format!(
                "KAS ML-KEM key is {:?}; only ML-KEM-1024 is accepted",
                keypair.level()
            ));
        }
        Ok(Self {
            kid: kid.into(),
            public_key_pem: keypair.public_key_pem().to_string(),
            backend: Backend::Local(keypair),
        })
    }

    /// A key held in AWS KMS (`key_id` is a key id, ARN, alias or alias ARN).
    /// Checks with `GetPublicKey` that it is an `ML_KEM_1024`
    /// `ENCAPSULATE_DECAPSULATE` key.
    #[cfg(feature = "kas_kms")]
    pub async fn kms(kid: impl Into<String>, key_id: String) -> Result<Self, String> {
        let (key, public_key_pem) = kms::KmsMlKemKey::open(key_id).await?;
        Ok(Self {
            kid: kid.into(),
            public_key_pem,
            backend: Backend::Kms(key),
        })
    }

    pub fn kid(&self) -> &str {
        &self.kid
    }

    /// `SubjectPublicKeyInfo` PEM (`id-alg-ml-kem-1024`).
    pub fn public_key_pem(&self) -> &str {
        &self.public_key_pem
    }

    /// Unwrap the DEK from a decoded `wrappedKey` and check the Standard TDF
    /// policy binding (`HMAC-SHA256(dek, base64_policy)`).
    pub async fn unwrap(
        &self,
        wrapped_key_der: &[u8],
        base64_policy: &str,
        policy_binding_b64: &str,
    ) -> Result<Zeroizing<Vec<u8>>, KasServerError> {
        match &self.backend {
            Backend::Local(keypair) => {
                let dek = opentdf_kas::mlkem_unwrap(wrapped_key_der, keypair)?;
                opentdf_kas::verify_standard_policy_binding(
                    &dek,
                    base64_policy,
                    policy_binding_b64,
                )?;
                Ok(dek)
            }
            #[cfg(feature = "kas_kms")]
            Backend::Kms(key) => {
                let envelope = opentdf_crypto::MlKemEnvelope::from_der_for_level(
                    wrapped_key_der,
                    MlKemLevel::Kem1024,
                )
                .map_err(|e| {
                    KasServerError::InvalidHeader(format!("invalid mlkem-wrapped key: {e}"))
                })?;
                let shared_secret = key.decapsulate(&envelope.ciphertext).await?;
                opentdf_kas::mlkem_unwrap_with_policy_binding(
                    wrapped_key_der,
                    MlKemLevel::Kem1024,
                    |_ciphertext| Ok(shared_secret),
                    base64_policy,
                    policy_binding_b64,
                )
            }
        }
    }
}

/// Only ML-KEM-1024 client session keys are accepted (CNSA 2.0); `None` for
/// a client key that is not ML-KEM at all.
pub fn client_key_is_mlkem_1024(client_public_key_pem: &str) -> Option<bool> {
    opentdf_kas::client_public_key_level(client_public_key_pem)
        .map(|level| level == MlKemLevel::Kem1024)
}

#[cfg(feature = "kas_kms")]
mod kms {
    use super::*;
    use aws_sdk_kms::primitives::Blob;
    use aws_sdk_kms::types::{EncapsulationAlgorithmSpec, KeySpec, KeyUsageType};
    use std::time::Duration;

    const KMS_CALL_TIMEOUT: Duration = Duration::from_secs(5);

    pub struct KmsMlKemKey {
        client: aws_sdk_kms::Client,
        key_id: String,
    }

    impl KmsMlKemKey {
        /// Returns the key and its public key as a `SubjectPublicKeyInfo` PEM.
        pub async fn open(key_id: String) -> Result<(Self, String), String> {
            let shared = crate::modules::aws::shared_config().await;
            let timeouts = aws_config::timeout::TimeoutConfig::builder()
                .operation_timeout(KMS_CALL_TIMEOUT)
                .build();
            let mut builder = aws_sdk_kms::config::Builder::from(shared).timeout_config(timeouts);
            // A key ARN names its region; the ambient region may be another one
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
                        "KMS GetPublicKey failed: {}",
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
                .ok_or("KMS GetPublicKey returned no public key")?;
            let (level, raw) = opentdf_crypto::mlkem_public_key_from_spki_der(spki.as_ref())
                .map_err(|e| format!("KMS public key is not an ML-KEM SPKI: {e}"))?;
            if level != MlKemLevel::Kem1024 {
                return Err(format!("KMS public key is {level:?}, not ML-KEM-1024"));
            }
            let pem = opentdf_crypto::mlkem_public_key_to_pem(level, &raw)
                .map_err(|e| format!("ML-KEM public key PEM: {e}"))?;
            Ok((Self { client, key_id }, pem))
        }

        /// KMS `Decapsulate`: the 32-byte ML-KEM shared secret.
        pub async fn decapsulate(
            &self,
            ciphertext: &[u8],
        ) -> Result<Zeroizing<Vec<u8>>, KasServerError> {
            let output = self
                .client
                .decapsulate()
                .key_id(&self.key_id)
                .shared_secret_ciphertext_blob(Blob::new(ciphertext.to_vec()))
                .encapsulation_algorithm(EncapsulationAlgorithmSpec::MlKem)
                .send()
                .await
                .map_err(|e| {
                    KasServerError::AesGcmError(format!(
                        "KMS Decapsulate failed: {}",
                        aws_sdk_kms::error::DisplayErrorContext(e)
                    ))
                })?;
            let secret = output.shared_secret().ok_or_else(|| {
                KasServerError::AesGcmError("KMS Decapsulate returned no shared secret".into())
            })?;
            if secret.as_ref().len() != 32 {
                return Err(KasServerError::AesGcmError(format!(
                    "KMS Decapsulate returned a {}-byte shared secret",
                    secret.as_ref().len()
                )));
            }
            Ok(Zeroizing::new(secret.as_ref().to_vec()))
        }
    }

    /// An `ML_KEM_1024` key made for encapsulation: a key of another spec or
    /// usage would pass start-up and fail every rewrap.
    pub(super) fn check_key_type(
        spec: Option<&KeySpec>,
        usage: Option<&KeyUsageType>,
        algorithms: &[EncapsulationAlgorithmSpec],
    ) -> Result<(), String> {
        if spec != Some(&KeySpec::MlKem1024) {
            return Err(format!("The KMS key is {spec:?}, not ML_KEM_1024"));
        }
        if usage != Some(&KeyUsageType::EncapsulateDecapsulate) {
            return Err(format!(
                "The KMS key usage is {usage:?}, not ENCAPSULATE_DECAPSULATE"
            ));
        }
        if !algorithms.contains(&EncapsulationAlgorithmSpec::MlKem) {
            return Err("The KMS key does not support ML_KEM encapsulation".to_string());
        }
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn only_an_mlkem_1024_encapsulation_key_is_accepted() {
            let ok = [EncapsulationAlgorithmSpec::MlKem];
            assert!(
                check_key_type(
                    Some(&KeySpec::MlKem1024),
                    Some(&KeyUsageType::EncapsulateDecapsulate),
                    &ok
                )
                .is_ok()
            );
            assert!(
                check_key_type(
                    Some(&KeySpec::MlKem768),
                    Some(&KeyUsageType::EncapsulateDecapsulate),
                    &ok
                )
                .is_err()
            );
            assert!(
                check_key_type(
                    Some(&KeySpec::MlKem1024),
                    Some(&KeyUsageType::KeyAgreement),
                    &ok
                )
                .is_err()
            );
            assert!(
                check_key_type(
                    Some(&KeySpec::MlKem1024),
                    Some(&KeyUsageType::EncapsulateDecapsulate),
                    &[]
                )
                .is_err()
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD as BASE64;
    use hmac::{Hmac, Mac};
    use sha2::Sha256;

    const DEK: &[u8] = &[0x42; 32];

    fn binding(dek: &[u8], policy_b64: &str) -> String {
        let mut mac = Hmac::<Sha256>::new_from_slice(dek).unwrap();
        mac.update(policy_b64.as_bytes());
        BASE64.encode(mac.finalize().into_bytes())
    }

    #[tokio::test]
    async fn local_key_unwraps_and_checks_the_policy_binding() {
        let keypair = KasMlKemKeypair::generate(MlKemLevel::Kem1024).unwrap();
        let key = MlKemKasKey::local(DEFAULT_KID, keypair).unwrap();
        let wrapped = opentdf_kas::mlkem_rewrap_for_client(DEK, key.public_key_pem()).unwrap();
        let policy = BASE64.encode(br#"{"uuid":"p"}"#);

        let dek = key
            .unwrap(&wrapped, &policy, &binding(DEK, &policy))
            .await
            .unwrap();
        assert_eq!(dek.as_slice(), DEK);

        let other_policy = BASE64.encode(br#"{"uuid":"q"}"#);
        assert!(
            key.unwrap(&wrapped, &other_policy, &binding(DEK, &policy))
                .await
                .is_err()
        );
    }

    #[test]
    fn only_mlkem_1024_keys() {
        let k768 = KasMlKemKeypair::generate(MlKemLevel::Kem768).unwrap();
        assert_eq!(client_key_is_mlkem_1024(k768.public_key_pem()), Some(false));
        assert!(MlKemKasKey::local(DEFAULT_KID, k768).is_err());
        let k1024 = KasMlKemKeypair::generate(MlKemLevel::Kem1024).unwrap();
        assert_eq!(client_key_is_mlkem_1024(k1024.public_key_pem()), Some(true));
        assert_eq!(
            client_key_is_mlkem_1024(
                "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE\n-----END PUBLIC KEY-----\n"
            ),
            None
        );
    }
}
