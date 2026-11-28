//! Constant-time RSA-OAEP key management backed by `aws-lc-rs` (AWS-LC FIPS 4.x).
//!
//! Replaces `rsa 0.9` (affected by RUSTSEC-2023-0071 / Marvin timing attack) with
//! AWS-LC's constant-time RSA-OAEP implementation.

use std::fmt;
use std::sync::Arc;

use aws_lc_rs::encoding::{AsDer, PublicKeyX509Der};
use aws_lc_rs::rsa::{OAEP_SHA1_MGF1SHA1, OaepPrivateDecryptingKey, PrivateDecryptingKey};
use zeroize::Zeroizing;

/// Constant-time RSA private key backed by AWS-LC.
///
/// Cloning is cheap (`Arc`-backed). Private key material is managed and zeroized
/// by AWS-LC on drop, and intermediate DER/plaintext buffers are zeroized via
/// [`Zeroizing`].
#[derive(Clone)]
pub struct RsaPrivateKey {
    oaep: Arc<OaepPrivateDecryptingKey>,
    spki_der: Arc<[u8]>,
}

impl RsaPrivateKey {
    /// Parse a PKCS#8 PEM-encoded RSA private key (`-----BEGIN PRIVATE KEY-----`).
    pub fn from_pkcs8_pem(pem_str: &str) -> Result<Self, String> {
        let parsed =
            pem::parse(pem_str).map_err(|e| format!("failed to parse RSA private key PEM: {e}"))?;
        if parsed.tag() != "PRIVATE KEY" {
            return Err(format!(
                "expected PKCS#8 PRIVATE KEY PEM, got {}",
                parsed.tag()
            ));
        }
        let der = Zeroizing::new(parsed.into_contents());
        Self::from_pkcs8_der(&der)
    }

    /// Parse raw PKCS#8 DER bytes into an AWS-LC RSA-OAEP private key.
    pub fn from_pkcs8_der(pkcs8_der: &[u8]) -> Result<Self, String> {
        let private_key = PrivateDecryptingKey::from_pkcs8(pkcs8_der)
            .map_err(|e| format!("failed to parse PKCS#8 RSA private key: {e:?}"))?;
        let public_key = private_key.public_key();
        let spki_der = AsDer::<PublicKeyX509Der>::as_der(&public_key)
            .map_err(|e| format!("failed to encode RSA public key SPKI DER: {e:?}"))?
            .as_ref()
            .to_vec();
        let oaep = OaepPrivateDecryptingKey::new(private_key)
            .map_err(|e| format!("failed to initialize RSA-OAEP decrypting key: {e:?}"))?;
        Ok(Self {
            oaep: Arc::new(oaep),
            spki_der: Arc::from(spki_der),
        })
    }

    /// Parse a PKCS#1 PEM-encoded RSA private key (`-----BEGIN RSA PRIVATE KEY-----`)
    /// by wrapping it in a PKCS#8 `PrivateKeyInfo` envelope.
    #[cfg(test)]
    pub fn from_pkcs1_pem(pem_str: &str) -> Result<Self, String> {
        let parsed =
            pem::parse(pem_str).map_err(|e| format!("failed to parse PKCS#1 RSA PEM: {e}"))?;
        if parsed.tag() != "RSA PRIVATE KEY" {
            return Err(format!(
                "expected PKCS#1 RSA PRIVATE KEY PEM, got {}",
                parsed.tag()
            ));
        }
        let pkcs1_der = Zeroizing::new(parsed.into_contents());
        let pkcs8_der = Zeroizing::new(wrap_pkcs1_in_pkcs8(&pkcs1_der));
        Self::from_pkcs8_der(&pkcs8_der)
    }

    /// Return the corresponding RSA public key.
    pub fn public_key(&self) -> RsaPublicKey {
        RsaPublicKey {
            spki_der: Arc::clone(&self.spki_der),
        }
    }

    /// SubjectPublicKeyInfo (SPKI) PEM (`-----BEGIN PUBLIC KEY-----`, LF endings).
    pub fn public_key_pem(&self) -> String {
        encode_spki_pem(&self.spki_der)
    }

    /// Decrypt an RSA-OAEP-SHA1 ciphertext in constant time (OpenTDF v1/v2/envelope).
    pub fn decrypt_oaep_sha1(&self, ciphertext: &[u8]) -> Result<Vec<u8>, String> {
        let mut plaintext = Zeroizing::new(vec![0u8; self.oaep.min_output_size()]);
        let slice = self
            .oaep
            .decrypt(&OAEP_SHA1_MGF1SHA1, ciphertext, &mut plaintext, None)
            .map_err(|e| format!("RSA-OAEP decryption failed: {e:?}"))?;
        Ok(slice.to_vec())
    }
}

impl fmt::Debug for RsaPrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RsaPrivateKey([REDACTED])")
    }
}

/// RSA public key represented by its canonical SubjectPublicKeyInfo (SPKI) DER.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct RsaPublicKey {
    spki_der: Arc<[u8]>,
}

impl From<&RsaPrivateKey> for RsaPublicKey {
    fn from(private: &RsaPrivateKey) -> Self {
        private.public_key()
    }
}

impl RsaPublicKey {
    /// Parse an SPKI PEM-encoded RSA public key (`-----BEGIN PUBLIC KEY-----`).
    #[cfg(test)]
    pub fn from_public_key_pem(pem_str: &str) -> Result<Self, String> {
        let parsed =
            pem::parse(pem_str).map_err(|e| format!("failed to parse RSA public key PEM: {e}"))?;
        if parsed.tag() != "PUBLIC KEY" {
            return Err(format!(
                "expected SPKI PUBLIC KEY PEM, got {}",
                parsed.tag()
            ));
        }
        let der = parsed.into_contents();
        // Validate the key parses as an RSA public key in AWS-LC.
        let key = aws_lc_rs::rsa::PublicEncryptingKey::from_der(&der)
            .map_err(|e| format!("invalid RSA public key: {e:?}"))?;
        let canonical = AsDer::<PublicKeyX509Der>::as_der(&key)
            .map_err(|e| format!("failed to encode RSA public key DER: {e:?}"))?
            .as_ref()
            .to_vec();
        Ok(Self {
            spki_der: Arc::from(canonical),
        })
    }

    /// SubjectPublicKeyInfo (SPKI) DER bytes.
    pub fn to_public_key_der(&self) -> &[u8] {
        &self.spki_der
    }

    /// Encrypt plaintext with RSA-OAEP-SHA1 (used in test fixtures).
    #[cfg(test)]
    pub fn encrypt_oaep_sha1(&self, plaintext: &[u8]) -> Result<Vec<u8>, String> {
        use aws_lc_rs::rsa::{OaepPublicEncryptingKey, PublicEncryptingKey};

        let public_key = PublicEncryptingKey::from_der(&self.spki_der)
            .map_err(|e| format!("failed to parse RSA public key: {e:?}"))?;
        let oaep = OaepPublicEncryptingKey::new(public_key)
            .map_err(|e| format!("failed to initialize RSA-OAEP encrypting key: {e:?}"))?;
        let mut ciphertext = vec![0u8; oaep.ciphertext_size()];
        let out = oaep
            .encrypt(&OAEP_SHA1_MGF1SHA1, plaintext, &mut ciphertext, None)
            .map_err(|e| format!("RSA-OAEP encryption failed: {e:?}"))?;
        Ok(out.to_vec())
    }
}

fn encode_spki_pem(spki_der: &[u8]) -> String {
    let config = pem::EncodeConfig::new().set_line_ending(pem::LineEnding::LF);
    pem::encode_config(&pem::Pem::new("PUBLIC KEY", spki_der.to_vec()), config)
}

#[cfg(test)]
fn encode_der_length(len: usize, out: &mut Vec<u8>) {
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xFF {
        out.push(0x81);
        out.push(len as u8);
    } else if len <= 0xFFFF {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push(len as u8);
    } else {
        out.push(0x83);
        out.push((len >> 16) as u8);
        out.push((len >> 8) as u8);
        out.push(len as u8);
    }
}

#[cfg(test)]
fn wrap_pkcs1_in_pkcs8(pkcs1_der: &[u8]) -> Vec<u8> {
    // PrivateKeyInfo ::= SEQUENCE {
    //   version INTEGER (0),
    //   privateKeyAlgorithm AlgorithmIdentifier (rsaEncryption + NULL),
    //   privateKey OCTET STRING (pkcs1_der)
    // }
    const VERSION_AND_ALG: &[u8] = &[
        0x02, 0x01, 0x00, // INTEGER 0
        0x30, 0x0d, // SEQUENCE (13 bytes)
        0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, // rsaEncryption OID
        0x05, 0x00, // NULL
    ];
    let mut octet = Vec::with_capacity(4 + pkcs1_der.len());
    octet.push(0x04);
    encode_der_length(pkcs1_der.len(), &mut octet);
    octet.extend_from_slice(pkcs1_der);

    let body_len = VERSION_AND_ALG.len() + octet.len();
    let mut seq = Vec::with_capacity(4 + body_len);
    seq.push(0x30);
    encode_der_length(body_len, &mut seq);
    seq.extend_from_slice(VERSION_AND_ALG);
    seq.extend_from_slice(&octet);
    seq
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_lc_rs::encoding::Pkcs8V1Der;
    use aws_lc_rs::rsa::KeySize;

    fn generate_pkcs8_pem() -> String {
        let key = PrivateDecryptingKey::generate(KeySize::Rsa2048).expect("generate RSA-2048");
        let der = AsDer::<Pkcs8V1Der>::as_der(&key).expect("export PKCS#8 DER");
        pem::encode(&pem::Pem::new("PRIVATE KEY", der.as_ref()))
    }

    #[test]
    fn rsa_oaep_sha1_round_trip_and_spki_consistency() {
        let priv_key = RsaPrivateKey::from_pkcs8_pem(&generate_pkcs8_pem()).expect("load PKCS#8");
        let pub_key = priv_key.public_key();
        let pub_pem = priv_key.public_key_pem();
        let parsed_pub = RsaPublicKey::from_public_key_pem(&pub_pem).expect("re-parse SPKI PEM");
        assert_eq!(pub_key, parsed_pub);
        assert_eq!(pub_key.to_public_key_der(), parsed_pub.to_public_key_der());

        let dek = [0x5Au8; 32];
        let wrapped = pub_key.encrypt_oaep_sha1(&dek).expect("OAEP encrypt");
        let unwrapped = priv_key.decrypt_oaep_sha1(&wrapped).expect("OAEP decrypt");
        assert_eq!(unwrapped, dek);

        // Wrong key fails
        let other =
            RsaPrivateKey::from_pkcs8_pem(&generate_pkcs8_pem()).expect("load second RSA-2048");
        assert!(other.decrypt_oaep_sha1(&wrapped).is_err());

        // Tampered ciphertext fails
        let mut tampered = wrapped.clone();
        tampered[0] ^= 0xFF;
        assert!(priv_key.decrypt_oaep_sha1(&tampered).is_err());
    }
}
