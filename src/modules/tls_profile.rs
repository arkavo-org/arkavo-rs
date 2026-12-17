//! Centralized TLS policy via `crypto-profile-awslc4` (AWS-LC FIPS 4.x).
//!
//! Keeping all TLS provider setup and policy resolution here ensures every
//! listener and outbound client shares one reviewed cryptographic posture:
//!
//! - **Process default (`install_default_provider`)**: verifies the AWS-LC
//!   FIPS 4.x module is active and installs a FIPS-classified, PQ-first
//!   provider (`Profile::Fips1403`, `pq_key_exchange_required = false`) so
//!   libraries using rustls's process-default provider (such as `reqwest` and
//!   AWS SDK clients) run on AWS-LC FIPS 4.x instead of `ring`.
//! - **Default inbound listener (`allow_tls12 = false`)**: `Profile::Preferred`
//!   (TLS 1.3 only, post-quantum hybrid key exchange preferred with classical
//!   P-384/P-256 fallback, FIPS-classified suites).
//! - **Rollback inbound listener (`allow_tls12 = true`)**: `Profile::Fips1403`
//!   (TLS 1.3 preferred + TLS 1.2 ECDHE/AEAD with Extended Master Secret).
//! - **HTTP/3 (QUIC) listener**: `Profile::Preferred` (TLS 1.3 only, ALPN `h3`,
//!   0-RTT disabled).

pub use crypto_profile_awslc4 as crypto;

use std::sync::Arc;

use crypto::rustls::ServerConfig;
#[cfg(any(test, feature = "http3"))]
use crypto::rustls::crypto::CryptoProvider;
use crypto::rustls::pki_types::{CertificateDer, PrivateKeyDer};
use crypto::rustls::server::{ResolvesServerCert, WantsServerCert};
use crypto::rustls::sign::CertifiedKey;
use crypto::rustls::{ConfigBuilder, ServerConfig as RustlsServerConfig};
use crypto::{CryptoError, Options, Profile, Resolved, TlsError, fips, resolve, tls};

/// A certificate served beside the classical one: given the classical chain
/// and key, it supplies the resolver that chooses between the two for each
/// handshake. `modules::tls_mtc::MtcStore` (the Merkle Tree Certificate) is the
/// implementation; the trait keeps this file free of it for `arks-probe`.
pub trait AdditionalCertificate: Send + Sync {
    fn resolver(self: Arc<Self>, classical: Arc<CertifiedKey>) -> Arc<dyn ResolvesServerCert>;
}

/// Resolve the `crypto-profile` policy for this service.
///
/// - `allow_tls12 = false`: [`Profile::Preferred`] (TLS 1.3 only, PQ-first).
/// - `allow_tls12 = true`: [`Profile::Fips1403`] (TLS 1.3 preferred + TLS 1.2
///   rollback, PQ-first).
pub fn resolve_policy(allow_tls12: bool) -> Result<Resolved, CryptoError> {
    let mut options = Options::default();
    // Prefer post-quantum hybrid key exchange (MLKEM1024, SecP384r1MLKEM1024,
    // X25519MLKEM768, SecP256r1MLKEM768) while still interoperating with
    // classical TLS 1.3 clients (e.g., Apple platforms without PQ enabled).
    options.pq_key_exchange_required = false;
    let profile = if allow_tls12 {
        Profile::Fips1403
    } else {
        Profile::Preferred
    };
    resolve(profile, options)
}

/// Assert that the AWS-LC FIPS 4.x module is active and install the
/// `crypto-profile` provider as the rustls process default (idempotent).
pub fn install_default_provider() -> Result<(), CryptoError> {
    fips::assert_fips_module()?;
    // Use Fips1403 as the process default so outbound libraries that may
    // negotiate TLS 1.2 (e.g., AWS SDK, C2PA TSA, or reqwest without an
    // explicit minimum) still work while preferring PQ TLS 1.3. Listeners and
    // `modules::http_client::builder()` enforce TLS 1.3 explicitly.
    let resolved = resolve_policy(true)?;
    match tls::install_default(&resolved.tls) {
        Ok(()) | Err(CryptoError::Tls(TlsError::DefaultProviderInstalled)) => Ok(()),
        Err(e) => Err(e),
    }
}

/// Installs the listener's certificate. Without an additional certificate this
/// is `with_single_cert`, as before `TLS_MTC_*` existed. With one, the same
/// classical chain and key sit behind its resolver, which answers with the
/// additional certificate only for a client that asks for it (docs/tls.md).
fn with_certificates(
    builder: ConfigBuilder<RustlsServerConfig, WantsServerCert>,
    cert_chain: Vec<CertificateDer<'static>>,
    private_key: PrivateKeyDer<'static>,
    additional: Option<Arc<dyn AdditionalCertificate>>,
) -> Result<ServerConfig, crypto::rustls::Error> {
    let Some(additional) = additional else {
        return builder.with_single_cert(cert_chain, private_key);
    };
    // What `with_single_cert` does before it installs its own resolver.
    let classical = CertifiedKey::from_der(cert_chain, private_key, builder.crypto_provider())?;
    Ok(builder.with_cert_resolver(additional.resolver(Arc::new(classical))))
}

/// Build the inbound TCP (HTTPS / HTTP/2 / WebSocket) [`ServerConfig`]. `mtc` is
/// the optional additional Merkle Tree Certificate (`TLS_MTC_*`).
pub fn server_config(
    cert_chain: Vec<CertificateDer<'static>>,
    private_key: PrivateKeyDer<'static>,
    allow_tls12: bool,
    mtc: Option<Arc<dyn AdditionalCertificate>>,
) -> Result<ServerConfig, Box<dyn std::error::Error>> {
    fips::assert_fips_module()?;
    let resolved = resolve_policy(allow_tls12)?;
    let builder = tls::server_builder(&resolved.tls)?.with_no_client_auth();
    let mut config = with_certificates(builder, cert_chain, private_key, mtc)
        .map_err(|e| format!("Failed to create TLS config: {e}"))?;
    fips::assert_fips_server_config(&config)?;

    // Negotiate HTTP/2 for REST clients while keeping HTTP/1.1 for the WebSocket
    // upgrade (/ws). Without ALPN, clients silently fall back to HTTP/1.1 only.
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(config)
}

/// Build the inbound HTTP/3 (QUIC) [`ServerConfig`]: TLS 1.3 only, ALPN `h3`,
/// 0-RTT disabled. `mtc` is the same store the TCP config was given.
#[cfg(feature = "http3")]
pub fn h3_server_config(
    cert_chain: Vec<CertificateDer<'static>>,
    private_key: PrivateKeyDer<'static>,
    mtc: Option<Arc<dyn AdditionalCertificate>>,
) -> Result<ServerConfig, Box<dyn std::error::Error>> {
    fips::assert_fips_module()?;
    let resolved = resolve_policy(false)?;
    let builder = tls::server_builder(&resolved.tls)?.with_no_client_auth();
    let mut config = with_certificates(builder, cert_chain, private_key, mtc)
        .map_err(|e| format!("Failed to create HTTP/3 TLS config: {e}"))?;
    fips::assert_fips_server_config(&config)?;

    // 0-RTT (early data) is replayable (RFC 9001 §9.2, RFC 8470). Rewrap and
    // media key-request are non-idempotent with no per-request replay guard, so
    // refuse early data; the only cost is one extra RTT on session resumption.
    config.max_early_data_size = 0;
    config.alpn_protocols = vec![b"h3".to_vec()];
    Ok(config)
}

/// Build a [`CryptoProvider`] for the resolved policy (used by tests, QUIC
/// client harnesses and `arks-probe`).
#[cfg(any(test, feature = "http3"))]
#[cfg_attr(not(test), allow(dead_code))] // arks itself uses it only in tests
pub fn crypto_provider(allow_tls12: bool) -> Result<Arc<CryptoProvider>, CryptoError> {
    let resolved = resolve_policy(allow_tls12)?;
    tls::crypto_provider(&resolved.tls).map(Arc::new)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crypto::{KxGroup, TlsVersion};

    #[test]
    fn fips_module_is_active_and_default_provider_installs() {
        fips::assert_fips_module().expect("AWS-LC FIPS module must be active");
        install_default_provider().expect("install default crypto-profile provider");
        // Calling a second time must remain idempotent.
        install_default_provider().expect("idempotent default provider install");
    }

    #[test]
    fn default_policy_is_tls13_only_and_pq_first() {
        let resolved = resolve_policy(false).expect("resolve Preferred");
        assert_eq!(resolved.tls.versions, vec![TlsVersion::Tls13]);
        assert!(
            resolved
                .tls
                .kx_groups
                .first()
                .is_some_and(|g| g.is_post_quantum()),
            "expected post-quantum group first, got {:?}",
            resolved.tls.kx_groups
        );
        assert!(
            resolved
                .tls
                .kx_groups
                .iter()
                .any(|g| matches!(g, KxGroup::Secp256r1)),
            "classical P-256 fallback should stay enabled for interop"
        );
    }

    #[test]
    fn rollback_policy_admits_tls12_with_tls13_preferred() {
        let resolved = resolve_policy(true).expect("resolve Fips1403");
        assert_eq!(
            resolved.tls.versions,
            vec![TlsVersion::Tls13, TlsVersion::Tls12]
        );
    }
}
