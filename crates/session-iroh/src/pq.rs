//! The QUIC crypto provider for session-object endpoints.
//!
//! Every peer is an Arkavo service or identity, so there is no classical
//! fallback: key exchange is ML-KEM-1024 (FIPS 203, CNSA 2.0) only, and a
//! peer that can't do it does not connect.
//!
//! The endpoint's own identity (its `EndpointId`) is an Ed25519 key, which
//! iroh does not let a provider change. A push is therefore authorized by a
//! classical key, while what it carries is signed with ML-DSA-87; the
//! replay rules in [`crate::SessionObjects`] are what keep a forged or
//! replayed push from doing more than re-send what identity signed.

use rustls::crypto::{CryptoProvider, SupportedKxGroup, aws_lc_rs};

/// Key-exchange groups: ML-KEM-1024 only.
pub const KX_GROUPS: &[&dyn SupportedKxGroup] = &[aws_lc_rs::kx_group::MLKEM1024];

/// The aws-lc-rs provider with [`KX_GROUPS`].
pub fn provider() -> CryptoProvider {
    CryptoProvider {
        kx_groups: KX_GROUPS.to_vec(),
        ..aws_lc_rs::default_provider()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::NamedGroup;

    #[test]
    fn only_ml_kem_1024() {
        let names: Vec<NamedGroup> = provider().kx_groups.iter().map(|g| g.name()).collect();
        assert_eq!(names, [NamedGroup::MLKEM1024]);
    }
}
