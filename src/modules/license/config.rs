//! Env → license state. Missing credentials fail closed (key requests 503),
//! they never fall back to issuing unauthorized keys.

use super::assessment::AssessmentCheck;
use super::envelope_mlkem::MlKemEnvelopeKey;
use super::key_envelope::{EnvelopeKey, EnvelopeKeys};
use super::pdp::PlatformPdp;
use super::person_token::PersonTokenVerifier;
use super::tdf_policy::normalize_kas_url;
use crate::modules::authzen::cose_keys::CoseKeyCache;
use crate::modules::rsa_key::{RsaPrivateKey, RsaPublicKey};
use std::sync::Arc;

pub struct LicenseAuthz {
    pub pdp: PlatformPdp,
    pub kas_urls: Vec<String>,
    pub lease_secs: u32,
    /// The KSM-only wrapping keys for the key-envelope profile: the current
    /// one and any retired ones (`envelope_keys_from_env`). Unset: envelope
    /// manifests are refused.
    pub envelope_keys: Option<Arc<EnvelopeKeys>>,
    /// Set: a key is released only for a key-envelope package with a valid
    /// signed assessment (`MEDIA_REQUIRE_ASSESSMENT`).
    pub assessment: Option<AssessmentCheck>,
}

fn read_envelope_key(var: &str, path: &str) -> Result<RsaPrivateKey, String> {
    let pem = std::fs::read_to_string(path).map_err(|e| format!("{var} {path} unreadable: {e}"))?;
    RsaPrivateKey::from_pkcs8_pem(&pem)
        .map_err(|_| format!("{var} {path} is not a PKCS#8 RSA private key"))
}

/// `MEDIA_ENVELOPE_KMS_KEY_ID` set: the ML-KEM-1024 key in AWS KMS is the
/// current key, and `MEDIA_ENVELOPE_RSA_KEY_PATH` and
/// `MEDIA_ENVELOPE_RSA_RETIRED_KEY_PATHS` are retired RSA keys that still
/// open packages made before it. Unset: `MEDIA_ENVELOPE_RSA_KEY_PATH` is the
/// current key, as before.
async fn envelope_keys_from_env() -> Result<Option<Arc<EnvelopeKeys>>, String> {
    let kms_key_id = std::env::var("MEDIA_ENVELOPE_KMS_KEY_ID")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let mut rsa_paths: Vec<(&str, String)> = Vec::new();
    if let Ok(path) = std::env::var("MEDIA_ENVELOPE_RSA_KEY_PATH") {
        rsa_paths.push(("MEDIA_ENVELOPE_RSA_KEY_PATH", path));
    }
    let retired_paths: Vec<String> = std::env::var("MEDIA_ENVELOPE_RSA_RETIRED_KEY_PATHS")
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    if rsa_paths.is_empty() && !retired_paths.is_empty() {
        return Err(
            "MEDIA_ENVELOPE_RSA_RETIRED_KEY_PATHS needs MEDIA_ENVELOPE_RSA_KEY_PATH".into(),
        );
    }
    rsa_paths.extend(
        retired_paths
            .into_iter()
            .map(|p| ("MEDIA_ENVELOPE_RSA_RETIRED_KEY_PATHS", p)),
    );
    let mut rsa_keys = rsa_paths
        .iter()
        .map(|(var, path)| read_envelope_key(var, path).map(EnvelopeKey::Rsa))
        .collect::<Result<Vec<_>, _>>()?;
    let current = match kms_key_id {
        Some(key_id) => EnvelopeKey::MlKem(
            MlKemEnvelopeKey::kms(key_id)
                .await
                .map_err(|e| format!("MEDIA_ENVELOPE_KMS_KEY_ID: {e}"))?,
        ),
        None if rsa_keys.is_empty() => {
            nanotdf::info!(
                "FairPlay key-envelope profile disabled: neither MEDIA_ENVELOPE_KMS_KEY_ID \
                 nor MEDIA_ENVELOPE_RSA_KEY_PATH is set"
            );
            return Ok(None);
        }
        None => rsa_keys.remove(0),
    };
    let keys = EnvelopeKeys::with_keys(current, rsa_keys)?;
    nanotdf::info!(
        "FairPlay key-envelope profile enabled: current kid {} ({}), {} retired",
        keys.current_kid(),
        keys.current_alg(),
        keys.kids().count() - 1
    );
    Ok(Some(Arc::new(keys)))
}

fn issuer() -> String {
    std::env::var("OIDC_ISSUER").unwrap_or_else(|_| "https://identity.arkavo.net".to_string())
}

/// This host's platform audience when `MEDIA_PLATFORM_AUDIENCE` is unset. Viewer
/// tokens and suspension readers' tokens must name it.
pub const DEFAULT_PLATFORM_AUDIENCE: &str = "https://platform.arkavo.net";

pub fn person_verifier_from_env() -> PersonTokenVerifier {
    let iss = issuer();
    let keys_url = format!("{}/.well-known/cose-keys", iss.trim_end_matches('/'));
    let aud = std::env::var("MEDIA_PLATFORM_AUDIENCE")
        .unwrap_or_else(|_| DEFAULT_PLATFORM_AUDIENCE.to_string());
    PersonTokenVerifier::new(CoseKeyCache::new(keys_url), iss, aud)
}

/// The DeviceCheck token verifier for C2PA signing (arkavo-rs#133): identity's
/// COSE keys and issuer, as for passkey tokens.
#[cfg(feature = "c2pa_signing")]
pub fn device_verifier_from_env(
    app_ids: std::collections::HashSet<String>,
) -> crate::modules::c2pa_device::DeviceTokenVerifier {
    let iss = issuer();
    let keys_url = format!("{}/.well-known/cose-keys", iss.trim_end_matches('/'));
    crate::modules::c2pa_device::DeviceTokenVerifier::new(CoseKeyCache::new(keys_url), iss, app_ids)
}

pub async fn license_authz_from_env(
    platform_url: Option<&str>,
) -> Result<Option<LicenseAuthz>, String> {
    let Some(platform_url) = platform_url else {
        nanotdf::warn!("FairPlay licensing disabled: OPENTDF_PLATFORM_URL is unset");
        return Ok(None);
    };
    let Ok(secret) = std::env::var("ARKS_MEDIA_CLIENT_SECRET") else {
        nanotdf::warn!("FairPlay licensing disabled: ARKS_MEDIA_CLIENT_SECRET is unset");
        return Ok(None);
    };
    let client_id =
        std::env::var("ARKS_MEDIA_CLIENT_ID").unwrap_or_else(|_| "arks-media".to_string());
    let token_url = format!("{}/oauth/token", issuer().trim_end_matches('/'));
    let raw_kas = std::env::var("MEDIA_KAS_URLS")
        .unwrap_or_else(|_| "https://platform.arkavo.net".to_string());
    let kas_urls = raw_kas
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| normalize_kas_url(s).ok_or_else(|| format!("invalid MEDIA_KAS_URLS entry: {s}")))
        .collect::<Result<Vec<_>, _>>()?;
    let lease_secs = match std::env::var("MEDIA_FPS_LEASE_SECONDS") {
        Ok(s) => s
            .parse::<u32>()
            .map_err(|_| format!("invalid MEDIA_FPS_LEASE_SECONDS: {s}"))?,
        Err(_) => 3600,
    };
    if lease_secs == 0 {
        return Err("MEDIA_FPS_LEASE_SECONDS must be > 0 (0 means no lease)".into());
    }
    let envelope_keys = envelope_keys_from_env().await?;
    if let Some(keys) = &envelope_keys {
        check_platform_mlkem_key(platform_url, keys).await?;
    }
    let assessment = AssessmentCheck::from_vars(|name| std::env::var(name).ok(), &issuer())?;
    if assessment.is_some() {
        require_mlkem_envelope_key(envelope_keys.as_deref())?;
    }
    let pdp = PlatformPdp::new(platform_url, token_url, client_id, secret)?;
    Ok(Some(LicenseAuthz {
        pdp,
        kas_urls,
        lease_secs,
        envelope_keys,
        assessment,
    }))
}

/// Only packages wrapped to the ML-KEM envelope key can pass the assessment
/// check, so without that key every key request would be refused.
fn require_mlkem_envelope_key(keys: Option<&EnvelopeKeys>) -> Result<(), String> {
    if keys.is_some_and(|k| k.mlkem_spkis().next().is_some()) {
        return Ok(());
    }
    Err("MEDIA_REQUIRE_ASSESSMENT=on needs MEDIA_ENVELOPE_KMS_KEY_ID".into())
}

/// The key-envelope DEK must be wrapped to a key only the KSM holds: one the
/// KAS also holds would let any entitled viewer rewrap the DEK and read the
/// raw track keys, bypassing FairPlay. That holds for retired keys too.
pub fn check_envelope_key(
    envelope: Option<&EnvelopeKeys>,
    kas: Option<&RsaPrivateKey>,
) -> Result<(), String> {
    if let (Some(envelope), Some(kas)) = (envelope, kas) {
        let kas = RsaPublicKey::from(kas);
        if envelope.rsa_keys().any(|k| RsaPublicKey::from(k) == kas) {
            return Err(
                "MEDIA_ENVELOPE_RSA_KEY_PATH and MEDIA_ENVELOPE_RSA_RETIRED_KEY_PATHS \
                        must not include the KAS RSA key: the platform KAS would release \
                        envelope DEKs to any entitled viewer."
                    .to_string(),
            );
        }
    }
    Ok(())
}

/// The ML-KEM envelope key must not be the platform KAS's ML-KEM key, for
/// the same reason as `check_envelope_key`: the platform would rewrap new
/// packages' DEKs for any entitled viewer. Both keys live in the same AWS
/// account, so arks compares its key with the one the platform publishes
/// (ConnectRPC `kas.AccessService/PublicKey` for `mlkem:1024`, which needs no
/// token; the platform's REST `/kas/v2/kas_public_key` does) and refuses to
/// start on a match. A platform that can't be reached or has no ML-KEM key only logs a
/// warning: arks may start before the platform does.
async fn check_platform_mlkem_key(platform_url: &str, keys: &EnvelopeKeys) -> Result<(), String> {
    let ours: Vec<&[u8]> = keys.mlkem_spkis().collect();
    if ours.is_empty() {
        return Ok(());
    }
    let url = format!(
        "{}/kas.AccessService/PublicKey",
        platform_url.trim_end_matches('/')
    );
    let fetched = async {
        let response = crate::modules::http_client::builder()
            .timeout(std::time::Duration::from_secs(5))
            .build()
            .map_err(|e| e.to_string())?
            .post(&url)
            .json(&serde_json::json!({"algorithm": "mlkem:1024"}))
            .send()
            .await
            .map_err(|e| e.to_string())?
            .error_for_status()
            .map_err(|e| e.to_string())?;
        let body: serde_json::Value = response.json().await.map_err(|e| e.to_string())?;
        body.get("publicKey")
            .and_then(serde_json::Value::as_str)
            .map(str::to_string)
            .ok_or_else(|| "no publicKey in the response".to_string())
    }
    .await;
    match fetched {
        Ok(pem) => {
            if pem_der(&pem).is_some_and(|der| ours.contains(&der.as_slice())) {
                return Err(
                    "MEDIA_ENVELOPE_KMS_KEY_ID is the platform KAS's ML-KEM key: the \
                     platform KAS would release envelope DEKs to any entitled viewer."
                        .to_string(),
                );
            }
            Ok(())
        }
        Err(e) => {
            nanotdf::warn!(
                "Could not compare the envelope ML-KEM key with the platform KAS key \
                 ({url}): {e}"
            );
            Ok(())
        }
    }
}

/// The DER inside a single PEM block.
fn pem_der(pem: &str) -> Option<Vec<u8>> {
    use base64::Engine;
    let body: String = pem
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with("-----"))
        .collect();
    base64::engine::general_purpose::STANDARD.decode(body).ok()
}

/// Licensing gates RSA-wrapped TDF keys behind a platform decision. The local
/// OpenTDF-compat `/kas/v2/rewrap` shim would unwrap the same keys with no
/// decision, so with licensing and the RSA key both live, that route must be
/// forwarded to the platform instead.
pub fn check_rewrap_exposure(
    licensing: bool,
    rsa_loaded: bool,
    forwards_rest: bool,
) -> Result<(), String> {
    if licensing && rsa_loaded && !forwards_rest {
        return Err(
            "FairPlay licensing requires KAS_PROXY_MODE=rest|both: the local \
                    /kas/v2/rewrap shim would release the same RSA-wrapped keys without \
                    a policy decision."
                .to_string(),
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_required_assessment_needs_the_mlkem_envelope_key() {
        let rsa = RsaPrivateKey::from_pkcs8_pem(
            &crate::modules::license::fixtures::fixtures().envelope_key_pem,
        )
        .unwrap();
        let rsa = EnvelopeKeys::new(rsa, vec![]).unwrap();
        let mlkem = EnvelopeKey::MlKem(MlKemEnvelopeKey::generate());
        let mlkem = EnvelopeKeys::with_keys(mlkem, vec![]).unwrap();
        assert!(require_mlkem_envelope_key(None).is_err());
        assert!(require_mlkem_envelope_key(Some(&rsa)).is_err());
        assert!(require_mlkem_envelope_key(Some(&mlkem)).is_ok());
    }

    #[tokio::test]
    async fn envelope_mlkem_key_must_differ_from_the_platform_kas_key() {
        use super::super::envelope_mlkem::MlKemEnvelopeKey;
        use wiremock::matchers::{body_json, method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let ours = MlKemEnvelopeKey::generate();
        let our_pem = ours.public_key_pem();
        let other_pem = MlKemEnvelopeKey::generate().public_key_pem();
        let keys = EnvelopeKeys::with_keys(EnvelopeKey::MlKem(ours), vec![]).unwrap();
        let serve = |pem: String| async move {
            let server = MockServer::start().await;
            Mock::given(method("POST"))
                .and(path("/kas.AccessService/PublicKey"))
                .and(body_json(serde_json::json!({"algorithm": "mlkem:1024"})))
                .respond_with(
                    ResponseTemplate::new(200)
                        .set_body_json(serde_json::json!({"publicKey": pem, "kid": "m1"})),
                )
                .mount(&server)
                .await;
            server
        };
        let same = serve(our_pem).await;
        assert!(check_platform_mlkem_key(&same.uri(), &keys).await.is_err());
        let different = serve(other_pem).await;
        assert!(
            check_platform_mlkem_key(&different.uri(), &keys)
                .await
                .is_ok()
        );
        // Unreachable or without an ML-KEM key: start anyway.
        let empty = MockServer::start().await;
        assert!(check_platform_mlkem_key(&empty.uri(), &keys).await.is_ok());
        assert!(
            check_platform_mlkem_key("http://127.0.0.1:9", &keys)
                .await
                .is_ok()
        );
        // RSA-only envelope keys don't ask the platform at all.
        let f = super::super::fixtures::fixtures();
        let rsa = EnvelopeKeys::new(
            RsaPrivateKey::from_pkcs8_pem(&f.envelope_key_pem).unwrap(),
            vec![],
        )
        .unwrap();
        assert!(check_platform_mlkem_key(&same.uri(), &rsa).await.is_ok());
    }

    #[test]
    fn envelope_key_must_differ_from_the_kas_key() {
        let f = super::super::fixtures::fixtures();
        let kas = RsaPrivateKey::from_pkcs8_pem(&f.key_pem).unwrap();
        let envelope = RsaPrivateKey::from_pkcs8_pem(&f.envelope_key_pem).unwrap();
        let retired = RsaPrivateKey::from_pkcs8_pem(&f.envelope_retired_key_pem).unwrap();
        let as_current = EnvelopeKeys::new(kas.clone(), vec![]).unwrap();
        let msg = check_envelope_key(Some(&as_current), Some(&kas)).unwrap_err();
        assert!(msg.contains("MEDIA_ENVELOPE_RSA_KEY_PATH"), "{msg}");
        let as_retired = EnvelopeKeys::new(envelope.clone(), vec![kas.clone()]).unwrap();
        assert!(check_envelope_key(Some(&as_retired), Some(&kas)).is_err());
        let ok = EnvelopeKeys::new(envelope, vec![retired]).unwrap();
        assert!(check_envelope_key(Some(&ok), Some(&kas)).is_ok());
        assert!(check_envelope_key(None, Some(&kas)).is_ok());
        assert!(check_envelope_key(Some(&ok), None).is_ok());
    }

    #[test]
    fn rewrap_exposure_refuses_only_licensing_with_rsa_and_local_rest() {
        for licensing in [false, true] {
            for rsa_loaded in [false, true] {
                for forwards_rest in [false, true] {
                    let r = check_rewrap_exposure(licensing, rsa_loaded, forwards_rest);
                    if licensing && rsa_loaded && !forwards_rest {
                        let msg = r.unwrap_err();
                        assert!(msg.contains("KAS_PROXY_MODE=rest|both"), "{msg}");
                        assert!(msg.contains("/kas/v2/rewrap"), "{msg}");
                    } else {
                        assert!(
                            r.is_ok(),
                            "licensing={licensing} rsa={rsa_loaded} rest={forwards_rest}"
                        );
                    }
                }
            }
        }
    }
}
