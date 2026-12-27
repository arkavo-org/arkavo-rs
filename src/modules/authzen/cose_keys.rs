//! COSE_Key Set cache (catalog CwtVerifier algorithm: 60s min refresh, 10s fetch).

use crate::modules::authzen::cwt_verify::VerifyError;
use crate::modules::authzen::identity_key::IdentityKey;
use ciborium::value::Value;
use coset::AsCborValue;
use p256::ecdsa::VerifyingKey;
use std::collections::HashMap;
use std::time::{Duration, Instant};
use tokio::sync::RwLock;

const KEY_REFRESH_MIN_INTERVAL: Duration = Duration::from_secs(60);
/// After a failed key-set fetch, further misses fail fast for this long
/// instead of each fetching again.
const FAILED_FETCH_COOLDOWN: Duration = Duration::from_secs(1);
const KEY_FETCH_TIMEOUT: Duration = Duration::from_secs(10);

struct KeyCache {
    keys: HashMap<Vec<u8>, IdentityKey>,
    last_fetch: Option<Instant>,
    /// When the last fetch failed; cleared by a successful fetch.
    last_failed: Option<Instant>,
}

pub struct CoseKeyCache {
    cose_keys_url: Option<String>,
    http: reqwest::Client,
    cache: RwLock<KeyCache>,
    /// A cached key older than this is re-fetched before use, so a rotated-out
    /// or revoked kid stops verifying without waiting for a process restart.
    max_age: Duration,
    /// Serializes refreshes. `resolve` runs before any signature check, so
    /// without this an unauthenticated caller sending unknown kids turns each
    /// request into an outbound fetch against the identity service.
    fetch_lock: tokio::sync::Mutex<()>,
}

fn bounded_http_client() -> reqwest::Client {
    crate::modules::http_client::builder()
        .timeout(KEY_FETCH_TIMEOUT)
        .build()
        .expect("reqwest client")
}

const KEY_MAX_AGE: Duration = Duration::from_secs(300);

impl CoseKeyCache {
    pub fn new(cose_keys_url: String) -> Self {
        Self::with_max_age(cose_keys_url, KEY_MAX_AGE)
    }

    pub fn with_max_age(cose_keys_url: String, max_age: Duration) -> Self {
        Self {
            cose_keys_url: Some(cose_keys_url),
            http: bounded_http_client(),
            cache: RwLock::new(KeyCache {
                keys: HashMap::new(),
                last_fetch: None,
                last_failed: None,
            }),
            max_age,
            fetch_lock: tokio::sync::Mutex::new(()),
        }
    }

    #[cfg(test)]
    pub fn with_static_keys<K: Into<IdentityKey>>(keys: Vec<(Vec<u8>, K)>) -> Self {
        Self {
            cose_keys_url: None,
            http: bounded_http_client(),
            cache: RwLock::new(KeyCache {
                keys: keys.into_iter().map(|(kid, k)| (kid, k.into())).collect(),
                last_fetch: None,
                last_failed: None,
            }),
            max_age: KEY_MAX_AGE,
            fetch_lock: tokio::sync::Mutex::new(()),
        }
    }

    /// These keys, from an identity that can't be reached any more: a key that
    /// isn't among them can't be looked up.
    #[cfg(test)]
    pub fn offline_with<K: Into<IdentityKey>>(keys: Vec<(Vec<u8>, K)>) -> Self {
        let mut cache = Self::with_static_keys(keys);
        cache.cose_keys_url = Some("http://127.0.0.1:1/".into());
        cache.cache.get_mut().last_fetch = Instant::now().checked_sub(KEY_MAX_AGE / 2);
        cache
    }

    pub async fn resolve(&self, kid: &[u8]) -> Result<IdentityKey, VerifyError> {
        if let Some(k) = self.fresh_lookup(kid).await {
            return Ok(k);
        }
        self.refresh_keys().await?;
        self.lookup(kid).await.ok_or(VerifyError::UnknownKid)
    }

    /// The miss-throttle must never outlive `max_age`, or an expired set would
    /// be served from cache anyway because the refresh it triggers is skipped.
    fn refresh_throttle(&self) -> Duration {
        KEY_REFRESH_MIN_INTERVAL.min(self.max_age)
    }

    async fn lookup(&self, kid: &[u8]) -> Option<IdentityKey> {
        self.cache.read().await.keys.get(kid).cloned()
    }

    /// A hit only counts while the set it came from is younger than `max_age`.
    async fn fresh_lookup(&self, kid: &[u8]) -> Option<IdentityKey> {
        let cache = self.cache.read().await;
        let fresh = cache.last_fetch.is_some_and(|t| t.elapsed() < self.max_age);
        if fresh {
            cache.keys.get(kid).cloned()
        } else {
            None
        }
    }

    async fn refresh_keys(&self) -> Result<(), VerifyError> {
        let Some(url) = &self.cose_keys_url else {
            return Ok(());
        };
        {
            let cache = self.cache.read().await;
            if let Some(last) = cache.last_fetch
                && last.elapsed() < self.refresh_throttle()
            {
                return Ok(());
            }
            if cache
                .last_failed
                .is_some_and(|t| t.elapsed() < FAILED_FETCH_COOLDOWN)
            {
                return Err(VerifyError::KeySet);
            }
        }

        let _guard = self.fetch_lock.lock().await;
        // Another task may have refreshed while we waited for the guard.
        {
            let cache = self.cache.read().await;
            if let Some(last) = cache.last_fetch
                && last.elapsed() < self.refresh_throttle()
            {
                return Ok(());
            }
            if cache
                .last_failed
                .is_some_and(|t| t.elapsed() < FAILED_FETCH_COOLDOWN)
            {
                return Err(VerifyError::KeySet);
            }
        }

        let fetched = self.fetch(url).await;
        let mut cache = self.cache.write().await;
        match fetched {
            Ok(keys) => {
                let names: Vec<String> = keys.iter().map(|(kid, k)| describe(kid, k)).collect();
                nanotdf::info!("Refreshed COSE key set: {}", names.join(", "));
                cache.keys = keys.into_iter().collect();
                cache.last_fetch = Some(Instant::now());
                cache.last_failed = None;
                Ok(())
            }
            Err(e) => {
                cache.last_failed = Some(Instant::now());
                Err(e)
            }
        }
    }

    async fn fetch(&self, url: &str) -> Result<Vec<(Vec<u8>, IdentityKey)>, VerifyError> {
        let resp = self.http.get(url).send().await.map_err(|e| {
            nanotdf::warn!("cose-keys GET {url}: {e}");
            VerifyError::KeySet
        })?;
        if !resp.status().is_success() {
            nanotdf::warn!("cose-keys GET {url}: HTTP {}", resp.status());
            return Err(VerifyError::KeySet);
        }
        let body = resp.bytes().await.map_err(|e| {
            nanotdf::warn!("cose-keys body: {e}");
            VerifyError::KeySet
        })?;
        let keys = parse_cose_key_set(&body).map_err(|e| {
            nanotdf::warn!("cose-keys parse: {e}");
            VerifyError::KeySet
        })?;
        Ok(keys)
    }
}

/// `ML-DSA-87 kid 3f2a…`: which keys this process has loaded, for a rotation.
fn describe(kid: &[u8], key: &IdentityKey) -> String {
    let short = hex::encode(&kid[..kid.len().min(8)]);
    format!("{} kid {short}", key.alg_name())
}

/// Entries this server can't use are skipped, so identity may publish others.
pub fn parse_cose_key_set(bytes: &[u8]) -> Result<Vec<(Vec<u8>, IdentityKey)>, String> {
    let value: Value = ciborium::de::from_reader(bytes).map_err(|e| e.to_string())?;
    let Value::Array(entries) = value else {
        return Err("key set is not a CBOR array".into());
    };
    let mut out = Vec::with_capacity(entries.len());
    for entry in entries {
        let key = match coset::CoseKey::from_cbor_value(entry) {
            Ok(k) => k,
            Err(e) => {
                nanotdf::warn!("Skipping unparseable COSE key in set: {e:?}");
                continue;
            }
        };
        match IdentityKey::from_cose_key(&key) {
            Ok(vk) if !key.key_id.is_empty() => out.push((key.key_id.clone(), vk)),
            Ok(_) => nanotdf::warn!("Skipping COSE key without kid"),
            Err(e) => nanotdf::warn!("Skipping unusable COSE key: {e}"),
        }
    }
    if out.is_empty() {
        return Err("no usable keys in key set".into());
    }
    Ok(out)
}

pub(crate) fn p256_from_cose_key(key: &coset::CoseKey) -> Result<VerifyingKey, String> {
    use coset::iana::{Ec2KeyParameter, EnumI64};

    if key.kty != coset::KeyType::Assigned(coset::iana::KeyType::EC2) {
        return Err("kty is not EC2".into());
    }
    let mut x: Option<&[u8]> = None;
    let mut y: Option<&[u8]> = None;
    let mut crv_ok = false;
    for (label, value) in &key.params {
        match label {
            coset::Label::Int(l) if *l == Ec2KeyParameter::Crv as i64 => {
                crv_ok = matches!(
                    value,
                    Value::Integer(i)
                        if i128::from(*i) == i128::from(coset::iana::EllipticCurve::P_256.to_i64())
                );
            }
            coset::Label::Int(l) if *l == Ec2KeyParameter::X as i64 => {
                if let Value::Bytes(b) = value {
                    x = Some(b);
                }
            }
            coset::Label::Int(l) if *l == Ec2KeyParameter::Y as i64 => {
                if let Value::Bytes(b) = value {
                    y = Some(b);
                }
            }
            _ => {}
        }
    }
    if !crv_ok {
        return Err("crv is not P-256".into());
    }
    let (x, y) = (
        x.ok_or_else(|| "missing x".to_string())?,
        y.ok_or_else(|| "missing y".to_string())?,
    );
    if x.len() != 32 || y.len() != 32 {
        return Err("x/y are not 32 bytes".into());
    }
    let mut sec1 = Vec::with_capacity(65);
    sec1.push(0x04);
    sec1.extend_from_slice(x);
    sec1.extend_from_slice(y);
    VerifyingKey::from_sec1_bytes(&sec1).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::modules::authzen::cwt_verify::test_support::keypair;
    use std::sync::Arc;

    #[test]
    fn key_set_roundtrip() {
        let (_, vk) = keypair();
        let point = vk.to_sec1_point(false);
        let cose_key = coset::CoseKeyBuilder::new_ec2_pub_key(
            coset::iana::EllipticCurve::P_256,
            point.x().unwrap().to_vec(),
            point.y().unwrap().to_vec(),
        )
        .algorithm(coset::iana::Algorithm::ES256)
        .key_id(b"kid-1".to_vec())
        .build();
        let set = Value::Array(vec![cose_key.to_cbor_value().unwrap()]);
        let mut bytes = Vec::new();
        ciborium::ser::into_writer(&set, &mut bytes).unwrap();
        let keys = parse_cose_key_set(&bytes).unwrap();
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].0, b"kid-1".to_vec());
        assert_eq!(keys[0].1, vk.into());
    }

    #[tokio::test]
    async fn static_keys_resolve() {
        let (_, vk) = keypair();
        let cache = CoseKeyCache::with_static_keys(vec![(b"kid-1".to_vec(), vk)]);
        assert_eq!(cache.resolve(b"kid-1").await.unwrap(), vk.into());
        assert_eq!(
            cache.resolve(b"missing").await.unwrap_err(),
            VerifyError::UnknownKid
        );
    }

    #[tokio::test]
    async fn failed_fetch_does_not_suppress_retry() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let (_, vk) = keypair();
        let point = vk.to_sec1_point(false);
        let cose_key = coset::CoseKeyBuilder::new_ec2_pub_key(
            coset::iana::EllipticCurve::P_256,
            point.x().unwrap().to_vec(),
            point.y().unwrap().to_vec(),
        )
        .algorithm(coset::iana::Algorithm::ES256)
        .key_id(b"kid-1".to_vec())
        .build();
        let set = Value::Array(vec![cose_key.to_cbor_value().unwrap()]);
        let mut key_bytes = Vec::new();
        ciborium::ser::into_writer(&set, &mut key_bytes).unwrap();

        let upstream = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/.well-known/cose-keys"))
            .respond_with(ResponseTemplate::new(503))
            .up_to_n_times(1)
            .expect(1)
            .mount(&upstream)
            .await;
        Mock::given(method("GET"))
            .and(path("/.well-known/cose-keys"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(key_bytes))
            .expect(1)
            .mount(&upstream)
            .await;

        let cache = CoseKeyCache::new(format!("{}/.well-known/cose-keys", upstream.uri()));
        assert_eq!(
            cache.resolve(b"kid-1").await.unwrap_err(),
            VerifyError::KeySet
        );
        // Within the cooldown a miss fails fast; after it, the next miss
        // fetches again and recovers.
        tokio::time::sleep(FAILED_FETCH_COOLDOWN + Duration::from_millis(100)).await;
        assert_eq!(cache.resolve(b"kid-1").await.unwrap(), vk.into());
    }

    fn key_set_bytes(kid: &[u8]) -> Vec<u8> {
        let (_, vk) = keypair();
        let point = vk.to_sec1_point(false);
        let cose_key = coset::CoseKeyBuilder::new_ec2_pub_key(
            coset::iana::EllipticCurve::P_256,
            point.x().unwrap().to_vec(),
            point.y().unwrap().to_vec(),
        )
        .algorithm(coset::iana::Algorithm::ES256)
        .key_id(kid.to_vec())
        .build();
        let set = Value::Array(vec![cose_key.to_cbor_value().unwrap()]);
        let mut bytes = Vec::new();
        ciborium::ser::into_writer(&set, &mut bytes).unwrap();
        bytes
    }

    /// A cache hit must not be served forever: once the entry is older than the
    /// max age the set is re-fetched, so a rotated-out kid stops verifying
    /// without waiting for a process restart.
    #[tokio::test]
    async fn expired_cache_drops_a_rotated_out_kid() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let upstream = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/.well-known/cose-keys"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(key_set_bytes(b"kid-1")))
            .up_to_n_times(1)
            .mount(&upstream)
            .await;
        Mock::given(method("GET"))
            .and(path("/.well-known/cose-keys"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(key_set_bytes(b"kid-2")))
            .mount(&upstream)
            .await;

        let cache = CoseKeyCache::with_max_age(
            format!("{}/.well-known/cose-keys", upstream.uri()),
            Duration::from_secs(0),
        );
        assert!(cache.resolve(b"kid-1").await.is_ok());
        assert_eq!(
            cache.resolve(b"kid-1").await.unwrap_err(),
            VerifyError::UnknownKid,
            "a kid removed from the published set must stop resolving"
        );
    }

    /// A failed fetch makes further misses fail fast for the cooldown instead
    /// of each fetching again; a later success clears it.
    #[tokio::test]
    async fn a_failed_fetch_is_not_retried_per_request() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let upstream = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/.well-known/cose-keys"))
            .respond_with(ResponseTemplate::new(503))
            .expect(1)
            .mount(&upstream)
            .await;
        let cache = CoseKeyCache::new(format!("{}/.well-known/cose-keys", upstream.uri()));
        for _ in 0..5 {
            assert_eq!(
                cache.resolve(b"kid-x").await.unwrap_err(),
                VerifyError::KeySet
            );
        }
        upstream.verify().await;
    }

    /// Concurrent misses must collapse into one outbound fetch. The lookup is
    /// reachable before any signature check, so one fetch per request would let
    /// an unauthenticated caller amplify against the identity service.
    #[tokio::test]
    async fn concurrent_misses_collapse_into_one_fetch() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let upstream = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/.well-known/cose-keys"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_bytes(key_set_bytes(b"kid-1"))
                    .set_delay(Duration::from_millis(150)),
            )
            .mount(&upstream)
            .await;

        let cache = Arc::new(CoseKeyCache::new(format!(
            "{}/.well-known/cose-keys",
            upstream.uri()
        )));
        let mut handles = Vec::new();
        for i in 0..8 {
            let c = cache.clone();
            handles.push(tokio::spawn(async move {
                let kid = format!("unknown-{i}");
                c.resolve(kid.as_bytes()).await
            }));
        }
        for h in handles {
            let _ = h.await.unwrap();
        }
        let got = upstream.received_requests().await.unwrap();
        assert_eq!(
            got.len(),
            1,
            "8 concurrent misses issued {} fetches; expected single-flight",
            got.len()
        );
    }

    /// The run-up set lists ES256 and ML-DSA-87; an entry this server can't
    /// use beside them is skipped. After the cutover only ML-DSA-87 is listed.
    #[test]
    fn a_set_may_mix_algorithms() {
        use crate::modules::authzen::identity_key::test_support::{
            PQ_KID, ml_dsa_cose_key, ml_dsa_keypair,
        };
        let (_, vk) = keypair();
        let point = vk.to_sec1_point(false);
        let es = coset::CoseKeyBuilder::new_ec2_pub_key(
            coset::iana::EllipticCurve::P_256,
            point.x().unwrap().to_vec(),
            point.y().unwrap().to_vec(),
        )
        .algorithm(coset::iana::Algorithm::ES256)
        .key_id(b"kid-1".to_vec())
        .build();
        let mut es384 = es.clone();
        es384.alg = Some(coset::Algorithm::Assigned(coset::iana::Algorithm::ES384));
        es384.key_id = b"kid-2".to_vec();
        let mut other_akp = ml_dsa_cose_key();
        other_akp.alg = Some(coset::Algorithm::Assigned(
            coset::iana::Algorithm::ML_DSA_65,
        ));
        let unknown = Value::Map(vec![(Value::Integer(1.into()), Value::Integer(99.into()))]);
        let encode = |entries: Vec<Value>| {
            let mut bytes = Vec::new();
            ciborium::ser::into_writer(&Value::Array(entries), &mut bytes).unwrap();
            bytes
        };
        let pq = ml_dsa_cose_key().to_cbor_value().unwrap();
        let set = encode(vec![
            es.to_cbor_value().unwrap(),
            pq.clone(),
            es384.to_cbor_value().unwrap(),
            other_akp.to_cbor_value().unwrap(),
            unknown.clone(),
        ]);
        let pq_entry = (PQ_KID.to_vec(), ml_dsa_keypair().1);
        assert_eq!(
            parse_cose_key_set(&set).unwrap(),
            vec![(b"kid-1".to_vec(), vk.into()), pq_entry.clone()]
        );
        assert_eq!(
            parse_cose_key_set(&encode(vec![pq])).unwrap(),
            vec![pq_entry]
        );
        assert!(parse_cose_key_set(&encode(vec![unknown])).is_err());
    }

    /// Once identity stops listing a key, its tokens stop verifying when the
    /// cached set ages out: no setting is needed to refuse ES256 afterwards.
    #[tokio::test]
    async fn a_key_dropped_from_the_set_stops_resolving() {
        use crate::modules::authzen::identity_key::test_support::{PQ_KID, ml_dsa_cose_key};
        use wiremock::matchers::method;
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let (_, vk) = keypair();
        let point = vk.to_sec1_point(false);
        let es = coset::CoseKeyBuilder::new_ec2_pub_key(
            coset::iana::EllipticCurve::P_256,
            point.x().unwrap().to_vec(),
            point.y().unwrap().to_vec(),
        )
        .key_id(b"kid-1".to_vec())
        .build();
        let encode = |keys: Vec<coset::CoseKey>| {
            let set = keys
                .into_iter()
                .map(|k| k.to_cbor_value().unwrap())
                .collect();
            let mut bytes = Vec::new();
            ciborium::ser::into_writer(&Value::Array(set), &mut bytes).unwrap();
            bytes
        };
        let upstream = MockServer::start().await;
        for (body, times) in [
            (encode(vec![es, ml_dsa_cose_key()]), 1),
            (encode(vec![ml_dsa_cose_key()]), 10),
        ] {
            Mock::given(method("GET"))
                .respond_with(ResponseTemplate::new(200).set_body_bytes(body))
                .up_to_n_times(times)
                .mount(&upstream)
                .await;
        }
        let max_age = Duration::from_millis(200);
        let cache = CoseKeyCache::with_max_age(upstream.uri(), max_age);
        assert!(cache.resolve(b"kid-1").await.is_ok());
        assert!(cache.resolve(PQ_KID).await.is_ok());
        tokio::time::sleep(max_age * 2).await;
        assert_eq!(
            cache.resolve(b"kid-1").await.unwrap_err(),
            VerifyError::UnknownKid
        );
        assert!(cache.resolve(PQ_KID).await.is_ok());
    }
}
