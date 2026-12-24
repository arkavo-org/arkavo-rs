use super::*;
use crate::modules::license::envelope_mlkem::MlKemEnvelopeKey;
use crate::modules::license::key_envelope::{EnvelopeKey, EnvelopeKeys, kid_of_spki};
use crate::modules::license::tdf_policy::check_manifest_with_payload;
use crate::modules::rsa_key::RsaPrivateKey;
use p256::ecdsa::{SigningKey, signature::Signer};
use p256::elliptic_curve::Generate;
use p256::pkcs8::EncodePublicKey;
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

pub(crate) const APP_ID: &str = "TEAMID1234.com.example.recorder";
pub(crate) const KAS_URL: &str = "https://kas.example.com";

/// ArkavoMediaKit's test files, commit
/// c8efd036a8864487d15d96dbcb4d7313d50d8b78, unchanged. Every key is a
/// throwaway one; see the README there.
fn read(file: &str) -> Vec<u8> {
    let root = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/src/modules/license/assessment_fixtures/"
    );
    std::fs::read(format!("{root}{file}")).unwrap()
}

fn dek() -> [u8; 32] {
    let text = String::from_utf8(read("dek.hex")).unwrap();
    hex::decode(text.trim()).unwrap().try_into().unwrap()
}

/// A fixture's manifest with its DEK wrapped to `key` instead of the
/// fixtures' own ML-KEM key, which the wrapped key alone depends on.
pub(crate) fn rewrapped(file: &str, key: &MlKemEnvelopeKey) -> Vec<u8> {
    let mut manifest: Value = serde_json::from_slice(&read(file)).unwrap();
    let kao = &mut manifest["encryptionInformation"]["keyAccess"][0];
    kao["wrappedKey"] = json!(STANDARD.encode(key.wrap(&dek())));
    kao["kid"] = json!(kid_of_spki(key.spki_der()));
    serde_json::to_vec(&manifest).unwrap()
}

pub(crate) fn payload(file: &str) -> Vec<u8> {
    read(file)
}

fn open(manifest: &str, payload: &str) -> Result<CheckedPolicy, LicenseError> {
    let key = MlKemEnvelopeKey::generate();
    let manifest = rewrapped(manifest, &key);
    let rsa = RsaPrivateKey::from_pkcs8_pem(&super::super::fixtures::fixtures().key_pem).unwrap();
    let keys = EnvelopeKeys::with_keys(EnvelopeKey::MlKem(key), vec![]).unwrap();
    check_manifest_with_payload(
        &manifest,
        Some(&read(payload)),
        Some(&rsa),
        Some(&keys),
        &[KAS_URL.into()],
    )
}

fn valid() -> CheckedPolicy {
    open("valid-none/manifest.json", "valid-none/0.payload").unwrap()
}

fn settings<'a>(vars: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
    move |name| {
        vars.iter()
            .find(|(n, _)| *n == name)
            .map(|(_, v)| v.to_string())
    }
}

pub(crate) fn check_with(url: &str, more: &[(&str, &str)]) -> AssessmentCheck {
    let mut vars = vec![
        ("MEDIA_REQUIRE_ASSESSMENT", "on"),
        ("MEDIA_ASSESSMENT_APP_ID", APP_ID),
    ];
    vars.extend(more);
    AssessmentCheck::from_vars(settings(&vars), url)
        .unwrap()
        .unwrap()
}

fn pdp(server: &MockServer) -> PlatformPdp {
    PlatformPdp::new(
        &server.uri(),
        format!("{}/oauth/token", server.uri()),
        "arks-media".into(),
        "s".into(),
    )
    .unwrap()
}

async fn tokens(server: &MockServer) {
    Mock::given(method("POST"))
        .and(path("/oauth/token"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"access_token": "svc", "expires_in": 3600})),
        )
        .mount(server)
        .await;
}

fn key_id(key: &VerifyingKey) -> [u8; 32] {
    Sha256::digest(key.to_sec1_point(false).as_bytes()).into()
}

fn answer(key: &VerifyingKey) -> Value {
    json!({
        "keyId": URL_SAFE_NO_PAD.encode(key_id(key)),
        "publicKey": STANDARD.encode(key.to_public_key_der().unwrap().as_bytes()),
        "appIdHash": hex::encode(Sha256::digest(APP_ID)),
        "appEnv": "production",
        "keyPolicyVerified": true,
        "validationCategory": 2,
    })
}

fn route(id: [u8; 32]) -> String {
    format!("/device-keys/{}", URL_SAFE_NO_PAD.encode(id))
}

/// The fixtures' device key.
fn device() -> VerifyingKey {
    let expected: Value = serde_json::from_slice(&read("expected.json")).unwrap();
    let point = expected["device"]["publicKey"].as_str().unwrap();
    VerifyingKey::from_sec1_bytes(&STANDARD.decode(point).unwrap()).unwrap()
}

/// Mounts identity's answer for the fixtures' device on `server`, `times` times.
pub(crate) async fn mount_device(server: &MockServer, times: u64) {
    let key = device();
    Mock::given(method("GET"))
        .and(path(route(key_id(&key))))
        .and(header("authorization", "Bearer svc"))
        .respond_with(ResponseTemplate::new(200).set_body_json(answer(&key)))
        .expect(times)
        .mount(server)
        .await;
}

async fn identity() -> MockServer {
    let server = MockServer::start().await;
    tokens(&server).await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(404).set_body_json(json!({"error": "not_found"})))
        .with_priority(10)
        .mount(&server)
        .await;
    server
}

#[tokio::test]
async fn every_producer_case_ends_as_its_description_says() {
    let server = identity().await;
    // One lookup for every case with this key: the answer is cached.
    mount_device(&server, 1).await;
    let (check, pdp) = (check_with(&server.uri(), &[]), pdp(&server));
    let expected: Value = serde_json::from_slice(&read("expected.json")).unwrap();
    let cases = expected["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 21);
    for case in cases {
        let text = |member: &str| case[member].as_str().unwrap();
        let name = text("name");
        let result = match open(text("manifest"), text("payload")) {
            Ok(policy) => check.check(&policy, &pdp).await,
            Err(e) => Err(e),
        };
        let reason = match name {
            "valid-none" | "valid-nudity-violence" => {
                assert_eq!(text("result"), "accept");
                assert_eq!(result, Ok(()), "{name}");
                continue;
            }
            "changed-statement" | "other-key" | "alg-none" | "alg-hs512" => {
                "assessment: binding refused"
            }
            // The id is fixed, so this fails before the binding is read.
            "changed-id" => "assessment: malformed assertion",
            "no-assertion" => "assessment: no assertions",
            "two-assessments" => "assessment: more than one",
            "duplicate-id" => "assessment: repeated assertion id",
            "wrong-case-schema" => "assessment: unsupported schema",
            "categories-differ" => "assessment: categories differ from the policy",
            "other-recording" => "assessment: device signature refused",
            "category-3" | "category-missing" | "category-number" => {
                "assessment: build category refused"
            }
            "other-app" => "assessment: signed by another app",
            "changed-key-id" => "assessment: unknown device key",
            "no-device-signature" => "assessment: no device signature",
            "extra-member" | "changed-media-key" => "manifest refused",
            other => panic!("unexpected case {other}"),
        };
        assert_eq!(text("result"), "refuse");
        assert_eq!(result, Err(LicenseError::Forbidden(reason)), "{name}");
    }
}

#[tokio::test]
async fn a_withdrawn_check_and_other_build_categories_follow_the_settings() {
    let server = identity().await;
    mount_device(&server, 2).await;
    let pdp = pdp(&server);
    let policy = valid();
    let digest = bound_record(policy.evidence.as_ref().unwrap())
        .unwrap()
        .config_digest;
    let other = URL_SAFE_NO_PAD.encode([7; 32]);
    let list = format!("{other}, {digest}");
    let withdrawn = check_with(
        &server.uri(),
        &[("MEDIA_ASSESSMENT_WITHDRAWN_DIGESTS", &list)],
    );
    assert_eq!(
        withdrawn.check(&policy, &pdp).await,
        Err(refuse("assessment: check withdrawn"))
    );
    let unrelated = check_with(
        &server.uri(),
        &[("MEDIA_ASSESSMENT_WITHDRAWN_DIGESTS", &other)],
    );
    assert_eq!(unrelated.check(&policy, &pdp).await, Ok(()));
    // A test system may accept development builds.
    let development = check_with(&server.uri(), &[("MEDIA_ASSESSMENT_BUILD_CATEGORIES", "3")]);
    let built = open("category-3/manifest.json", "category-3/0.payload").unwrap();
    assert_eq!(development.check(&built, &pdp).await, Ok(()));
}

#[tokio::test]
async fn older_forms_and_retired_envelope_keys_are_refused() {
    let server = identity().await;
    mount_device(&server, 0).await;
    let (check, pdp) = (check_with(&server.uri(), &[]), pdp(&server));
    let mut policy = valid();
    policy.evidence.as_mut().unwrap().mlkem = false;
    assert_eq!(
        check.check(&policy, &pdp).await,
        Err(refuse("assessment: envelope key is retired"))
    );
    policy.evidence = None;
    assert_eq!(
        check.check(&policy, &pdp).await,
        Err(refuse("assessment: not a key-envelope package"))
    );
}

#[tokio::test]
async fn a_key_identity_vouches_for_only_in_part_is_refused_and_not_cached() {
    let policy = valid();
    let device = device();
    let without = |member: &str| {
        let mut a = answer(&device);
        a.as_object_mut().unwrap().remove(member);
        a
    };
    let with = |member: &str, value: Value| {
        let mut a = answer(&device);
        a[member] = value;
        a
    };
    let app = "assessment: device key is another app's";
    let env = "assessment: device key isn't a production key";
    let checks = "assessment: device key didn't pass the key checks";
    for (body, reason) in [
        (without("appIdHash"), app),
        (with("appIdHash", json!(hex::encode([1; 32]))), app),
        (without("appEnv"), env),
        (with("appEnv", json!("development")), env),
        (without("keyPolicyVerified"), checks),
        (with("keyPolicyVerified", json!(false)), checks),
        (with("keyPolicyVerified", json!("true")), checks),
    ] {
        let server = identity().await;
        Mock::given(method("GET"))
            .and(path(route(key_id(&device))))
            .respond_with(ResponseTemplate::new(200).set_body_json(&body))
            .expect(2)
            .mount(&server)
            .await;
        let (check, pdp) = (check_with(&server.uri(), &[]), pdp(&server));
        for _ in 0..2 {
            assert_eq!(
                check.check(&policy, &pdp).await,
                Err(refuse(reason)),
                "{body}"
            );
        }
    }
}

#[tokio::test]
async fn a_fault_at_identity_is_a_503() {
    let policy = valid();
    let device = device();
    let other = *SigningKey::generate().verifying_key();
    let mut another_key = answer(&device);
    another_key["publicKey"] = answer(&other)["publicKey"].clone();
    let mut no_key = answer(&device);
    no_key["publicKey"] = json!("AAAA");
    for response in [
        ResponseTemplate::new(400),
        ResponseTemplate::new(401),
        ResponseTemplate::new(403),
        // The route is missing: not identity's answer about a key.
        ResponseTemplate::new(404),
        ResponseTemplate::new(404).set_body_json(json!({"error": "no such route"})),
        ResponseTemplate::new(429),
        ResponseTemplate::new(500),
        ResponseTemplate::new(302).insert_header("location", "/elsewhere"),
        ResponseTemplate::new(200).set_body_string("not JSON"),
        ResponseTemplate::new(200).set_body_json(another_key),
        ResponseTemplate::new(200).set_body_json(no_key),
    ] {
        let server = identity().await;
        Mock::given(method("GET"))
            .and(path(route(key_id(&device))))
            .respond_with(response)
            .mount(&server)
            .await;
        assert_eq!(
            check_with(&server.uri(), &[])
                .check(&policy, &pdp(&server))
                .await,
            Err(LicenseError::Unavailable("device key lookup failed"))
        );
    }
    // Not reachable at all.
    let server = identity().await;
    assert_eq!(
        check_with("http://127.0.0.1:9", &[])
            .check(&policy, &pdp(&server))
            .await,
        Err(LicenseError::Unavailable("device key lookup failed"))
    );
}

#[tokio::test]
async fn an_expired_service_token_is_renewed_once() {
    let server = identity().await;
    let device = device();
    Mock::given(method("GET"))
        .and(path(route(key_id(&device))))
        .respond_with(ResponseTemplate::new(401))
        .up_to_n_times(1)
        .expect(1)
        .mount(&server)
        .await;
    mount_device(&server, 1).await;
    let check = check_with(&server.uri(), &[]);
    assert_eq!(check.check(&valid(), &pdp(&server)).await, Ok(()));
}

fn cbor(value: &Cbor) -> Vec<u8> {
    let mut out = Vec::new();
    ciborium::ser::into_writer(value, &mut out).unwrap();
    out
}

fn text(s: &str) -> Cbor {
    Cbor::Text(s.into())
}

fn authenticator_data(extensions: &[u8]) -> Vec<u8> {
    let mut data = Sha256::digest(APP_ID).to_vec();
    data.push(0x40);
    data.extend([0, 0, 0, 9]);
    data.extend_from_slice(extensions);
    data
}

fn build(category: u32) -> (Cbor, Cbor) {
    (
        text(BUILD_CATEGORY),
        Cbor::Bytes(category.to_le_bytes().to_vec()),
    )
}

#[test]
fn the_build_category_is_read_by_structure() {
    let app: [u8; 32] = Sha256::digest(APP_ID).into();
    let signature: Signature = SigningKey::generate().sign(b"x");
    let run = |data: Vec<u8>| {
        AppAttestAssertion {
            signature,
            authenticator_data: data,
        }
        .check_app(&app, &[2, 4])
        .is_ok()
    };
    let map = |entries: Vec<(Cbor, Cbor)>| cbor(&Cbor::Map(entries));
    for category in [2, 4] {
        assert!(run(authenticator_data(&map(vec![build(category)]))));
    }
    // Apple may add members, such as the bundle version its guide names.
    assert!(run(authenticator_data(&map(vec![
        (text("apple_bundle_version_01"), text("825")),
        build(4),
    ]))));
    for category in [0, 1, 3, 5, 6, 10, 0x0200_0000] {
        assert!(!run(authenticator_data(&map(vec![build(category)]))));
    }
    let short = map(vec![(text(BUILD_CATEGORY), Cbor::Bytes(vec![2]))]);
    let mut trailing = map(vec![build(2)]);
    trailing.push(0);
    for bad in [
        vec![],
        short,
        trailing,
        map(vec![build(2), build(2)]),
        map(vec![build(3), build(2)]),
        cbor(&Cbor::Array(vec![])),
    ] {
        assert!(!run(authenticator_data(&bad)));
    }
    assert!(!run(vec![]));
    assert!(!run(app.to_vec()));
}

#[test]
fn the_app_attest_object_is_closed() {
    let signature: Signature = SigningKey::generate().sign(b"x");
    let signature = (
        text("signature"),
        Cbor::Bytes(signature.to_der().as_bytes().to_vec()),
    );
    let data = (text("authenticatorData"), Cbor::Bytes(vec![1; 37]));
    let parse = |entries: Vec<(Cbor, Cbor)>| AppAttestAssertion::parse(&cbor(&Cbor::Map(entries)));
    assert!(parse(vec![signature.clone(), data.clone()]).is_ok());
    let extra = (text("x"), Cbor::Bytes(vec![]));
    let not_der = (text("signature"), Cbor::Bytes(vec![1; 64]));
    for bad in [
        vec![signature.clone()],
        vec![data.clone()],
        vec![signature.clone(), data.clone(), extra],
        vec![signature.clone(), data.clone(), data.clone()],
        vec![not_der, data.clone()],
    ] {
        assert!(parse(bad).is_err());
    }
    let mut trailing = cbor(&Cbor::Map(vec![signature, data]));
    trailing.push(0);
    assert!(AppAttestAssertion::parse(&trailing).is_err());
}

/// What a Mac really sends: authnz-rs `tests/fixtures/appattest/assertion.json`,
/// a development build of Arkavo Creator on macOS 27. Nothing in it is secret.
#[test]
fn a_real_mac_assertion_verifies() {
    const POINT: &str =
        "BKsY/Ih5HShwPaHBeZyWo0PucrQ1O4sKIsumQgaKlWwCrSq+MJw2SfIIv7+nSXnMa4jfn6bPTCirYGNkR4MCfvA=";
    const CLIENT_DATA_HASH: &str =
        "732ed2a2f8b75705bb9e84ff452bd63a8e8dcd45b2c828ad1395ed4ab82a6690";
    const ASSERTION: &str = "omlzaWduYXR1cmVYSDBGAiEAgnCl84SARb+FvL6tJKL6zfE1R8m+8VrWcW8xYyEOXxwCIQDP6afU/tiKwdd+pYYfi1Upt3YlNZSCNMbYZbCX/PN3x3FhdXRoZW50aWNhdG9yRGF0YVhJ6i3vyee/FLgysPteStqPCvDhFNyp/HdBzaF9h1zxvAHAAAAABqF4HGFwcGxlX3ZhbGlkYXRpb25fY2F0ZWdvcnlfMDFEAwAAAA==";
    let key = VerifyingKey::from_sec1_bytes(&STANDARD.decode(POINT).unwrap()).unwrap();
    assert_eq!(
        STANDARD.encode(key_id(&key)),
        "u462U4pkguwk52Jwr+73m/UVmE/HJdPkegNEv9Nqx+g="
    );
    let assertion = AppAttestAssertion::parse(&STANDARD.decode(ASSERTION).unwrap()).unwrap();
    let hash = hex::decode(CLIENT_DATA_HASH).unwrap();
    assert_eq!(assertion.verify(&key, &hash), Ok(()));
    assert!(assertion.verify(&key, &[0; 32]).is_err());
    let app: [u8; 32] = Sha256::digest("M8GS7ZT95Y.com.arkavo.ArkavoCreator").into();
    assert_eq!(assertion.check_app(&app, &[3]), Ok(()));
    assert!(assertion.check_app(&app, &[2, 4]).is_err());
}

/// An assertion over `record` bound with the fixtures' DEK under `header`.
fn bound(evidence: &Evidence, header: &str) -> Value {
    let mut assertion = evidence.assertions[0].clone();
    let signature = assertion["binding"]["signature"].as_str().unwrap();
    let claims = signature.split('.').nth(1).unwrap();
    let signed = format!("{}.{claims}", URL_SAFE_NO_PAD.encode(header));
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&evidence.dek).unwrap();
    mac.update(signed.as_bytes());
    let mac = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
    assertion["binding"]["signature"] = json!(format!("{signed}.{mac}"));
    assertion
}

#[test]
fn the_binding_header_is_closed() {
    let mut evidence = valid().evidence.unwrap();
    for (header, accepted) in [
        (r#"{"alg":"HS256"}"#, true),
        (r#"{"typ":"JWT","alg":"HS256"}"#, true),
        (r#"{"alg":"HS256","jwk":{"kty":"oct","k":"AA"}}"#, false),
        (r#"{"alg":"HS256","x5c":["AA"]}"#, false),
        (r#"{"alg":"none","alg":"HS256"}"#, false),
        (r#"{"alg":"hs256"}"#, false),
    ] {
        evidence.assertions = json!([bound(&evidence, header)]);
        assert_eq!(bound_record(&evidence).is_ok(), accepted, "{header}");
    }
}

#[test]
fn the_binding_covers_this_payload_and_this_key() {
    let mut evidence = valid().evidence.unwrap();
    evidence.payload_tag[0] ^= 1;
    assert!(bound_record(&evidence).is_err());
    evidence.payload_tag[0] ^= 1;
    assert!(bound_record(&evidence).is_ok());
    evidence.dek[0] ^= 1;
    assert!(bound_record(&evidence).is_err());
}

#[test]
fn other_assertions_are_ignored_unless_they_repeat_an_id() {
    let mut evidence = valid().evidence.unwrap();
    let ours = evidence.assertions[0].clone();
    let other = |id: &str| json!({"id": id, "type": "handling", "statement": {"schema": "urn:x"}});
    evidence.assertions = json!([other("a"), ours, other("b"), {"statement": 1}, 7]);
    assert!(bound_record(&evidence).is_ok());
    for repeated in [
        json!([ours, other("assessment")]),
        json!([ours, other("a"), other("a")]),
    ] {
        evidence.assertions = repeated;
        assert_eq!(
            bound_record(&evidence).err(),
            Some(refuse("assessment: repeated assertion id"))
        );
    }
}

#[test]
fn the_fixed_members_and_the_schema_version_are_required() {
    let mut evidence = valid().evidence.unwrap();
    let ours = evidence.assertions[0].clone();
    for (pointer, value) in [
        ("/type", "handling"),
        ("/scope", "payload"),
        ("/appliesToState", "encrypted"),
        ("/statement/format", "json"),
        (
            "/statement/schema",
            "urn:arkavo:creator:assessment-record:1",
        ),
        (
            "/statement/schema",
            "urn:arkavo:creator:assessment-record:20",
        ),
        ("/statement/schema", "urn:arkavo:creator:assessment-record:"),
        (
            "/statement/schema",
            "URN:ARKAVO:CREATOR:ASSESSMENT-RECORD:2",
        ),
        ("/binding/method", "JWS"),
    ] {
        let mut changed = ours.clone();
        *changed.pointer_mut(pointer).unwrap() = json!(value);
        evidence.assertions = json!([changed]);
        assert!(bound_record(&evidence).is_err(), "{pointer} {value}");
    }
    for parent in ["", "/statement", "/binding"] {
        let mut changed = ours.clone();
        changed.pointer_mut(parent).unwrap()["x"] = json!("y");
        evidence.assertions = json!([changed]);
        assert!(
            bound_record(&evidence).is_err(),
            "extra member in {parent:?}"
        );
    }
}

#[test]
fn a_record_has_one_spelling() {
    let digest = URL_SAFE_NO_PAD.encode([7; 32]);
    let record = |categories: &str, coverage: &str| {
        format!(
            r#"{{"categories":{categories},"configDigest":"{digest}","coverage":"{coverage}","schema":"{SCHEMA}"}}"#
        )
    };
    for categories in [
        "[]",
        r#"["nudity"]"#,
        r#"["violence"]"#,
        r#"["nudity","violence"]"#,
    ] {
        assert!(parse_record(&record(categories, "complete")).is_ok());
    }
    let good = record("[]", "complete");
    for bad in [
        record(r#"["violence","nudity"]"#, "complete"),
        record(r#"["nudity","nudity"]"#, "complete"),
        record(r#"["none"]"#, "complete"),
        record(r#"["Nudity"]"#, "complete"),
        record(r#""nudity""#, "complete"),
        record("[]", "partial"),
        record("[ ]", "complete"),
        good.replace(&digest, &digest[1..]),
        good.replace(&digest, &format!("{digest}=")),
        good.replace(":2\"", ":1\""),
        good.replace("}", ",\"x\":1}"),
        good.replacen('{', r#"{"categories":[],"#, 1),
        format!("{good}\n"),
        format!("{good}{}", " ".repeat(MAX_RECORD)),
        "[]".into(),
        String::new(),
    ] {
        assert!(parse_record(&bad).is_err(), "{bad}");
    }
}

#[test]
fn policy_categories_are_exact() {
    let read = |values: &[&str]| {
        let fqns: Vec<String> = values.iter().map(|v| v.to_string()).collect();
        policy_categories(&fqns).ok()
    };
    const V: &str = "https://arkavo.net/attr/content-category/value/";
    let (none, nudity, violence) = (
        format!("{V}none"),
        format!("{V}nudity"),
        format!("{V}violence"),
    );
    let campaign = "https://patreon.arkavo.com/attr/campaign/value/1";
    let similar = "https://arkavo.net/attr/content-category-2/value/x";
    assert_eq!(read(&[campaign, &none, similar]), Some(vec![]));
    assert_eq!(
        read(&[&violence, campaign, &nudity]),
        Some(vec!["nudity".into(), "violence".into()])
    );
    for bad in [
        vec![campaign],
        vec![&none, &none],
        vec![&none, &nudity],
        vec![&nudity, &nudity],
        vec![&none, "https://arkavo.net/attr/content-category/value/gore"],
        vec![
            &none,
            "https://arkavo.net/attr/Content-Category/value/nudity",
        ],
        vec!["https://arkavo.net/attr/content-category/value/None"],
        vec!["HTTPS://arkavo.net/attr/content-category/value/none"],
        vec![&none, "https://arkavo.net/attr/content-category"],
        vec![
            &none,
            "https://arkavo.net/attr/content-category/VALUE/nudity",
        ],
    ] {
        assert_eq!(read(&bad), None, "{bad:?}");
    }
}

#[test]
fn a_malformed_setting_stops_startup() {
    let load = |vars: &[(&str, &str)]| {
        AssessmentCheck::from_vars(settings(vars), "https://identity.example").map(|c| c.is_some())
    };
    let on = ("MEDIA_REQUIRE_ASSESSMENT", "on");
    let app = ("MEDIA_ASSESSMENT_APP_ID", APP_ID);
    let digest = URL_SAFE_NO_PAD.encode([7; 32]);
    assert_eq!(load(&[]), Ok(false));
    assert_eq!(load(&[("MEDIA_REQUIRE_ASSESSMENT", "off"), app]), Ok(false));
    assert_eq!(load(&[on, app]), Ok(true));
    assert_eq!(
        load(&[on, app, ("MEDIA_ASSESSMENT_WITHDRAWN_DIGESTS", &digest)]),
        Ok(true)
    );
    for bad in [
        vec![("MEDIA_REQUIRE_ASSESSMENT", "true"), app],
        vec![on],
        vec![on, ("MEDIA_ASSESSMENT_APP_ID", "com.example.recorder")],
        vec![on, app, ("MEDIA_ASSESSMENT_BUILD_CATEGORIES", "")],
        vec![on, app, ("MEDIA_ASSESSMENT_BUILD_CATEGORIES", "2,x")],
        vec![on, app, ("MEDIA_ASSESSMENT_WITHDRAWN_DIGESTS", "abc")],
        vec![
            on,
            app,
            ("MEDIA_ASSESSMENT_WITHDRAWN_DIGESTS", &digest[1..]),
        ],
    ] {
        assert!(load(&bad).is_err(), "{bad:?}");
    }
}
