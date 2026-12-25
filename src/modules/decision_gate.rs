//! Shape check on the public decision route (`AUTHZ_PROXY=on`,
//! devsecops#58): which caller may call which decision method, in which
//! shape, before arks forwards it to the platform.
//!
//! - A person (passkey token): `GetDecision` only, about the caller's own
//!   token (`withRequestToken: true`), action `read` or `publish`, one
//!   resource with 1–[`MAX_FQNS`] value FQNs. `publish` lets Creator show only
//!   the audiences the account may publish to; the answer grants nothing, and
//!   the catalog node decides again at publishing.
//! - A service client in `AUTHZ_PROXY_SERVICE_CLIENT_IDS` (the catalog node):
//!   `GetDecisionMultiResource` only, an `entityChain` of at most
//!   [`MAX_CHAIN_ENTITIES`] entities (person, up to two devices, environment), action `read` or `publish`,
//!   1–[`MAX_RESOURCES`] resources of 1–[`MAX_FQNS`] FQNs each.
//! - Every other method or caller: 404 `unimplemented`.
//!
//! Connect JSON only (no `Connect-Protocol-Version` header needed), at most
//! [`MAX_BODY`] bytes, no obligations (`fulfillableObligationFqns` absent or
//! `[]`).
//!
//! The token is read here **without** verifying its signature: it only picks
//! the rule. The platform verifies the same `Authorization` header (issuer,
//! signature, audience, expiry) and its role policy allows persons
//! `GetDecision` only, so a forged token gets nothing a real one would not.
//! That keeps this check to a CBOR decode and a JSON walk (about 3 µs measured),
//! with no network call and no second signature check. There is no rate
//! limit: the caps bound what one request can cost.

use std::collections::HashSet;
use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{Path, Request, State};
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde_json::{Map, Value};

use crate::modules::authzen::cwt_subject::{parse_client_ids, service_client_id};
use crate::modules::authzen::cwt_verify::claims_for_routing_unverified;
use crate::modules::license::person_token::{PASSKEY_AUD, is_person_sub};
use crate::modules::platform_proxy::{PlatformProxyState, forward};

/// Request body cap for a decision. The entity chain carries up to three
/// tokens (the person's and two devices'), each up to 65,536 characters.
pub const MAX_BODY: usize = 256 * 1024;
/// Value FQNs per resource.
pub const MAX_FQNS: usize = 32;
/// Resources per `GetDecisionMultiResource` (the node's catalog page).
pub const MAX_RESOURCES: usize = 8;
/// Entities in a service caller's entity chain: the person, up to two devices
/// and the environment.
pub const MAX_CHAIN_ENTITIES: usize = 4;
/// Length of one value FQN.
const MAX_FQN_LEN: usize = 1024;

const GET_DECISION: &str = "GetDecision";
const GET_DECISION_MULTI: &str = "GetDecisionMultiResource";

/// Who may call the decision route.
#[derive(Debug, Default)]
pub struct DecisionGate {
    /// Service client ids allowed `GetDecisionMultiResource`.
    pub service_clients: HashSet<String>,
}

impl DecisionGate {
    /// `AUTHZ_PROXY_SERVICE_CLIENT_IDS`, a comma list; unset or empty allows
    /// no service caller.
    pub fn from_env() -> Self {
        Self {
            service_clients: std::env::var("AUTHZ_PROXY_SERVICE_CLIENT_IDS")
                .map(|v| parse_client_ids(&v))
                .unwrap_or_default(),
        }
    }
}

pub struct DecisionRouteState {
    pub proxy: Arc<PlatformProxyState>,
    pub gate: DecisionGate,
}

#[derive(Debug, PartialEq, Eq)]
enum Caller {
    Person,
    Service,
}

/// A refusal, in Connect's error shape.
#[derive(Debug, PartialEq, Eq)]
pub enum Refusal {
    Unauthenticated,
    Unimplemented,
    InvalidArgument(&'static str),
    TooLarge,
}

impl IntoResponse for Refusal {
    fn into_response(self) -> Response {
        let (status, code, message) = match self {
            Refusal::Unauthenticated => (
                StatusCode::UNAUTHORIZED,
                "unauthenticated",
                "missing or malformed bearer token",
            ),
            Refusal::Unimplemented => (StatusCode::NOT_FOUND, "unimplemented", "not available"),
            Refusal::InvalidArgument(m) => (StatusCode::BAD_REQUEST, "invalid_argument", m),
            Refusal::TooLarge => (
                StatusCode::PAYLOAD_TOO_LARGE,
                "resource_exhausted",
                "request too large",
            ),
        };
        let body = serde_json::json!({ "code": code, "message": message });
        (
            status,
            [(CONTENT_TYPE, "application/json")],
            body.to_string(),
        )
            .into_response()
    }
}

/// `POST /authorization.v2.AuthorizationService/:method`.
pub async fn decision(
    State(state): State<Arc<DecisionRouteState>>,
    Path(method): Path<String>,
    req: Request,
) -> Response {
    let (parts, body) = req.into_parts();
    let body = match axum::body::to_bytes(body, MAX_BODY).await {
        Ok(b) => b,
        Err(_) => return Refusal::TooLarge.into_response(),
    };
    if let Err(refusal) = state.gate.check(&parts.headers, &method, &body) {
        return refusal.into_response();
    }
    match forward(&state.proxy, &parts, body).await {
        Ok(resp) => resp,
        Err(status) => status.into_response(),
    }
}

impl DecisionGate {
    /// Every check, in order: caller, method, content type, body shape.
    pub fn check(&self, headers: &HeaderMap, method: &str, body: &Bytes) -> Result<(), Refusal> {
        let caller = self.caller(headers)?;
        match (&caller, method) {
            (Caller::Person, GET_DECISION) | (Caller::Service, GET_DECISION_MULTI) => {}
            _ => return Err(Refusal::Unimplemented),
        }
        let json = headers
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(';').next())
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("application/json"));
        if !json {
            return Err(Refusal::InvalidArgument("Connect JSON only"));
        }
        let Ok(Value::Object(req)) = serde_json::from_slice::<Value>(body) else {
            return Err(Refusal::InvalidArgument("body is not a JSON object"));
        };
        match caller {
            Caller::Person => person_request(&req),
            Caller::Service => service_request(&req),
        }
    }

    fn caller(&self, headers: &HeaderMap) -> Result<Caller, Refusal> {
        let token = headers
            .get(AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|a| {
                a.strip_prefix("Bearer ")
                    .or_else(|| a.strip_prefix("bearer "))
            })
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or(Refusal::Unauthenticated)?;
        let claims = claims_for_routing_unverified(token).map_err(|_| Refusal::Unauthenticated)?;
        if let Some(id) = service_client_id(&claims) {
            return if self.service_clients.contains(id) {
                Ok(Caller::Service)
            } else {
                Err(Refusal::Unimplemented)
            };
        }
        if claims.aud.contains(PASSKEY_AUD) && is_person_sub(&claims.sub) && !claims.agent_marker {
            return Ok(Caller::Person);
        }
        Err(Refusal::Unimplemented)
    }
}

/// `{entityIdentifier: {withRequestToken: true}, action: {name: read|publish},
/// resource: <one resource>}`, nothing else.
fn person_request(req: &Map<String, Value>) -> Result<(), Refusal> {
    exact_keys(
        req,
        &["entityIdentifier", "action", "resource"],
        &["fulfillableObligationFqns"],
    )?;
    no_obligations(req)?;
    let entity = object(req.get("entityIdentifier"), "entityIdentifier")?;
    exact_keys(entity, &["withRequestToken"], &[])?;
    if entity.get("withRequestToken") != Some(&Value::Bool(true)) {
        return Err(Refusal::InvalidArgument(
            "entityIdentifier must be withRequestToken: true",
        ));
    }
    action(req.get("action"), &["read", "publish"])?;
    resource(req.get("resource"))
}

/// `{entityIdentifier: {entityChain: {...}}, action: {name: read|publish},
/// resources: [1..=MAX_RESOURCES]}`, nothing else.
fn service_request(req: &Map<String, Value>) -> Result<(), Refusal> {
    exact_keys(
        req,
        &["entityIdentifier", "action", "resources"],
        &["fulfillableObligationFqns"],
    )?;
    no_obligations(req)?;
    let entity = object(req.get("entityIdentifier"), "entityIdentifier")?;
    exact_keys(entity, &["entityChain"], &[])?;
    let chain = object(entity.get("entityChain"), "entityChain")?;
    exact_keys(chain, &["entities"], &["ephemeralId"])?;
    match chain.get("entities") {
        Some(Value::Array(e))
            if !e.is_empty() && e.len() <= MAX_CHAIN_ENTITIES && e.iter().all(Value::is_object) => {
        }
        _ => {
            return Err(Refusal::InvalidArgument(
                "entityChain.entities must hold 1 to 4 entities",
            ));
        }
    }
    action(req.get("action"), &["read", "publish"])?;
    match req.get("resources") {
        Some(Value::Array(rs)) if !rs.is_empty() && rs.len() <= MAX_RESOURCES => {
            rs.iter().try_for_each(|r| resource(Some(r)))
        }
        _ => Err(Refusal::InvalidArgument(
            "resources must hold 1 to 8 resources",
        )),
    }
}

/// `fulfillableObligationFqns` may be present only as an empty array.
fn no_obligations(req: &Map<String, Value>) -> Result<(), Refusal> {
    match req.get("fulfillableObligationFqns") {
        None => Ok(()),
        Some(Value::Array(a)) if a.is_empty() => Ok(()),
        _ => Err(Refusal::InvalidArgument("obligations are not accepted")),
    }
}

fn action(v: Option<&Value>, allowed: &[&str]) -> Result<(), Refusal> {
    let a = object(v, "action")?;
    exact_keys(a, &["name"], &[])?;
    match a.get("name") {
        Some(Value::String(n)) if allowed.contains(&n.as_str()) => Ok(()),
        _ => Err(Refusal::InvalidArgument("action not allowed")),
    }
}

/// `{attributeValues: {fqns: [1..=MAX_FQNS https URLs]}}`, with an optional
/// `ephemeralId`.
fn resource(v: Option<&Value>) -> Result<(), Refusal> {
    let r = object(v, "resource")?;
    exact_keys(r, &["attributeValues"], &["ephemeralId"])?;
    if let Some(id) = r.get("ephemeralId")
        && !id.is_string()
    {
        return Err(Refusal::InvalidArgument("ephemeralId must be a string"));
    }
    let av = object(r.get("attributeValues"), "attributeValues")?;
    exact_keys(av, &["fqns"], &[])?;
    match av.get("fqns") {
        Some(Value::Array(f))
            if !f.is_empty()
                && f.len() <= MAX_FQNS
                && f.iter().all(|x| {
                    x.as_str()
                        .is_some_and(|s| s.len() <= MAX_FQN_LEN && s.starts_with("https://"))
                }) =>
        {
            Ok(())
        }
        _ => Err(Refusal::InvalidArgument(
            "a resource holds 1 to 32 attribute value FQNs",
        )),
    }
}

fn object<'a>(v: Option<&'a Value>, what: &'static str) -> Result<&'a Map<String, Value>, Refusal> {
    match v {
        Some(Value::Object(m)) => Ok(m),
        _ => Err(Refusal::InvalidArgument(match what {
            "entityIdentifier" => "entityIdentifier must be an object",
            "entityChain" => "entityChain must be an object",
            "action" => "action must be an object",
            "attributeValues" => "attributeValues must be an object",
            _ => "resource must be an object",
        })),
    }
}

/// `m` holds every key of `required`, and otherwise only keys of `optional`.
fn exact_keys(m: &Map<String, Value>, required: &[&str], optional: &[&str]) -> Result<(), Refusal> {
    let known = m
        .keys()
        .all(|k| required.contains(&k.as_str()) || optional.contains(&k.as_str()));
    if known && required.iter().all(|k| m.contains_key(*k)) {
        Ok(())
    } else {
        Err(Refusal::InvalidArgument("unexpected request shape"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::modules::authzen::cwt_verify::test_support::{keypair, mint_map};
    use axum::http::HeaderValue;
    use ciborium::value::Value as Cbor;
    use serde_json::json;

    const PLATFORM: &str = "https://platform.arkavo.net";
    const FQN: &str = "https://arkavo.net/attr/official/value/5c48ded9-a1ab-4888-8980-16d9a92092e2";

    fn text(s: &str) -> Cbor {
        Cbor::Text(s.into())
    }

    fn token(sub: &str, aud: &[&str], roles: Option<&[&str]>) -> String {
        let (key, _) = keypair();
        let mut entries = vec![
            (Cbor::Integer(1.into()), text("https://identity.arkavo.net")),
            (Cbor::Integer(2.into()), text(sub)),
            (
                Cbor::Integer(3.into()),
                Cbor::Array(aud.iter().map(|a| text(a)).collect()),
            ),
            (
                Cbor::Integer(4.into()),
                Cbor::Integer(4_000_000_000u64.into()),
            ),
            (
                Cbor::Integer(6.into()),
                Cbor::Integer(1_700_000_000u64.into()),
            ),
            (Cbor::Integer(7.into()), Cbor::Bytes(vec![1, 2, 3])),
        ];
        if let Some(r) = roles {
            entries.push((
                text("arkavo_roles"),
                Cbor::Array(r.iter().map(|x| text(x)).collect()),
            ));
        }
        mint_map(&key, b"kid", entries)
    }

    fn viewer() -> String {
        token(
            "arkavo:0b5f0c55-8a43-4c34-9d0e-1f8c7b0c3a11",
            &["arkavo", PLATFORM],
            None,
        )
    }

    fn node() -> String {
        token(
            "client:catalog-node",
            &["catalog-node", PLATFORM],
            Some(&["service-account"]),
        )
    }

    fn headers(bearer: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(
            AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {bearer}")).unwrap(),
        );
        h.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        h
    }

    fn gate() -> DecisionGate {
        DecisionGate {
            service_clients: ["catalog-node".to_string()].into(),
        }
    }

    fn check(bearer: &str, method: &str, body: Value) -> Result<(), Refusal> {
        gate().check(&headers(bearer), method, &Bytes::from(body.to_string()))
    }

    fn viewer_body() -> Value {
        json!({
            "entityIdentifier": {"withRequestToken": true},
            "action": {"name": "read"},
            "resource": {"ephemeralId": "r0", "attributeValues": {"fqns": [FQN]}},
        })
    }

    fn node_body() -> Value {
        json!({
            "entityIdentifier": {"entityChain": {"ephemeralId": "c", "entities": [
                {"ephemeralId": "e0", "category": "CATEGORY_SUBJECT", "claims": {}},
            ]}},
            "action": {"name": "publish"},
            "resources": [{"ephemeralId": "r0", "attributeValues": {"fqns": [FQN]}}],
            "fulfillableObligationFqns": [],
        })
    }

    #[test]
    fn viewer_asks_about_own_access() {
        assert_eq!(check(&viewer(), GET_DECISION, viewer_body()), Ok(()));
    }

    #[test]
    fn viewer_other_methods_are_404() {
        for m in [
            GET_DECISION_MULTI,
            "GetDecisionBulk",
            "GetEntitlements",
            "Nope",
        ] {
            assert_eq!(
                check(&viewer(), m, node_body()),
                Err(Refusal::Unimplemented),
                "{m}"
            );
        }
    }

    #[test]
    fn viewer_cannot_ask_about_another_entity() {
        for entity in [
            json!({"token": {"jwt": "x"}}),
            json!({"entityChain": {"entities": [{}]}}),
            json!({"withRequestToken": false}),
            json!({"withRequestToken": true, "token": {"jwt": "x"}}),
            json!({"registeredResourceValueFqn": "https://reg/x"}),
        ] {
            let mut b = viewer_body();
            b["entityIdentifier"] = entity.clone();
            assert!(
                matches!(
                    check(&viewer(), GET_DECISION, b),
                    Err(Refusal::InvalidArgument(_))
                ),
                "{entity}"
            );
        }
    }

    #[test]
    fn person_asks_about_read_or_publish_only() {
        let mut b = viewer_body();
        b["action"] = json!({"name": "publish"});
        assert_eq!(check(&viewer(), GET_DECISION, b.clone()), Ok(()));
        for action in [
            json!({"name": "delete"}),
            json!({"name": "PUBLISH"}),
            json!({"name": ""}),
            json!({"name": ["read", "publish"]}),
            json!({"name": "publish", "id": "x"}),
            json!({}),
        ] {
            b["action"] = action.clone();
            assert!(
                matches!(
                    check(&viewer(), GET_DECISION, b.clone()),
                    Err(Refusal::InvalidArgument(_))
                ),
                "{action}"
            );
        }
    }

    /// `publish` widens the action alone: it is still about the caller's own
    /// token, one resource, by the one method.
    #[test]
    fn person_publish_keeps_every_other_limit() {
        let mut publish = viewer_body();
        publish["action"] = json!({"name": "publish"});
        for entity in [
            json!({"token": {"jwt": "x"}}),
            json!({"entityChain": {"entities": [{}]}}),
            json!({"withRequestToken": false}),
        ] {
            let mut b = publish.clone();
            b["entityIdentifier"] = entity.clone();
            assert!(check(&viewer(), GET_DECISION, b).is_err(), "{entity}");
        }
        let mut b = publish.clone();
        b["resource"]["attributeValues"]["fqns"] = json!(vec![FQN; MAX_FQNS + 1]);
        assert!(check(&viewer(), GET_DECISION, b).is_err());
        let mut b = publish.clone();
        b["resources"] = json!([b["resource"].clone()]);
        assert!(check(&viewer(), GET_DECISION, b).is_err());
        assert_eq!(
            check(&viewer(), GET_DECISION_MULTI, node_body()),
            Err(Refusal::Unimplemented)
        );
        let agent = token("agent:abc", &["arkavo", PLATFORM], None);
        assert_eq!(
            check(&agent, GET_DECISION, publish),
            Err(Refusal::Unimplemented)
        );
    }

    #[test]
    fn fqn_cap() {
        let mut b = viewer_body();
        b["resource"]["attributeValues"]["fqns"] = json!(vec![FQN; MAX_FQNS]);
        assert_eq!(check(&viewer(), GET_DECISION, b.clone()), Ok(()));
        b["resource"]["attributeValues"]["fqns"] = json!(vec![FQN; MAX_FQNS + 1]);
        assert!(check(&viewer(), GET_DECISION, b.clone()).is_err());
        b["resource"]["attributeValues"]["fqns"] = json!([]);
        assert!(check(&viewer(), GET_DECISION, b.clone()).is_err());
        b["resource"]["attributeValues"]["fqns"] = json!(["http://plain"]);
        assert!(check(&viewer(), GET_DECISION, b).is_err());
    }

    #[test]
    fn empty_obligations_are_accepted() {
        let mut b = viewer_body();
        b["fulfillableObligationFqns"] = json!([]);
        assert_eq!(check(&viewer(), GET_DECISION, b), Ok(()));
        let mut b = node_body();
        b.as_object_mut()
            .unwrap()
            .remove("fulfillableObligationFqns");
        assert_eq!(check(&node(), GET_DECISION_MULTI, b), Ok(()));
    }

    /// The catalog node's publish call: person, one device, environment.
    #[test]
    fn node_publish_with_a_device() {
        let mut b = node_body();
        b["entityIdentifier"]["entityChain"]["entities"] = json!([
            {"ephemeralId": "e0", "category": "CATEGORY_SUBJECT", "claims": {}},
            {"ephemeralId": "e1", "category": "CATEGORY_ENVIRONMENT", "claims": {}},
            {"ephemeralId": "e2", "category": "CATEGORY_ENVIRONMENT", "clientId": "catalog-node"},
        ]);
        assert_eq!(check(&node(), GET_DECISION_MULTI, b), Ok(()));
    }

    #[test]
    fn no_obligations_or_extra_fields() {
        let mut b = viewer_body();
        b["fulfillableObligationFqns"] = json!(["https://x/obl/a/value/b"]);
        assert!(check(&viewer(), GET_DECISION, b).is_err());
        let mut b = viewer_body();
        b["resource"] = json!({"registeredResourceValueFqn": "https://reg/x"});
        assert!(check(&viewer(), GET_DECISION, b).is_err());
    }

    #[test]
    fn node_multi_resource() {
        assert_eq!(check(&node(), GET_DECISION_MULTI, node_body()), Ok(()));
        let mut b = node_body();
        b["action"] = json!({"name": "read"});
        assert_eq!(check(&node(), GET_DECISION_MULTI, b), Ok(()));
    }

    #[test]
    fn node_only_multi_and_only_chains() {
        assert_eq!(
            check(&node(), GET_DECISION, viewer_body()),
            Err(Refusal::Unimplemented)
        );
        let mut b = node_body();
        b["entityIdentifier"] = json!({"withRequestToken": true});
        assert!(check(&node(), GET_DECISION_MULTI, b).is_err());
        let mut b = node_body();
        b["action"] = json!({"name": "delete"});
        assert!(check(&node(), GET_DECISION_MULTI, b).is_err());
    }

    #[test]
    fn node_caps() {
        let r = json!({"attributeValues": {"fqns": [FQN]}});
        let mut b = node_body();
        b["resources"] = json!(vec![r.clone(); MAX_RESOURCES]);
        assert_eq!(check(&node(), GET_DECISION_MULTI, b.clone()), Ok(()));
        b["resources"] = json!(vec![r; MAX_RESOURCES + 1]);
        assert!(check(&node(), GET_DECISION_MULTI, b).is_err());
        let mut b = node_body();
        b["entityIdentifier"]["entityChain"]["entities"] = json!(vec![json!({}); 4]);
        assert_eq!(check(&node(), GET_DECISION_MULTI, b.clone()), Ok(()));
        b["entityIdentifier"]["entityChain"]["entities"] = json!(vec![json!({}); 5]);
        assert_eq!(
            check(&node(), GET_DECISION_MULTI, b),
            Err(Refusal::InvalidArgument(
                "entityChain.entities must hold 1 to 4 entities"
            ))
        );
    }

    #[test]
    fn unlisted_service_and_agents_are_404() {
        let other = token(
            "client:arks-media",
            &["arks-media", PLATFORM],
            Some(&["service-account"]),
        );
        assert_eq!(
            check(&other, GET_DECISION_MULTI, node_body()),
            Err(Refusal::Unimplemented)
        );
        let agent = token("agent:abc", &["arkavo", PLATFORM], None);
        assert_eq!(
            check(&agent, GET_DECISION, viewer_body()),
            Err(Refusal::Unimplemented)
        );
        let no_service = DecisionGate::default();
        assert_eq!(
            no_service.check(
                &headers(&node()),
                GET_DECISION_MULTI,
                &Bytes::from(node_body().to_string())
            ),
            Err(Refusal::Unimplemented),
            "no allowlist, no service caller"
        );
    }

    #[test]
    fn missing_or_garbage_token_is_401() {
        let mut h = headers("x");
        h.remove(AUTHORIZATION);
        let b = Bytes::from(viewer_body().to_string());
        assert_eq!(
            gate().check(&h, GET_DECISION, &b),
            Err(Refusal::Unauthenticated)
        );
        assert_eq!(
            gate().check(&headers("not-a-cwt"), GET_DECISION, &b),
            Err(Refusal::Unauthenticated)
        );
    }

    /// Through the route: a refused request never reaches the platform; an
    /// accepted one is forwarded with its bearer.
    #[tokio::test]
    async fn refused_requests_never_reach_the_platform() {
        use wiremock::matchers::{header, method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let upstream = MockServer::start().await;
        let bearer = viewer();
        Mock::given(method("POST"))
            .and(path("/authorization.v2.AuthorizationService/GetDecision"))
            .and(header("authorization", format!("Bearer {bearer}").as_str()))
            .respond_with(ResponseTemplate::new(200).set_body_raw("{}", "application/json"))
            .expect(1)
            .mount(&upstream)
            .await;
        let state = Arc::new(DecisionRouteState {
            proxy: PlatformProxyState::new(&upstream.uri()).unwrap(),
            gate: gate(),
        });
        let app = axum::Router::new()
            .route(
                "/authorization.v2.AuthorizationService/:method",
                axum::routing::post(decision),
            )
            .with_state(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let send = |m: &'static str, body: Value| {
            let bearer = bearer.clone();
            async move {
                reqwest::Client::new()
                    .post(format!(
                        "http://{addr}/authorization.v2.AuthorizationService/{m}"
                    ))
                    .bearer_auth(bearer)
                    .header("content-type", "application/json")
                    .body(body.to_string())
                    .send()
                    .await
                    .unwrap()
            }
        };
        assert_eq!(send(GET_DECISION, viewer_body()).await.status(), 200);
        let mut other = viewer_body();
        other["entityIdentifier"] = json!({"token": {"jwt": "someone-else"}});
        let resp = send(GET_DECISION, other).await;
        assert_eq!(resp.status(), 400);
        let err: Value = resp.json().await.unwrap();
        assert_eq!(err["code"], "invalid_argument");
        assert_eq!(send("GetDecisionBulk", viewer_body()).await.status(), 404);
        let big = json!({"pad": "x".repeat(MAX_BODY)});
        assert_eq!(send(GET_DECISION, big).await.status(), 413);
    }

    /// The check stays far below a millisecond: run with
    /// `cargo test --release --bin arks decision_gate_cost -- --ignored --nocapture`.
    #[test]
    #[ignore]
    fn decision_gate_cost() {
        let g = gate();
        let h = headers(&viewer());
        let b = Bytes::from(viewer_body().to_string());
        let n = 100_000;
        let start = std::time::Instant::now();
        for _ in 0..n {
            g.check(&h, GET_DECISION, &b).unwrap();
        }
        let per = start.elapsed() / n;
        println!("decision gate check: {per:?} per request");
        assert!(per < std::time::Duration::from_micros(100));
    }

    #[test]
    fn connect_json_only() {
        let mut h = headers(&viewer());
        h.insert(CONTENT_TYPE, HeaderValue::from_static("application/proto"));
        let b = Bytes::from(viewer_body().to_string());
        assert!(matches!(
            gate().check(&h, GET_DECISION, &b),
            Err(Refusal::InvalidArgument(_))
        ));
        assert!(matches!(
            gate().check(
                &headers(&viewer()),
                GET_DECISION,
                &Bytes::from_static(b"[1]")
            ),
            Err(Refusal::InvalidArgument(_))
        ));
    }
}
