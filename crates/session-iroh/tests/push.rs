//! Identity pushes to a service node over Iroh on loopback, ML-KEM-1024 only.

use arkavo_session_iroh::{
    ALPN, Lifetime, Lookup, PushProtocol, SessionObjectVerifier, SessionObjects, pq, push,
};
use bytes::Bytes;
use iroh::endpoint::{RelayMode, presets};
use iroh::protocol::Router;
use iroh::{Endpoint, EndpointAddr, TransportAddr};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

const NOW: i64 = 1_800_000_000;

struct JsonVerifier;

impl SessionObjectVerifier for JsonVerifier {
    fn verify(&self, object: &[u8]) -> Result<Lifetime, String> {
        let v: serde_json::Value = serde_json::from_slice(object).map_err(|e| e.to_string())?;
        if v["sig"] != "ok" {
            return Err("bad signature".into());
        }
        Ok(Lifetime {
            sid: v["sid"].as_str().unwrap().into(),
            generation: v["gen"].as_u64().unwrap(),
            expires_at: v["exp"].as_i64().unwrap(),
            ended: false,
        })
    }
}

async fn endpoint(alpns: Vec<Vec<u8>>) -> Endpoint {
    Endpoint::builder(presets::Empty)
        .crypto_provider(Arc::new(pq::provider()))
        .relay_mode(RelayMode::Disabled)
        .alpns(alpns)
        .bind_addr((Ipv4Addr::LOCALHOST, 0u16))
        .unwrap()
        .bind()
        .await
        .unwrap()
}

fn dial(ep: &Endpoint) -> EndpointAddr {
    let port = ep
        .bound_sockets()
        .into_iter()
        .find(SocketAddr::is_ipv4)
        .unwrap()
        .port();
    EndpointAddr {
        id: ep.id(),
        addrs: [TransportAddr::Ip((Ipv4Addr::LOCALHOST, port).into())].into(),
    }
}

#[tokio::test]
async fn identity_pushes_and_a_stranger_is_refused() {
    let identity = endpoint(vec![]).await;
    let stranger = endpoint(vec![]).await;
    let objects = SessionObjects::in_memory(
        Arc::new(JsonVerifier),
        Arc::new(|| NOW),
        Duration::from_secs(3600),
    );
    let service = endpoint(vec![ALPN.to_vec()]).await;
    let addr = dial(&service);
    let router = Router::builder(service)
        .accept(ALPN, PushProtocol::new(objects.clone(), [identity.id()]))
        .spawn();

    let object = br#"{"sig":"ok","sid":"s","gen":1,"exp":1800000060}"#;
    let reply = tokio::time::timeout(
        Duration::from_secs(20),
        push(&identity, addr.clone(), object),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(reply.ok, "{reply:?}");
    let hash = reply.hash().unwrap();
    assert_eq!(
        objects.get("s", 1).await.unwrap(),
        Lookup::Found {
            hash,
            object: Bytes::from_static(object)
        }
    );

    // The same object again, then an unsigned one.
    let again = push(&identity, addr.clone(), object).await.unwrap();
    assert!(again.ok);
    let unsigned = push(&identity, addr.clone(), br#"{"sig":"no"}"#)
        .await
        .unwrap();
    assert_eq!(unsigned.error.as_deref(), Some("unverified"));

    // An endpoint the node does not allow gets no answer.
    let other = br#"{"sig":"ok","sid":"t","gen":1,"exp":1800000060}"#;
    assert!(push(&stranger, addr, other).await.is_err());
    assert_eq!(objects.get("t", 1).await.unwrap(), Lookup::Missing);

    router.shutdown().await.unwrap();
}
