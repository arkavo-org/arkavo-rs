//! Pushing session objects to a service's node over Iroh.
//!
//! One bidirectional stream per object: the pusher writes the sealed object
//! and finishes; the node answers with one JSON [`PushReply`] and finishes.
//! The node takes connections only from the endpoints it allows (identity's)
//! and closes any other at once.

use crate::{Hash, Refused, SessionObjects};
use bytes::Bytes;
use iroh::endpoint::{Connection, VarInt};
use iroh::protocol::{AcceptError, ProtocolHandler};
use iroh::{Endpoint, EndpointAddr, EndpointId};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::sync::Arc;

/// The ALPN of the push protocol.
pub const ALPN: &[u8] = b"arkavo/session-object/1";

/// The largest session object a node takes. A sealed object is a few KiB:
/// the ML-KEM-1024 wrapped key is about 1.6 KiB and the ML-DSA-87 signature
/// about 6.2 KiB as base64url.
pub const MAX_OBJECT_BYTES: usize = 64 * 1024;

/// The longest reply a pusher reads.
const MAX_REPLY_BYTES: usize = 1024;

/// QUIC close code for an endpoint the node does not allow.
const CLOSE_NOT_ALLOWED: u32 = 1;

/// The node's answer to one push.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PushReply {
    pub ok: bool,
    /// The stored object's hash, hex.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hash: Option<String>,
    /// Why it was refused ([`Refused::code`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// The node side: accepts pushes from `allowed` endpoints into `objects`.
#[derive(Debug, Clone)]
pub struct PushProtocol {
    objects: Arc<SessionObjects>,
    allowed: Arc<HashSet<EndpointId>>,
}

impl PushProtocol {
    pub fn new(
        objects: Arc<SessionObjects>,
        allowed: impl IntoIterator<Item = EndpointId>,
    ) -> Self {
        Self {
            objects,
            allowed: Arc::new(allowed.into_iter().collect()),
        }
    }
}

impl ProtocolHandler for PushProtocol {
    async fn accept(&self, conn: Connection) -> Result<(), AcceptError> {
        if !self.allowed.contains(&conn.remote_id()) {
            conn.close(VarInt::from_u32(CLOSE_NOT_ALLOWED), b"not allowed");
            return Ok(());
        }
        while let Ok((mut send, mut recv)) = conn.accept_bi().await {
            let objects = self.objects.clone();
            tokio::spawn(async move {
                // One more byte than allowed, so an oversize push is refused,
                // not cut short.
                let reply = match recv.read_to_end(MAX_OBJECT_BYTES + 1).await {
                    Ok(object) => match objects.publish(Bytes::from(object)).await {
                        Ok(hash) => PushReply {
                            ok: true,
                            hash: Some(hash.to_hex().to_string()),
                            error: None,
                        },
                        Err(e) => refused(&e),
                    },
                    Err(_) => refused(&Refused::TooLarge),
                };
                let body = serde_json::to_vec(&reply).unwrap_or_default();
                if send.write_all(&body).await.is_ok() {
                    let _ = send.finish();
                    let _ = send.stopped().await;
                }
            });
        }
        Ok(())
    }
}

fn refused(e: &Refused) -> PushReply {
    PushReply {
        ok: false,
        hash: None,
        error: Some(e.code().to_string()),
    }
}

/// Why a push did not get an answer.
#[derive(Debug, thiserror::Error)]
pub enum PushError {
    #[error("connect: {0}")]
    Connect(String),
    #[error("stream: {0}")]
    Stream(String),
    #[error("reply: {0}")]
    Reply(String),
}

/// Identity's side: push one sealed session object to a service's node.
pub async fn push(
    endpoint: &Endpoint,
    node: impl Into<EndpointAddr>,
    object: &[u8],
) -> Result<PushReply, PushError> {
    let conn = endpoint
        .connect(node, ALPN)
        .await
        .map_err(|e| PushError::Connect(e.to_string()))?;
    let (mut send, mut recv) = conn
        .open_bi()
        .await
        .map_err(|e| PushError::Stream(e.to_string()))?;
    send.write_all(object)
        .await
        .map_err(|e| PushError::Stream(e.to_string()))?;
    send.finish()
        .map_err(|e| PushError::Stream(e.to_string()))?;
    let reply = recv
        .read_to_end(MAX_REPLY_BYTES)
        .await
        .map_err(|e| PushError::Reply(e.to_string()))?;
    conn.close(VarInt::from_u32(0), b"done");
    serde_json::from_slice(&reply).map_err(|e| PushError::Reply(e.to_string()))
}

/// The hash a successful reply names.
impl PushReply {
    pub fn hash(&self) -> Option<Hash> {
        self.hash.as_deref().and_then(|h| h.parse().ok())
    }
}
