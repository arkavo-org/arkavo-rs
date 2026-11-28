//! Chain client for arkavo-node blockchain connectivity.
//!
//! This module provides a lightweight Substrate JSON-RPC 2.0 client for querying
//! `SessionGrant` data from the arkavo-node blockchain's `access_registry` Ink!
//! contract (`chain_getHeader` and `state_getStorage`), without pulling in the
//! heavy `subxt` / `smoldot` dependency tree.

use crate::chain::error::ChainError;
use crate::chain::types::SessionGrant;
use crate::{debug, error, info};
use futures_util::{SinkExt, StreamExt};
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio_tungstenite::tungstenite::Message as WsMessage;

const RPC_TIMEOUT: Duration = Duration::from_secs(10);

fn ensure_tls_provider() {
    use crypto_profile_awslc4::{Options, Profile, resolve, tls};
    let mut opts = Options::default();
    opts.pq_key_exchange_required = false;
    if let Ok(resolved) = resolve(Profile::Preferred, opts) {
        let _ = tls::install_default(&resolved.tls);
    }
}

#[derive(Debug, Deserialize)]
struct JsonRpcResponse {
    result: Option<Value>,
    error: Option<JsonRpcError>,
}

#[derive(Debug, Deserialize)]
struct JsonRpcError {
    code: i64,
    message: String,
}

#[derive(Debug, Deserialize)]
struct ChainHeader {
    number: String,
}

/// Chain client for querying session grants from arkavo-node via Substrate JSON-RPC 2.0.
pub struct ChainClient {
    /// The RPC URL for the chain node (`http://`, `https://`, `ws://`, or `wss://`).
    rpc_url: String,

    /// Reusable HTTP(S) JSON-RPC client (initialized lazily on first HTTP call).
    http: OnceLock<reqwest::Client>,

    /// Monotonic JSON-RPC request ID counter.
    next_id: AtomicU64,

    /// Last known block number for health checking.
    last_known_block: AtomicU64,
}

impl ChainClient {
    /// Create a new chain client.
    ///
    /// Connections are established lazily on first query.
    pub fn new(rpc_url: String) -> Self {
        Self {
            rpc_url,
            http: OnceLock::new(),
            next_id: AtomicU64::new(1),
            last_known_block: AtomicU64::new(0),
        }
    }

    fn http_client(&self) -> &reqwest::Client {
        self.http.get_or_init(|| {
            ensure_tls_provider();
            reqwest::Client::builder()
                .timeout(RPC_TIMEOUT)
                .min_tls_version(reqwest::tls::Version::TLS_1_3)
                .build()
                .expect("chain RPC reqwest client must build with TLS 1.3 floor")
        })
    }

    /// Connect to the chain node and verify it responds to `chain_getHeader`.
    pub async fn connect(&self) -> Result<(), ChainError> {
        info!("Connecting to chain RPC at {}", self.rpc_url);
        self.validate_node_health().await?;
        info!("Successfully connected to chain at {}", self.rpc_url);
        Ok(())
    }

    /// Send a JSON-RPC 2.0 request to the Substrate node and return the `result` field.
    async fn rpc_call(&self, method: &str, params: Value) -> Result<Value, ChainError> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let payload = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        });

        let raw = if self.rpc_url.starts_with("ws://") {
            self.rpc_call_ws(&payload).await?
        } else {
            // Substrate nodes expose JSON-RPC over both HTTP and WS on the same
            // port; map `wss://` to `https://` so TLS rides the process-default
            // crypto-profile provider via reqwest.
            let url = if let Some(rest) = self.rpc_url.strip_prefix("wss://") {
                format!("https://{rest}")
            } else {
                self.rpc_url.clone()
            };
            self.rpc_call_http(&url, &payload).await?
        };

        parse_rpc_result(&raw)
    }

    async fn rpc_call_http(&self, url: &str, payload: &Value) -> Result<String, ChainError> {
        let response = self
            .http_client()
            .post(url)
            .json(payload)
            .send()
            .await
            .map_err(|e| ChainError::ConnectionFailed {
                url: self.rpc_url.clone(),
                reason: e.to_string(),
            })?;

        if !response.status().is_success() {
            return Err(ChainError::RpcError(format!(
                "HTTP {} from chain RPC",
                response.status()
            )));
        }

        response
            .text()
            .await
            .map_err(|e| ChainError::RpcError(e.to_string()))
    }

    async fn rpc_call_ws(&self, payload: &Value) -> Result<String, ChainError> {
        let (mut ws, _) =
            tokio::time::timeout(RPC_TIMEOUT, tokio_tungstenite::connect_async(&self.rpc_url))
                .await
                .map_err(|_| ChainError::ConnectionFailed {
                    url: self.rpc_url.clone(),
                    reason: "WebSocket connect timed out".to_string(),
                })?
                .map_err(|e| ChainError::ConnectionFailed {
                    url: self.rpc_url.clone(),
                    reason: e.to_string(),
                })?;

        ws.send(WsMessage::Text(payload.to_string()))
            .await
            .map_err(|e| ChainError::RpcError(e.to_string()))?;

        let response = tokio::time::timeout(RPC_TIMEOUT, async {
            while let Some(msg) = ws.next().await {
                match msg.map_err(|e| ChainError::RpcError(e.to_string()))? {
                    WsMessage::Text(text) => return Ok(text),
                    WsMessage::Binary(bin) => {
                        return String::from_utf8(bin)
                            .map_err(|e| ChainError::RpcError(e.to_string()));
                    }
                    WsMessage::Ping(data) => {
                        let _ = ws.send(WsMessage::Pong(data)).await;
                    }
                    WsMessage::Close(_) => {
                        return Err(ChainError::RpcError(
                            "WebSocket closed before RPC response".to_string(),
                        ));
                    }
                    _ => {}
                }
            }
            Err(ChainError::RpcError(
                "WebSocket stream ended without response".to_string(),
            ))
        })
        .await
        .map_err(|_| ChainError::RpcError("WebSocket RPC response timed out".to_string()))??;

        let _ = ws.close(None).await;
        Ok(response)
    }

    /// Fetch the latest block number via `chain_getHeader`.
    async fn fetch_block_number(&self) -> Result<u64, ChainError> {
        let result = self.rpc_call("chain_getHeader", json!([])).await?;
        parse_header_block_number(&result)
    }

    /// Get the current block number.
    pub async fn current_block(&self) -> Result<u64, ChainError> {
        let block_number = self.fetch_block_number().await?;
        self.last_known_block.store(block_number, Ordering::Relaxed);
        Ok(block_number)
    }

    /// Query a session grant from the chain.
    ///
    /// This queries the `access_registry` contract's storage for the session
    /// via `state_getStorage`.
    pub async fn get_session_grant(
        &self,
        session_id: &[u8; 32],
    ) -> Result<Option<SessionGrant>, ChainError> {
        self.validate_node_health().await?;

        let storage_key = self.compute_session_storage_key(session_id);
        let key_hex = format!("0x{}", hex::encode(&storage_key));

        debug!(
            "Querying session {} with storage key {}",
            hex::encode(session_id),
            key_hex
        );

        let result = self.rpc_call("state_getStorage", json!([key_hex])).await?;
        let storage_data = parse_storage_bytes(&result)?;

        match storage_data {
            Some(data) => {
                let grant = self.decode_session_grant(session_id, &data)?;
                Ok(Some(grant))
            }
            None => Ok(None),
        }
    }

    /// Validate that the chain node is healthy and synced.
    pub async fn validate_node_health(&self) -> Result<(), ChainError> {
        let current_block = self.fetch_block_number().await?;
        self.check_block_progression(current_block)
    }

    fn check_block_progression(&self, current_block: u64) -> Result<(), ChainError> {
        let last_known = self.last_known_block.load(Ordering::Relaxed);

        // Allow some margin for block time variance
        if last_known > 0 && current_block + 2 < last_known {
            error!(
                "Block regression detected: current {} < last known {}",
                current_block, last_known
            );
            return Err(ChainError::BlockRegression {
                current: current_block,
                expected: last_known,
            });
        }

        self.last_known_block
            .store(current_block, Ordering::Relaxed);
        debug!("Node health OK: block {}", current_block);
        Ok(())
    }

    /// Compute the storage key for a session in the access_registry Ink! contract.
    ///
    /// For Ink! Mapping storage, the key is computed as:
    /// blake2_256(storage_slot_le_bytes ++ SCALE_encoded_map_key)
    ///
    /// Storage slot 1 corresponds to the `sessions` field (second field in contract storage,
    /// after `entitlements`).
    fn compute_session_storage_key(&self, session_id: &[u8; 32]) -> Vec<u8> {
        use blake2::{Blake2b, Digest, digest::consts::U32};
        use scale::Encode;

        // Ink! assigns storage keys based on field order in the contract struct.
        // Storage slot for "sessions" field (second field after entitlements).
        let storage_slot: u32 = 1;

        let mut key_data = Vec::new();
        key_data.extend_from_slice(&storage_slot.to_le_bytes());
        key_data.extend_from_slice(&session_id.encode());

        // Blake2-256 hash of the combined key
        let mut hasher = Blake2b::<U32>::new();
        hasher.update(&key_data);
        let result = hasher.finalize();

        result.to_vec()
    }

    /// Compute TwoX 128-bit hash (Substrate standard for pallet/field names).
    #[allow(dead_code)]
    fn twox_128(data: &[u8]) -> [u8; 16] {
        use std::hash::Hasher;
        use twox_hash::XxHash64;

        // TwoX128 = XxHash64(seed=0) || XxHash64(seed=1)
        let mut h0 = XxHash64::with_seed(0);
        let mut h1 = XxHash64::with_seed(1);
        h0.write(data);
        h1.write(data);

        let r0 = h0.finish();
        let r1 = h1.finish();

        let mut result = [0u8; 16];
        result[..8].copy_from_slice(&r0.to_le_bytes());
        result[8..].copy_from_slice(&r1.to_le_bytes());
        result
    }

    /// Compute Blake2b 128-bit hash.
    #[allow(dead_code)]
    fn blake2_128(data: &[u8]) -> [u8; 16] {
        use blake2::{Blake2b, Digest, digest::consts::U16};

        let mut hasher = Blake2b::<U16>::new();
        hasher.update(data);
        let result = hasher.finalize();

        let mut bytes = [0u8; 16];
        bytes.copy_from_slice(&result);
        bytes
    }

    /// Decode a SessionGrant from SCALE-encoded storage data.
    fn decode_session_grant(
        &self,
        session_id: &[u8; 32],
        data: &[u8],
    ) -> Result<SessionGrant, ChainError> {
        use scale::Decode;

        #[derive(Decode)]
        struct ChainSessionGrant {
            eph_pub_key: Vec<u8>,
            scope_id: [u8; 32],
            expires_at_block: u64,
            is_revoked: bool,
            created_at_block: u64,
        }

        let chain_grant = ChainSessionGrant::decode(&mut &data[..])
            .map_err(|e| ChainError::DecodeError(e.to_string()))?;

        Ok(SessionGrant {
            session_id: *session_id,
            eph_pub_key: chain_grant.eph_pub_key,
            scope_id: chain_grant.scope_id,
            expires_at_block: chain_grant.expires_at_block,
            is_revoked: chain_grant.is_revoked,
            created_at_block: chain_grant.created_at_block,
        })
    }
}

fn parse_rpc_result(raw: &str) -> Result<Value, ChainError> {
    let resp: JsonRpcResponse =
        serde_json::from_str(raw).map_err(|e| ChainError::RpcError(e.to_string()))?;
    if let Some(err) = resp.error {
        return Err(ChainError::RpcError(format!(
            "RPC error {}: {}",
            err.code, err.message
        )));
    }
    Ok(resp.result.unwrap_or(Value::Null))
}

fn parse_header_block_number(result: &Value) -> Result<u64, ChainError> {
    let header: ChainHeader = serde_json::from_value(result.clone())
        .map_err(|e| ChainError::DecodeError(format!("invalid chain_getHeader response: {e}")))?;
    let hex_num = header.number.trim_start_matches("0x");
    u64::from_str_radix(hex_num, 16).map_err(|e| {
        ChainError::DecodeError(format!("invalid block number '{}': {e}", header.number))
    })
}

fn parse_storage_bytes(result: &Value) -> Result<Option<Vec<u8>>, ChainError> {
    match result {
        Value::Null => Ok(None),
        Value::String(s) => {
            let trimmed = s.strip_prefix("0x").unwrap_or(s);
            let bytes = hex::decode(trimmed)
                .map_err(|e| ChainError::DecodeError(format!("invalid storage hex: {e}")))?;
            Ok(Some(bytes))
        }
        other => Err(ChainError::DecodeError(format!(
            "unexpected state_getStorage result: {other}"
        ))),
    }
}

impl std::fmt::Debug for ChainClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChainClient")
            .field("rpc_url", &self.rpc_url)
            .field(
                "last_known_block",
                &self.last_known_block.load(Ordering::Relaxed),
            )
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_storage_key_computation() {
        let client = ChainClient::new("ws://localhost:9944".to_string());
        let session_id = [0xABu8; 32];
        let key = client.compute_session_storage_key(&session_id);

        assert_eq!(key.len(), 32);

        let key2 = client.compute_session_storage_key(&session_id);
        assert_eq!(key, key2);

        let other_session_id = [0xCDu8; 32];
        let other_key = client.compute_session_storage_key(&other_session_id);
        assert_ne!(key, other_key);
    }

    #[test]
    fn test_twox_128() {
        let data = b"test_data";
        let hash = ChainClient::twox_128(data);
        assert_eq!(hash.len(), 16);
        assert_eq!(hash, ChainClient::twox_128(data));
    }

    #[test]
    fn test_blake2_128() {
        let data = b"test_data";
        let hash = ChainClient::blake2_128(data);
        assert_eq!(hash.len(), 16);
        assert_eq!(hash, ChainClient::blake2_128(data));
    }

    #[test]
    fn test_json_rpc_parsing_and_block_regression() {
        let header_val =
            parse_rpc_result(r#"{"jsonrpc":"2.0","id":1,"result":{"number":"0x2a"}}"#).unwrap();
        assert_eq!(parse_header_block_number(&header_val).unwrap(), 42);

        let null_val = parse_rpc_result(r#"{"jsonrpc":"2.0","id":2,"result":null}"#).unwrap();
        assert_eq!(parse_storage_bytes(&null_val).unwrap(), None);

        let data_val =
            parse_rpc_result(r#"{"jsonrpc":"2.0","id":3,"result":"0xdeadbeef"}"#).unwrap();
        assert_eq!(
            parse_storage_bytes(&data_val).unwrap(),
            Some(vec![0xde, 0xad, 0xbe, 0xef])
        );

        assert!(
            parse_rpc_result(
                r#"{"jsonrpc":"2.0","id":4,"error":{"code":-32601,"message":"Method not found"}}"#
            )
            .is_err()
        );

        let client = ChainClient::new("http://localhost:9944".to_string());
        assert!(client.check_block_progression(100).is_ok());
        assert!(client.check_block_progression(99).is_ok());
        assert!(matches!(
            client.check_block_progression(96),
            Err(ChainError::BlockRegression {
                current: 96,
                expected: 99
            })
        ));
    }
}
