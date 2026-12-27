mod contracts;
mod schemas;

// Import modules from library
use nanotdf::{chain, media_metrics, session_manager};
use p256::elliptic_curve::Generate;

// Include modules from parent src/modules directory
#[path = "../modules/mod.rs"]
mod modules;

#[cfg(feature = "c2pa_signing")]
use modules::c2pa_signing;
use modules::crypto::custom_ecdh;
use modules::{
    authzen, cbor_protocol, decision_gate, http_rewrap, media_api, moderation, ntdf_token,
    owner_kas, platform_proxy,
};
use opentdf_kas::{NanoTdfVersion, compute_nanotdf_salt, detect_nanotdf_version, rewrap_dek};

use crate::contracts::content_rating::{AgeLevel, ContentRating, Rating, RatingLevel};
use crate::contracts::geo_fence_contract;
use crate::contracts::geo_fence_contract::Geofence3D;
use crate::schemas::event_generated::arkavo::{Event, EventData};
use crate::schemas::metadata_generated::arkavo;
use crate::schemas::metadata_generated::arkavo::{Metadata, root_as_metadata};
use async_nats::Message as NatsMessage;
use async_nats::{Client as NatsClient, PublishError};
use axum::extract::State;
use axum::extract::ws::{Message as AxumMessage, WebSocket, WebSocketUpgrade};
use axum::http::header::AUTHORIZATION;
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use crypto_profile_awslc4::rustls;
#[cfg(test)]
use crypto_profile_awslc4::rustls::ServerConfig;
use crypto_profile_awslc4::rustls::pki_types::pem::PemObject;
use flatbuffers::root;
use futures_util::{SinkExt, StreamExt};
use nanotdf::{BinaryParser, PolicyType, ProtocolEnum, ResourceLocator};
use nanotdf::{error, info, warn};
use p256::ecdh::EphemeralSecret;
use p256::{PublicKey, SecretKey, elliptic_curve::sec1::ToSec1Point};
use rand_core::{OsRng, RngCore};
use redis::AsyncCommands;
use redis::Client as RedisClient;
use serde::{Deserialize, Serialize};
use std::env;
use std::sync::Arc;
use std::sync::OnceLock;
use std::sync::RwLock;
use std::time::{Duration, Instant};
use tokio::fs;
use tokio::sync::{Mutex, mpsc};
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::{CloseFrame, frame::coding::CloseCode};
use tower::ServiceExt;

#[allow(dead_code)]
#[derive(Serialize, Deserialize, Debug)]
struct PublicKeyMessage {
    salt: Vec<u8>,
    public_key: Vec<u8>,
}

const MAX_NANOTDF_SIZE: usize = 16 * 1024 * 1024; // 16 MB
/// The largest header list an HTTP/2 client may send, in bytes (hyper's
/// default is 16 KiB). An Arkavo CWT names every active Patreon membership
/// with its campaign and tiers, and travels with DeviceCheck CWTs, so a
/// heavy patron's headers outgrow 16 KiB (#161). Identity mints either of at
/// most 65,536 characters. HTTP/1.1 already allows hyper's ~400 KiB read buffer; HTTP/3 (h3 crate) sets no cap.
const MAX_HEADER_LIST_BYTES: u32 = 256 * 1024;
const NATS_RETRY_INTERVAL: Duration = Duration::from_secs(5);

struct NatsConnection {
    client: Mutex<Option<async_nats::Client>>,
    url: String,
}

impl NatsConnection {
    fn new(url: String) -> Self {
        Self {
            client: Mutex::new(None),
            url,
        }
    }
    async fn connect(&self) -> Result<(), async_nats::Error> {
        let mut client = self.client.lock().await;
        match async_nats::connect(&self.url).await {
            Ok(new_client) => {
                *client = Some(new_client);
                Ok(())
            }
            Err(e) => Err(e.into()),
        }
    }
    async fn get_client(&self) -> Option<async_nats::Client> {
        self.client.lock().await.clone()
    }
}

#[async_trait::async_trait]
impl moderation::api::Notifier for NatsConnection {
    async fn publish(&self, subject: String, payload: Vec<u8>) -> Result<(), String> {
        let client = self.get_client().await.ok_or("NATS not connected")?;
        client
            .publish(subject, payload.into())
            .await
            .map_err(|e| e.to_string())?;
        // Publish only buffers; flush so Ok means the server has the event.
        client.flush().await.map_err(|e| e.to_string())
    }
}

struct NATSMessage {
    data: Vec<u8>,
}

impl NATSMessage {
    fn new(data: &[u8]) -> Result<Self, &'static str> {
        if data.len() > MAX_NANOTDF_SIZE {
            return Err("NanoTDF message exceeds maximum size");
        }
        Ok(Self {
            data: data.to_vec(),
        })
    }

    async fn send_to_nats(
        &self,
        nats_client: &NatsClient,
        subject: String,
    ) -> Result<(), PublishError> {
        nats_client.publish(subject, self.data.clone().into()).await
    }
}

struct ConnectionState {
    salt_lock: RwLock<Option<Vec<u8>>>,
    shared_secret_lock: RwLock<Option<Vec<u8>>>,
    #[allow(dead_code)] // Used for future policy enforcement
    ntdf_claims_lock: RwLock<Option<ntdf_token::NtdfTokenPayload>>,
    outgoing_tx: mpsc::UnboundedSender<Message>,
}

impl ConnectionState {
    fn new(outgoing_tx: mpsc::UnboundedSender<Message>) -> Self {
        ConnectionState {
            salt_lock: RwLock::new(None),
            shared_secret_lock: RwLock::new(None),
            ntdf_claims_lock: RwLock::new(None),
            outgoing_tx,
        }
    }

    fn new_with_ntdf_claims(
        outgoing_tx: mpsc::UnboundedSender<Message>,
        ntdf_claims: ntdf_token::NtdfTokenPayload,
    ) -> Self {
        ConnectionState {
            salt_lock: RwLock::new(None),
            shared_secret_lock: RwLock::new(None),
            ntdf_claims_lock: RwLock::new(Some(ntdf_claims)),
            outgoing_tx,
        }
    }
}

#[derive(Debug)]
enum MessageType {
    PublicKey = 0x01,
    KasPublicKey = 0x02,
    Rewrap = 0x03,
    RewrappedKey = 0x04,
    Nats = 0x05,
    Event = 0x06,
    Cbor = 0x08, // CBOR-encoded messages (chain rewrap, etc.)
    Error = 0xFF,
}

impl MessageType {
    fn from_u8(value: u8) -> Option<MessageType> {
        match value {
            0x01 => Some(MessageType::PublicKey),
            0x02 => Some(MessageType::KasPublicKey),
            0x03 => Some(MessageType::Rewrap),
            0x04 => Some(MessageType::RewrappedKey),
            0x05 => Some(MessageType::Nats),
            0x06 => Some(MessageType::Event),
            0x08 => Some(MessageType::Cbor),
            0xFF => Some(MessageType::Error),
            _ => None,
        }
    }
}

#[derive(Debug, Serialize)]
struct ErrorResponse {
    error_type: String,
    message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    details: Option<String>,
}

impl ErrorResponse {
    fn invalid_format(message: impl Into<String>) -> Self {
        Self {
            error_type: "invalid_format".to_string(),
            message: message.into(),
            details: None,
        }
    }

    fn policy_denied(message: impl Into<String>) -> Self {
        Self {
            error_type: "policy_denied".to_string(),
            message: message.into(),
            details: None,
        }
    }

    fn crypto_error(message: impl Into<String>) -> Self {
        Self {
            error_type: "crypto_error".to_string(),
            message: message.into(),
            details: None,
        }
    }

    #[allow(dead_code)]
    fn server_error(message: impl Into<String>) -> Self {
        Self {
            error_type: "server_error".to_string(),
            message: message.into(),
            details: None,
        }
    }

    fn to_message(&self) -> Message {
        let json_payload = serde_json::to_vec(self).unwrap_or_else(|_| {
            br#"{"error_type":"server_error","message":"Failed to serialize error"}"#.to_vec()
        });
        let mut response_data = Vec::with_capacity(1 + json_payload.len());
        response_data.push(MessageType::Error as u8);
        response_data.extend_from_slice(&json_payload);
        Message::Binary(response_data)
    }
}

struct KasKeys {
    public_key: Vec<u8>,
    private_key: Vec<u8>,
}

static KAS_KEYS: OnceLock<Arc<KasKeys>> = OnceLock::new();

/// Middleware for logging HTTP requests
async fn log_request_middleware(
    req: axum::http::Request<axum::body::Body>,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let method = req.method().clone();
    let uri = req.uri().clone();
    let start = Instant::now();

    let response = next.run(req).await;

    let latency = start.elapsed();
    let status = response.status();

    info!("{} {} - {} ({:?})", method, uri, status.as_u16(), latency);

    response
}

/// WebSocket upgrade handler for Axum
/// `X-Auth-Token`: the session CWT ArkavoKit sends on the `/ws` handshake.
const WS_SESSION_TOKEN_HEADER: &str = "x-auth-token";

/// The `/ws` handshake requires an identity session CWT in `X-Auth-Token`, and it
/// must verify, `exp` included (arkavo-rs#71): issuer, signature, both audiences
/// (`arkavo` and the platform), a person subject, no agent marker. A registration
/// token (no platform audience), a device or purpose token (another audience or a
/// content type) and a missing header are refused. No passkey session is
/// required. Returns the person, whose `exp` ends the connection, or the
/// refusal.
async fn session_person(
    headers: &HeaderMap,
    verifier: &modules::license::person_token::PersonTokenVerifier,
) -> Result<modules::license::person_token::Person, Box<axum::response::Response>> {
    let Some(token) = headers.get(WS_SESSION_TOKEN_HEADER) else {
        warn!("/ws handshake refused: no session token");
        return Err((StatusCode::UNAUTHORIZED, "session token required")
            .into_response()
            .into());
    };
    let token = match token.to_str().map(str::trim) {
        Ok(t) if !t.is_empty() => t,
        _ => {
            return Err((StatusCode::UNAUTHORIZED, "invalid session token")
                .into_response()
                .into());
        }
    };
    match verifier
        .verify_token(token, chrono::Utc::now().timestamp())
        .await
    {
        Ok(person) => Ok(person),
        Err(e) => {
            warn!("/ws session token refused: {}", e.reason());
            Err((e.status(), e.reason()).into_response().into())
        }
    }
}

/// What a `/ws` connection's receive loop gets next.
enum Incoming {
    Message(Result<AxumMessage, axum::Error>),
    Closed,
    /// The session token the connection was opened with has expired.
    Expired,
}

async fn next_incoming(
    receiver: &mut futures_util::stream::SplitStream<WebSocket>,
    deadline: tokio::time::Instant,
) -> Incoming {
    // Checked first: `timeout_at` returns a ready message even past the deadline,
    // so a client that never pauses would keep an expired connection open.
    if tokio::time::Instant::now() >= deadline {
        return Incoming::Expired;
    }
    match tokio::time::timeout_at(deadline, receiver.next()).await {
        Ok(Some(message)) => Incoming::Message(message),
        Ok(None) => Incoming::Closed,
        Err(_) => Incoming::Expired,
    }
}

/// The instant a token's `exp` (Unix seconds) falls on. An `exp` too far off
/// for the clock to hold is 30 years from now.
fn deadline_at(exp: i64) -> tokio::time::Instant {
    const FAR: Duration = Duration::from_secs(86_400 * 365 * 30);
    let left = exp.saturating_sub(chrono::Utc::now().timestamp()).max(0);
    let now = tokio::time::Instant::now();
    now.checked_add(Duration::from_secs(left.unsigned_abs()))
        .unwrap_or(now + FAR)
}

/// Sends queued messages to the client, ending after a close.
async fn forward_outgoing(
    mut sender: futures_util::stream::SplitSink<WebSocket, AxumMessage>,
    mut outgoing: mpsc::UnboundedReceiver<Message>,
) {
    while let Some(msg) = outgoing.recv().await {
        let (axum_msg, last) = match msg {
            Message::Binary(data) => (AxumMessage::Binary(data), false),
            Message::Text(text) => (AxumMessage::Text(text), false),
            Message::Close(frame) => {
                let frame = frame.map(|f| axum::extract::ws::CloseFrame {
                    code: f.code.into(),
                    reason: f.reason,
                });
                (AxumMessage::Close(frame), true)
            }
            _ => continue,
        };
        if sender.send(axum_msg).await.is_err() {
            eprintln!("Failed to send outgoing message through WebSocket");
            break;
        }
        if last {
            break;
        }
    }
}

/// Ends the sending side: an expired connection is told why, with close code
/// 1008 (policy violation), and given a second to take it.
async fn finish_outgoing(
    expired: bool,
    outgoing_tx: &mpsc::UnboundedSender<Message>,
    mut outgoing_task: tokio::task::JoinHandle<()>,
) {
    if expired {
        info!("/ws connection closed: session token expired");
        let _ = outgoing_tx.send(Message::Close(Some(CloseFrame {
            code: CloseCode::Policy,
            reason: "session expired".into(),
        })));
        let _ = tokio::time::timeout(Duration::from_secs(1), &mut outgoing_task).await;
    }
    outgoing_task.abort();
}

async fn ws_handler(
    State(state): State<Arc<WebSocketState>>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> impl IntoResponse {
    let person = match session_person(&headers, &state.session_tokens).await {
        Ok(person) => person,
        Err(refusal) => return *refusal,
    };
    let deadline = deadline_at(person.exp);
    // Check for NTDF token in Authorization header
    if let Some(auth_header) = headers.get(AUTHORIZATION)
        && let Ok(auth_str) = auth_header.to_str()
        && auth_str.starts_with("NTDF ")
    {
        // Validate NTDF token
        match get_kas_private_key_bytes() {
            Some(kas_key_bytes) => {
                let kas_key_array: [u8; 32] = match kas_key_bytes.try_into() {
                    Ok(arr) => arr,
                    Err(_) => {
                        warn!("Invalid KAS private key length");
                        return (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "Server configuration error",
                        )
                            .into_response();
                    }
                };
                let kas_private_key = match SecretKey::from_bytes(&kas_key_array.into()) {
                    Ok(key) => key,
                    Err(_) => {
                        warn!("Invalid KAS private key");
                        return (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "Server configuration error",
                        )
                            .into_response();
                    }
                };

                match ntdf_token::validate_ntdf_token(
                    auth_str,
                    &kas_private_key,
                    &state.server_state.settings.ntdf_expected_audience,
                ) {
                    Ok(claims) if !person.is_account(&claims.sub_id) => {
                        warn!("NTDF token refused: not the session's account");
                        return (StatusCode::UNAUTHORIZED, "Invalid NTDF token").into_response();
                    }
                    Ok(claims) => {
                        info!("NTDF token validated");
                        return ws
                            .on_upgrade(move |socket| {
                                handle_websocket_axum_with_ntdf(socket, state, claims, deadline)
                            })
                            .into_response();
                    }
                    Err(e) => {
                        warn!("NTDF token validation failed: {:?}", e);
                        return (
                            StatusCode::UNAUTHORIZED,
                            format!("Invalid NTDF token: {}", e),
                        )
                            .into_response();
                    }
                }
            }
            None => {
                warn!("KAS private key not initialized");
                return (StatusCode::INTERNAL_SERVER_ERROR, "Server not ready").into_response();
            }
        }
    }

    // Session token verified above; no NTDF token.
    ws.on_upgrade(move |socket| handle_websocket_axum(socket, state, deadline))
        .into_response()
}

/// Handle WebSocket connection using Axum's WebSocket type, until `deadline`
/// (its session token's expiry)
async fn handle_websocket_axum(
    ws: WebSocket,
    state: Arc<WebSocketState>,
    deadline: tokio::time::Instant,
) {
    // Split the WebSocket into sender and receiver
    let (ws_sender, mut ws_receiver) = ws.split();

    // Create channel for outgoing messages
    let (outgoing_tx, outgoing_rx) = mpsc::unbounded_channel();

    // Create ConnectionState with the outgoing channel
    let connection_state = Arc::new(ConnectionState::new(outgoing_tx));

    // Set up NATS subscription for this connection
    let nats_task = tokio::spawn(handle_nats_subscription(
        state.nats_connection.clone(),
        state.server_state.settings.nats_subject.clone(),
        connection_state.clone(),
    ));

    // Spawn task to forward outgoing messages
    let outgoing_task = tokio::spawn(forward_outgoing(ws_sender, outgoing_rx));

    // Handle incoming WebSocket messages
    let expired = loop {
        let result = match next_incoming(&mut ws_receiver, deadline).await {
            Incoming::Message(result) => result,
            Incoming::Closed => break false,
            Incoming::Expired => break true,
        };
        match result {
            Ok(msg) => {
                match msg {
                    AxumMessage::Close(_) => {
                        println!("Received a close message.");
                        break false;
                    }
                    AxumMessage::Binary(data) => {
                        // Handle binary message
                        if let Some(response) = handle_binary_message(
                            &connection_state,
                            &state.server_state,
                            data,
                            state.nats_connection.clone(),
                        )
                        .await
                        {
                            // Convert tokio_tungstenite Message to Axum message and send via channel
                            let _ = connection_state.outgoing_tx.send(response);
                        }
                    }
                    _ => {}
                }
            }
            Err(e) => {
                eprintln!("Error reading message: {}", e);
                break false;
            }
        }
    };

    // Cancel the NATS subscription when the WebSocket connection closes
    nats_task.abort();
    finish_outgoing(expired, &connection_state.outgoing_tx, outgoing_task).await;
}

/// Handle WebSocket connection with pre-validated NTDF claims, until `deadline`
/// (its session token's expiry)
async fn handle_websocket_axum_with_ntdf(
    ws: WebSocket,
    state: Arc<WebSocketState>,
    ntdf_claims: ntdf_token::NtdfTokenPayload,
    deadline: tokio::time::Instant,
) {
    // Split the WebSocket into sender and receiver
    let (ws_sender, mut ws_receiver) = ws.split();

    // Create channel for outgoing messages
    let (outgoing_tx, outgoing_rx) = mpsc::unbounded_channel();

    // Create ConnectionState with NTDF claims
    let connection_state = Arc::new(ConnectionState::new_with_ntdf_claims(
        outgoing_tx,
        ntdf_claims.clone(),
    ));

    // Set up NATS subscription for this connection
    let nats_task = tokio::spawn(handle_nats_subscription(
        state.nats_connection.clone(),
        state.server_state.settings.nats_subject.clone(),
        connection_state.clone(),
    ));

    // Subscribe to user-specific subject based on sub_id from NTDF token
    let user_subject = format!("profile.{}", ntdf_claims.sub_id_hex());
    info!("Subscribing to the profile subject of the token");
    let public_id_nats_task = Some(tokio::spawn(handle_nats_subscription(
        state.nats_connection.clone(),
        user_subject,
        connection_state.clone(),
    )));

    // Spawn task to forward outgoing messages
    let outgoing_task = tokio::spawn(forward_outgoing(ws_sender, outgoing_rx));

    // Handle incoming WebSocket messages
    let expired = loop {
        let result = match next_incoming(&mut ws_receiver, deadline).await {
            Incoming::Message(result) => result,
            Incoming::Closed => break false,
            Incoming::Expired => break true,
        };
        match result {
            Ok(msg) => {
                match msg {
                    AxumMessage::Close(_) => {
                        info!("Received a close message.");
                        break false;
                    }
                    AxumMessage::Binary(data) => {
                        // Handle binary message
                        if let Some(response) = handle_binary_message(
                            &connection_state,
                            &state.server_state,
                            data,
                            state.nats_connection.clone(),
                        )
                        .await
                        {
                            // Convert tokio_tungstenite Message to Axum message and send via channel
                            let _ = connection_state.outgoing_tx.send(response);
                        }
                    }
                    _ => {}
                }
            }
            Err(e) => {
                eprintln!("Error reading message: {}", e);
                break false;
            }
        }
    };

    // Cancel the NATS subscription when the WebSocket connection closes
    nats_task.abort();
    if let Some(task) = public_id_nats_task {
        task.abort();
    }
    finish_outgoing(expired, &connection_state.outgoing_tx, outgoing_task).await;
}

/// Apple App Site Association handler
async fn apple_app_site_association_handler(
    State(state): State<Arc<WebSocketState>>,
) -> impl IntoResponse {
    let content = {
        let read_guard = state.apple_app_site_association.read().unwrap();
        read_guard.clone()
    };

    (
        [(axum::http::header::CONTENT_TYPE, "application/json")],
        content,
    )
}

/// The FairPlay credentials directory: `FAIRPLAY_CREDENTIALS_PATH`, or the
/// SDK's bundled sample credentials.
/// A DynamoDB client: the AWS default chain, or `endpoint` (DynamoDB Local,
/// development only). DynamoDB Local ignores credentials but the SDK signs
/// every request, so it gets fixed placeholders here rather than in the
/// process environment, where the KMS signer would pick them up.
///
/// Every call ends within `DYNAMODB_CALL_TIMEOUT`, retries included: the SDK
/// itself limits only the time to connect.
async fn dynamodb_client(endpoint: Option<&str>, what: &str) -> aws_sdk_dynamodb::Client {
    const DYNAMODB_CALL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
    let timeouts = aws_config::timeout::TimeoutConfig::builder()
        .operation_timeout(DYNAMODB_CALL_TIMEOUT)
        .build();
    match endpoint {
        Some(endpoint) => {
            info!("{what} store: DynamoDB at {endpoint}");
            let conf = aws_sdk_dynamodb::config::Builder::new()
                .behavior_version(aws_sdk_dynamodb::config::BehaviorVersion::latest())
                .region(aws_sdk_dynamodb::config::Region::new("us-east-1"))
                .endpoint_url(endpoint)
                .credentials_provider(aws_sdk_dynamodb::config::Credentials::new(
                    "local",
                    "local",
                    None,
                    None,
                    "dynamodb-local",
                ))
                .timeout_config(timeouts)
                .build();
            aws_sdk_dynamodb::Client::from_conf(conf)
        }
        None => {
            let shared = modules::aws::shared_config().await;
            let conf = aws_sdk_dynamodb::config::Builder::from(shared).timeout_config(timeouts);
            aws_sdk_dynamodb::Client::from_conf(conf.build())
        }
    }
}

#[cfg(feature = "fairplay")]
fn fairplay_credentials_path() -> std::path::PathBuf {
    std::env::var_os("FAIRPLAY_CREDENTIALS_PATH")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| {
            "./vendor/FairPlay_Streaming_Server_SDK_26/Development/Key_Server_Module/credentials"
                .into()
        })
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // First, while this is the only thread: the FairPlay SDK reads its paths
    // from the environment, and setting it once threads exist (the stderr
    // scrubber's, tokio's, the resolver's) races their getenv.
    // Read before `prepare_sdk_env`, which sets it to the sample credentials
    // when unset: only credentials the operator named must load at startup.
    let fairplay_configured = cfg!(feature = "fairplay")
        && std::env::var_os("FAIRPLAY_CREDENTIALS_PATH").is_some_and(|v| !v.is_empty());
    #[cfg(feature = "fairplay")]
    // SAFETY: no other thread exists yet.
    unsafe {
        fairplay_wrapper::prepare_sdk_env(&fairplay_credentials_path())
    };
    // Before anything writes to stderr: the FairPlay SDK's error lines can carry the
    // license request (#83)
    #[cfg(all(feature = "fairplay", unix))]
    if let Err(e) = modules::stderr_scrub::install() {
        eprintln!(
            "stderr scrubbing unavailable ({e}); FairPlay SDK errors may log request material"
        );
    }
    // Sockets from the launchd launcher (LISTEN_FDS), adopted while single-threaded.
    #[cfg(unix)]
    let inherited = {
        let port = env::var("PORT")
            .unwrap_or_else(|_| "8080".to_string())
            .parse::<u16>()
            .map_err(|e| format!("PORT: {e}"))?;
        // SAFETY: no other thread exists yet, and this is the only call.
        unsafe { modules::listen_fds::take_from_env(port) }?
    };
    #[cfg(not(unix))]
    let inherited = None;
    let result = run(inherited, fairplay_configured);
    #[cfg(all(feature = "fairplay", unix))]
    {
        // Print the error ourselves, then drain the pipe before exiting
        if let Err(e) = &result {
            eprintln!("Error: {e:?}");
        }
        modules::stderr_scrub::finish();
        if result.is_err() {
            std::process::exit(1);
        }
    }
    result
}

#[tokio::main(flavor = "multi_thread", worker_threads = 4)]
async fn run(
    inherited: Option<modules::listen_fds::Inherited>,
    fairplay_configured: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    // Initialize logging with default level if RUST_LOG not set
    // Force unbuffered output to stderr for immediate log visibility
    // The AWS SDK logs credential details (the access key id) at INFO: its
    // targets default to WARN. RUST_LOG still overrides any of them by name.
    let mut logger = env_logger::Builder::new();
    logger.filter_level(log::LevelFilter::Info);
    for target in AWS_LOG_TARGETS {
        logger.filter_module(target, log::LevelFilter::Warn);
    }
    logger
        .parse_env(env_logger::Env::default())
        .format_timestamp_millis()
        .init();

    // Verify AWS-LC FIPS 4.x module and install crypto-profile provider for rustls
    modules::tls_profile::install_default_provider()
        .map_err(|e| format!("Failed to initialize crypto-profile TLS provider: {e}"))?;

    #[cfg(feature = "c2pa_signing")]
    if std::env::args().nth(1).as_deref() == Some("c2pa-csr") {
        return modules::c2pa_csr::run_cli(std::env::args().skip(2).collect())
            .await
            .map_err(Into::into);
    }

    // `arks --preflight`: load the configuration, every key and credential and the
    // takedown list exactly as startup does, then exit 0 before binding anything.
    // No listener, no NATS connection, no takedown refresh or saved copy. The
    // deploy helper runs it against a new release before switching to it.
    let preflight = match std::env::args().nth(1).as_deref() {
        Some("--preflight") => true,
        None => false,
        Some(other) => return Err(format!("unknown argument {other:?}").into()),
    };
    if preflight && inherited.is_some() {
        return Err("--preflight must not be given LISTEN_FDS sockets".into());
    }
    if let Some(i) = &inherited {
        info!(
            "Using sockets from the launcher: TCP {:?}, UDP {:?}",
            i.tcp.local_addr(),
            i.udp.local_addr()
        );
        if !cfg!(feature = "http3") {
            return Err(
                "LISTEN_FDS gives a UDP socket for HTTP/3, but arks is built without http3".into(),
            );
        }
    }
    if preflight {
        modules::preflight::check_paths(std::env::vars())?;
        info!("preflight: loading the configuration as startup does");
    }
    modules::identity_url::check(|k| env::var(k).ok())?;
    let approval_turns = modules::moderation::approvals::Turns::default();

    // FairPlay credentials the operator named load now, as the first licence
    // request would load them, so a missing or unreadable file stops startup
    // (and `--preflight`) instead of failing every licence later.
    #[cfg(feature = "fairplay")]
    if fairplay_configured {
        fairplay_wrapper::load_credentials(&fairplay_credentials_path())
            .map_err(|e| format!("{e} (FAIRPLAY_CREDENTIALS_PATH is set)"))?;
        info!("FairPlay credentials loaded");
    }

    // Load configuration
    let settings = load_config()?;

    // Validate configuration
    validate_config(&settings)?;

    // Initialize Redis client early (needed for chain cache and session manager)
    info!("Attempting to connect to Redis at {}", settings.redis_url);
    let redis_client = RedisClient::open(settings.redis_url.clone()).map_err(|e| {
        error!("Failed to connect to Redis server: {}", e);
        e
    })?;
    info!("Successfully connected to Redis server");

    // Initialize chain validator only if CHAIN_RPC_URL is configured
    let chain_validator: Option<Arc<dyn chain::SessionValidator>> =
        if let Some(ref chain_url) = settings.chain_rpc_url {
            info!("Initializing chain client for {}", chain_url);
            let chain_client = Arc::new(chain::ChainClient::new(chain_url.clone()));

            // Generate server secret for cache integrity (random 32 bytes)
            let mut server_secret = [0u8; 32];
            OsRng.fill_bytes(&mut server_secret);

            // Initialize session cache with 6-second TTL
            let session_cache = Arc::new(chain::SessionCache::new(
                server_secret,
                Arc::new(redis_client.clone()),
            ));

            // Create chain validator
            let validator: Arc<dyn chain::SessionValidator> =
                Arc::new(chain::ChainValidator::new(chain_client, session_cache));

            info!("Chain validation initialized (cache TTL: 6s)");
            Some(validator)
        } else {
            info!("Chain validation disabled (CHAIN_RPC_URL not set)");
            None
        };

    let server_state =
        Arc::new(ServerState::new(settings.clone(), redis_client, chain_validator.clone()).await?);
    // Load and cache the apple-app-site-association.json file
    let apple_app_site_association = load_apple_app_site_association().await?;
    // Initialize KAS keys
    init_kas_keys(&settings.kas_key_path)?;

    // Get KAS keys for HTTP rewrap endpoint
    let kas_private_key_bytes = get_kas_private_key_bytes().expect("KAS keys not initialized");
    let kas_private_key_array: [u8; 32] = kas_private_key_bytes
        .try_into()
        .expect("Invalid KAS private key size");
    let kas_private_key =
        SecretKey::from_bytes(&kas_private_key_array.into()).expect("Invalid KAS private key");
    let kas_public_key = kas_private_key.public_key();
    let kas_public_key_pem = modules::crypto::public_key_to_pem(&kas_public_key)
        .expect("Failed to encode KAS public key");

    // Set up TLS if not disabled
    // The optional additional Merkle Tree Certificate (docs/tls.md): loaded and
    // checked here so a bad pair stops startup and `--preflight`.
    let tls_mtc = match modules::tls_mtc::MtcPaths::from_env()? {
        Some(_) if !settings.tls_enabled => {
            return Err("TLS_MTC_CERT_PATH needs TLS (TLS_CERT_PATH and TLS_KEY_PATH)".into());
        }
        Some(paths) => Some(modules::tls_mtc::MtcStore::load(paths)?),
        None => {
            if settings.tls_enabled {
                info!("TLS: no Merkle Tree Certificate (TLS_MTC_CERT_PATH is not set)");
            }
            None
        }
    };
    let tls_acceptor = if settings.tls_enabled {
        Some(load_tls_config(
            &settings.tls_cert_path,
            &settings.tls_key_path,
            settings.tls_allow_tls12,
            tls_mtc.clone(),
        )?)
    } else {
        None
    };

    // Initialize NATS connection
    let nats_connection = Arc::new(NatsConnection::new(settings.nats_url.clone()));
    // Spawn a task to handle NATS connection and reconnection
    let nats_connection_clone = nats_connection.clone();
    if !preflight {
        tokio::spawn(async move {
            loop {
                let client = nats_connection_clone.get_client().await;
                if client.is_none() {
                    info!("NATS client not connected. Attempting to connect...");
                    match nats_connection_clone.connect().await {
                        Ok(_) => info!("Successfully connected to NATS server"),
                        Err(e) => {
                            error!(
                                "Failed to connect to NATS server: {}. Retrying in {:?}...",
                                e, NATS_RETRY_INTERVAL
                            );
                            tokio::time::sleep(NATS_RETRY_INTERVAL).await;
                            continue;
                        }
                    }
                }
                tokio::time::sleep(NATS_RETRY_INTERVAL).await;
            }
        });
    }

    // Load OAuth public key from environment if provided
    let oauth_public_key_pem = env::var("OAUTH_PUBLIC_KEY_PATH")
        .ok()
        .and_then(|path| std::fs::read_to_string(path).ok());

    if oauth_public_key_pem.is_some() {
        info!("OAuth JWT signature validation enabled");
    } else {
        info!("OAuth JWT signature validation disabled (development mode)");
    }

    // Load optional RSA key for Standard TDF support
    let (kas_rsa_private_key, kas_rsa_public_key_pem) =
        if let Ok(rsa_key_path) = env::var("KAS_RSA_KEY_PATH") {
            info!("Loading RSA key from: {}", rsa_key_path);
            // Unset means "no RSA" on purpose, so a key that is named but does
            // not load stops startup and --preflight.
            let (private_key, public_key_pem) = load_rsa_key(&rsa_key_path)
                .map_err(|e| format!("KAS_RSA_KEY_PATH {rsa_key_path}: {e}"))?;
            info!("RSA key loaded successfully");
            (Some(private_key), Some(public_key_pem))
        } else {
            info!("KAS_RSA_KEY_PATH not set. RSA support disabled (EC only).");
            (None, None)
        };

    // Create HTTP rewrap state with chain validator
    let rewrap_state = Arc::new(http_rewrap::RewrapState {
        kas_ec_private_key: kas_private_key,
        kas_ec_public_key_pem: kas_public_key_pem,
        kas_rsa_private_key,
        kas_rsa_public_key_pem,
        oauth_public_key_pem,
        chain_validator: chain_validator.clone(),
    });

    // Build optional reverse-proxy to upstream opentdf-platform.
    let proxy_mode: platform_proxy::ProxyMode = env::var("KAS_PROXY_MODE")
        .ok()
        .as_deref()
        .unwrap_or("off")
        .parse()
        .map_err(|e: String| -> Box<dyn std::error::Error> { e.into() })?;

    // Authorization-service forwarding (AUTHZ_PROXY=on): exposes
    // /authorization.v2.AuthorizationService/* from the upstream platform so
    // PDP delegators (the entitled-catalog endpoint on iroh.arkavo.net,
    // tdf-iroh-s3#5) can reach decisions through this host. Explicit opt-in,
    // independent of KAS_PROXY_MODE.
    let authz_proxy = matches!(
        env::var("AUTHZ_PROXY").ok().as_deref(),
        Some("on") | Some("true") | Some("1")
    );

    let needs_upstream = proxy_mode != platform_proxy::ProxyMode::Off || authz_proxy;
    let platform_proxy_state = match (env::var("OPENTDF_PLATFORM_URL").ok(), needs_upstream) {
        (Some(url), true) => {
            let state = platform_proxy::PlatformProxyState::new(&url)
                .map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;
            info!(
                "Platform proxy enabled: mode={:?}, authz_proxy={}, upstream={}",
                proxy_mode, authz_proxy, state.upstream_base
            );
            Some(state)
        }
        (None, true) => {
            return Err(format!(
                "KAS_PROXY_MODE={:?} / AUTHZ_PROXY={} requires OPENTDF_PLATFORM_URL to be set",
                proxy_mode, authz_proxy
            )
            .into());
        }
        _ => {
            info!("Platform proxy disabled (KAS_PROXY_MODE=off or unset)");
            None
        }
    };

    // Initialize media DRM components
    let max_concurrent_streams = env::var("MAX_CONCURRENT_STREAMS")
        .ok()
        .and_then(|s| s.parse().ok());

    let session_manager = Arc::new(session_manager::SessionManager::new(
        Arc::new(server_state.redis_client.clone()),
        max_concurrent_streams,
    ));

    let enable_media_analytics = env::var("ENABLE_MEDIA_ANALYTICS")
        .unwrap_or_else(|_| "true".to_string())
        .parse()
        .unwrap_or(true);

    let media_metrics_subject =
        env::var("MEDIA_METRICS_SUBJECT").unwrap_or_else(|_| "media.metrics".to_string());

    // Validate media DRM configuration
    validate_media_config(
        max_concurrent_streams.unwrap_or(5),
        &media_metrics_subject,
        enable_media_analytics,
    )?;

    let nats_client_for_metrics = nats_connection.get_client().await.map(Arc::new);
    let media_metrics = Arc::new(media_metrics::MediaMetrics::new(
        nats_client_for_metrics,
        media_metrics_subject,
        enable_media_analytics,
    ));

    // Initialize FairPlay handler if feature enabled
    #[cfg(feature = "fairplay")]
    let fairplay_handler = {
        use modules::fairplay::FairPlayHandler;
        use std::path::PathBuf;

        if !fairplay_configured {
            nanotdf::warn!("FAIRPLAY_CREDENTIALS_PATH not set, using default");
        }
        match FairPlayHandler::new(fairplay_credentials_path()) {
            Ok(handler) => {
                nanotdf::info!("FairPlay handler initialized successfully");
                Arc::new(handler)
            }
            Err(e) if fairplay_configured => {
                return Err(format!("FairPlay handler: {e}").into());
            }
            Err(e) => {
                nanotdf::error!("Failed to initialize FairPlay handler: {}", e);
                nanotdf::error!("FairPlay support will be disabled");
                Arc::new(FairPlayHandler::new(PathBuf::from(".")).unwrap())
            }
        }
    };

    // Resolve and pre-load FairPlay certificate from credentials directory.
    // Loading once at startup avoids per-request disk I/O in the cert handler.
    let fairplay_certificate_data = {
        // The certificates JSON the SDK uses (`FPS_CERT_PATH`, which
        // `prepare_sdk_env` sets to `certificates.json` or
        // `test_certificates.json`), else `certificates.json`; names in it are
        // relative to its directory, as the SDK reads them.
        let certs_json_path = std::env::var_os("FPS_CERT_PATH")
            .map(std::path::PathBuf::from)
            .or_else(|| {
                std::env::var_os("FAIRPLAY_CREDENTIALS_PATH")
                    .map(|dir| std::path::Path::new(&dir).join("certificates.json"))
            });
        let cert_path = certs_json_path.as_ref().and_then(|certs_json_path| {
            let dir = certs_json_path.parent()?;
            let contents = std::fs::read_to_string(certs_json_path).ok()?;
            let parsed: serde_json::Value = serde_json::from_str(&contents).ok()?;
            parsed["certificates"]
                .as_array()
                .and_then(|certs| certs.first())
                .and_then(|cert| cert["certificate"].as_str())
                .map(|filename| dir.join(filename))
                .filter(|path| path.exists())
        });

        cert_path.and_then(|path| match std::fs::read(&path) {
            Ok(bytes) => {
                info!(
                    "FairPlay certificate loaded ({} bytes) from {:?}",
                    bytes.len(),
                    path
                );
                Some(Arc::new(bytes))
            }
            Err(e) => {
                warn!("Failed to read FairPlay certificate from {:?}: {}", path, e);
                None
            }
        })
    };
    // `GET /media/v1/certificate` serves it: with the credentials named, a
    // missing certificate stops startup rather than failing every client.
    if fairplay_configured && fairplay_certificate_data.is_none() {
        return Err(
            "FairPlay certificate: the certificates JSON in FAIRPLAY_CREDENTIALS_PATH names no readable certificate".into(),
        );
    }

    let license_authz = modules::license::config::license_authz_from_env(
        env::var("OPENTDF_PLATFORM_URL").ok().as_deref(),
    )
    .await
    .map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;
    if license_authz.is_some() && rewrap_state.kas_rsa_private_key.is_none() {
        info!("FairPlay profiles v1 and v2 are refused: KAS_RSA_KEY_PATH is not set");
    }
    modules::license::config::check_rewrap_exposure(
        license_authz.is_some(),
        rewrap_state.kas_rsa_private_key.is_some(),
        proxy_mode.forwards_rest(),
    )
    .map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;
    modules::license::config::check_envelope_key(
        license_authz
            .as_ref()
            .and_then(|l| l.envelope_keys.as_deref()),
        rewrap_state.kas_rsa_private_key.as_ref(),
    )
    .map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;
    #[cfg(feature = "fairplay")]
    let license_issuer: Option<Arc<dyn modules::license::issuer::LicenseIssuer>> =
        Some(fairplay_handler.clone());
    #[cfg(not(feature = "fairplay"))]
    let license_issuer: Option<Arc<dyn modules::license::issuer::LicenseIssuer>> = None;

    // Moderation (arkavo-rs#77) is read here, ahead of the media routes,
    // because key release reads its takedown list (MODERATION_TAKEDOWNS_TABLE).
    let moderation_setup = match moderation::settings_from_env()
        .map_err(|e| -> Box<dyn std::error::Error> { e.into() })?
    {
        Some(s) => {
            let dynamodb = dynamodb_client(s.dynamodb_endpoint.as_deref(), "Moderation").await;
            Some((s, dynamodb))
        }
        None => None,
    };
    // Takedowns by TDF policy uuid: the first load must succeed or arks does
    // not start; then a background refresh keeps the list current.
    let takedowns: Option<moderation::api::Takedowns> = match &moderation_setup {
        Some((s, dynamodb)) => match &s.takedowns {
            Some(t) => {
                let store: Arc<dyn moderation::takedown::TakedownStore> =
                    Arc::new(moderation::takedown::DynamoTakedownStore::new(
                        dynamodb.clone(),
                        t.table.clone(),
                    ));
                let list = if preflight {
                    moderation::takedown::load_once(store.as_ref()).await
                } else {
                    let saved = t.saved_list_path.clone().map(|path| {
                        Arc::new(moderation::takedown_saved::SavedList::new(
                            path,
                            std::time::Duration::from_secs(t.saved_list_max_age_secs),
                        ))
                    });
                    moderation::takedown::start(
                        store.clone(),
                        std::time::Duration::from_secs(t.refresh_secs),
                        std::time::Duration::from_secs(t.stale_alarm_secs),
                        saved,
                    )
                    .await
                }
                .map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;
                info!(
                    "Takedowns enabled, table={}, refresh={}s, stale alarm after {}s: key release refuses taken-down policy uuids",
                    t.table, t.refresh_secs, t.stale_alarm_secs
                );
                match &t.saved_list_path {
                    Some(p) => info!(
                        "Takedown list saved to {} after each read; arks starts from it when the first read fails and it is under {}s old",
                        p.display(),
                        t.saved_list_max_age_secs
                    ),
                    None => info!(
                        "No saved takedown list (TAKEDOWN_SAVED_LIST_PATH unset): arks does not start when the first read fails"
                    ),
                }
                Some(moderation::api::Takedowns {
                    store,
                    list,
                    reader_limits: moderation::api::ReaderLimits::default(),
                })
            }
            None => {
                info!(
                    "Takedowns off (MODERATION_TAKEDOWNS_TABLE unset): key release does not check takedowns"
                );
                None
            }
        },
        None => None,
    };

    let media_api_state = Arc::new(media_api::MediaApiState {
        rewrap_state: rewrap_state.clone(),
        session_manager: session_manager.clone(),
        media_metrics: media_metrics.clone(),
        fairplay_certificate_data,
        person_tokens: Arc::new(modules::license::config::person_verifier_from_env()),
        license: license_authz.map(Arc::new),
        issuer: license_issuer,
        takedowns: takedowns.as_ref().map(|t| t.list.clone()),
    });

    // Initialize C2PA signing state (optional - only if configured)
    #[cfg(feature = "c2pa_signing")]
    let c2pa_signing_state = match c2pa_signing::C2paConfig::from_env().await {
        Ok(config) => {
            info!("C2PA signing enabled");
            // Always built: with C2PA_REQUIRE_DEVICE off it only logs what it would decide
            if config.require_device {
                info!(
                    "C2PA signing requires an attested device ({} app id(s))",
                    config.device_app_ids.len()
                );
            }
            let device_tokens = Some(modules::license::config::device_verifier_from_env(
                config.device_app_ids.clone(),
            ));
            let state = c2pa_signing::C2paSigningState::new(
                config,
                Arc::new(modules::license::config::person_verifier_from_env()),
            );
            Some(Arc::new(match device_tokens {
                Some(verifier) => state.with_device_tokens(verifier),
                None => state,
            }))
        }
        Err(e) => {
            // C2PA_SIGNER set, or a key file left from before C2PA_SIGNER existed, means
            // the operator wants C2PA, so its failure is an error, not routine startup
            // noise: /c2pa/v1/* stays unmounted until restart.
            if std::env::var_os("C2PA_SIGNER").is_some()
                || std::env::var_os("C2PA_SIGNING_KEY_PATH").is_some()
            {
                error!("C2PA signing disabled: {}", e);
            } else {
                info!("C2PA signing disabled: {}", e);
            }
            None
        }
    };

    #[cfg(not(feature = "c2pa_signing"))]
    let _c2pa_signing_state: Option<Arc<()>> = None;

    use axum::{
        Router,
        routing::{delete, get, post},
    };

    // OpenTDF compatibility router — either local handlers or forwarded
    // to upstream platform, depending on KAS_PROXY_MODE.
    let opentdf_router = if proxy_mode.forwards_rest() {
        // SAFETY: presence of upstream URL is enforced by the env-var check above.
        let state = platform_proxy_state
            .clone()
            .expect("platform_proxy_state must exist when forwards_rest()");
        // The platform has no REST public-key route (it answers 401 to every
        // unauthenticated REST path), so the public key is translated to its
        // public ConnectRPC `PublicKey` instead of forwarded path-for-path.
        Router::new()
            .route("/kas/v2/rewrap", post(platform_proxy::proxy))
            .route(
                "/kas/v2/kas_public_key",
                get(platform_proxy::kas_public_key),
            )
            .with_state(state)
    } else {
        Router::new()
            .route("/kas/v2/rewrap", post(http_rewrap::rewrap_handler))
            .route(
                "/kas/v2/kas_public_key",
                get(http_rewrap::kas_public_key_handler),
            )
            .with_state(rewrap_state)
    };

    // Platform discovery — `/.well-known/opentdf-configuration` is published by
    // the upstream platform and lists its endpoints/keys. Forward whenever any
    // proxying is on so clients see the authoritative document.
    let wellknown_router = if proxy_mode.forwards_discovery() {
        let state = platform_proxy_state
            .clone()
            .expect("platform_proxy_state must exist when forwards_discovery()");
        Router::new()
            .route(
                "/.well-known/opentdf-configuration",
                get(platform_proxy::proxy),
            )
            // Public attribute discovery served from the upstream platform's
            // policy snapshot (single source of truth). Attribute FQNs
            // (https://<namespace>/attr/...) dereference through this host
            // when the namespace DNS points here.
            .route("/attributes", get(platform_proxy::proxy))
            .route("/attr/*rest", get(platform_proxy::proxy))
            .with_state(state)
    } else {
        Router::new()
    };

    // ConnectRPC routes — only mounted when proxying is enabled.
    let connect_router = if proxy_mode.forwards_connect() {
        let state = platform_proxy_state
            .clone()
            .expect("platform_proxy_state must exist when forwards_connect()");
        Router::new()
            .route("/kas.AccessService/Rewrap", post(platform_proxy::proxy))
            .route("/kas.AccessService/PublicKey", post(platform_proxy::proxy))
            .route("/kas.AccessService/PublicKey", get(platform_proxy::proxy))
            .route(
                "/kas.AccessService/LegacyPublicKey",
                get(platform_proxy::proxy),
            )
            .with_state(state)
    } else {
        Router::new()
    };

    // Authorization service forwarding — decisions stay platform-evaluated;
    // arks only relays. The platform's own authn governs access.
    let authz_router = if authz_proxy {
        let state = platform_proxy_state
            .clone()
            .expect("platform_proxy_state must exist when authz_proxy");
        // Shape check per caller (devsecops#58): persons GetDecision about
        // themselves, AUTHZ_PROXY_SERVICE_CLIENT_IDS GetDecisionMultiResource
        // with an entity chain; everything else 404.
        let gate = decision_gate::DecisionGate::from_env();
        info!(
            "Decision route: persons GetDecision; {} service client(s) GetDecisionMultiResource",
            gate.service_clients.len()
        );
        Router::new()
            .route(
                "/authorization.v2.AuthorizationService/:method",
                post(decision_gate::decision),
            )
            .with_state(Arc::new(decision_gate::DecisionRouteState {
                proxy: state,
                gate,
            }))
    } else {
        Router::new()
    };

    // AuthZEN 1.0 facade — semantic translator, independently flagged from AUTHZ_PROXY.
    let authzen_facade = authzen::facade::enabled_from_env()
        .map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;
    let authzen_router = if authzen_facade {
        let url = match env::var("OPENTDF_PLATFORM_URL") {
            Ok(u) => u,
            Err(_) => {
                return Err("AUTHZEN_FACADE=on requires OPENTDF_PLATFORM_URL to be set".into());
            }
        };
        let state = authzen::facade::FacadeState::from_env(&url)
            .map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;
        info!("AuthZEN facade enabled, upstream={}", state.platform_url);
        authzen::facade::router(state)
    } else {
        Router::new()
    };

    // One APNs sender for the owner-KAS hint and the moderators' report alerts,
    // so they share its provider token (APNs limits how often it may change).
    let owner_kas_setup =
        owner_kas::settings_from_env().map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;
    let apns_settings = moderation_setup
        .as_ref()
        .and_then(|(s, _)| s.alerts.as_ref().map(|a| &a.apns))
        .or(owner_kas_setup.as_ref().and_then(|s| s.apns.as_ref()));
    let apns_pusher: Option<Arc<dyn owner_kas::apns::Pusher>> = match apns_settings {
        Some(a) => {
            let key_pem = std::fs::read_to_string(&a.key_path)
                .map_err(|e| format!("APNS_KEY_PATH unreadable: {e}"))?;
            Some(Arc::new(owner_kas::apns::ApnsPusher::new(
                owner_kas::apns::ApnsConfig {
                    key_pem,
                    key_id: a.key_id.clone(),
                    team_id: a.team_id.clone(),
                    topic: a.topic.clone(),
                },
            )?))
        }
        None => None,
    };

    // Moderation intake (arkavo-rs#77) — off unless MODERATION_INTAKE=on.
    let moderation_router = match moderation_setup {
        Some((s, dynamodb)) => {
            let store = moderation::store::DynamoReportStore::new(
                dynamodb.clone(),
                s.table.clone(),
                s.status_index.clone(),
            );
            let approvals_dynamodb = dynamodb.clone();
            let suspensions =
                moderation::store::DynamoSuspensionStore::new(dynamodb, s.table.clone());
            if s.suspension_readers.is_empty() {
                warn!("MODERATION_SUSPENSION_READER_IDS is empty: no service can read suspensions");
            }
            if takedowns.is_some() && s.takedown_readers.is_empty() {
                warn!("MODERATION_TAKEDOWN_READER_IDS is empty: no service can read takedowns");
            }
            info!(
                "Moderation intake enabled, table={}, issuer={}",
                s.table, s.issuer
            );
            let store: Arc<dyn moderation::store::ReportStore> = Arc::new(store);
            let alerts = match (&s.alerts, &apns_pusher) {
                (Some(a), Some(pusher)) => {
                    let alerts = Arc::new(moderation::alerts::Alerts::new(
                        store.clone(),
                        Arc::new(moderation::alerts::IdentityPhones::new(
                            a.client.clone(),
                            a.push_url.clone(),
                        )),
                        pusher.clone(),
                    ));
                    if !preflight {
                        tokio::spawn(alerts.clone().run());
                    }
                    info!(
                        "Moderation report alerts enabled, topic={}, phones from {}",
                        a.apns.topic, a.push_url
                    );
                    Some(alerts)
                }
                _ => {
                    info!("Moderation report alerts off (MODERATION_ALERTS)");
                    None
                }
            };
            let passkeys = moderation::passkey::PasskeyVerifier::new(
                &s.issuer,
                Box::new(moderation::passkey::IdentityStatus::new(&s.issuer)),
            )?;
            let audit: Arc<dyn moderation::approvals::AuditStore> =
                Arc::new(moderation::approvals::DynamoAuditStore::new(
                    approvals_dynamodb.clone(),
                    s.table.clone(),
                    s.status_index.clone(),
                ));
            if let Some(table) = s.accounts_table.clone().filter(|_| !preflight) {
                let accounts = moderation::erasure::AccountTable::new(approvals_dynamodb, table);
                tokio::spawn(moderation::erasure::run(audit.clone(), Arc::new(accounts)));
            }
            let approvals = match &s.approvals {
                Some(client) => {
                    info!("Moderation publishing approvals enabled, at {}", s.issuer);
                    Some(moderation::approvals::Approvals {
                        authority: Arc::new(moderation::approvals::IdentityAuthority::new(
                            client.clone(),
                            &s.issuer,
                        )),
                        audit,
                        turns: approval_turns.clone(),
                    })
                }
                None => {
                    info!("Moderation publishing approvals off (MODERATION_PUBLISHING_APPROVALS)");
                    None
                }
            };
            moderation::api::router(Arc::new(moderation::api::ModerationState {
                approvals,
                passkeys,
                recording_takedowns: s.recording_takedowns,
                kas_urls: s.kas_urls,
                store,
                suspensions: Arc::new(suspensions),
                suspension_readers: s.suspension_readers,
                suspension_reader_audience: s.suspension_reader_audience.clone(),
                takedown_readers: s.takedown_readers,
                verifier: moderation::auth::SessionVerifier {
                    issuer: s.issuer,
                    audience: s.audience,
                    platform_audience: s.suspension_reader_audience,
                    keys: authzen::cose_keys::CoseKeyCache::new(s.cose_keys_url),
                },
                limiter: Arc::new(moderation::api::RedisRateLimiter::new(
                    server_state.redis_client.clone(),
                )),
                notifier: nats_connection.clone(),
                retention_secs: s.retention_days * 86_400,
                hourly_limit: s.hourly_limit,
                daily_limit: s.daily_limit,
                subject_prefix: s.subject_prefix,
                takedowns: takedowns.clone(),
                alerts,
            }))
        }
        None => moderation::api::unconfigured_router(),
    };

    // Owner KAS relay (arkavo-rs#163) — off unless OWNER_KAS=on.
    let owner_kas_router = match owner_kas_setup {
        Some(s) => {
            let pusher = match &s.apns {
                Some(a) => {
                    info!("Owner KAS APNs alerts enabled, topic={}", a.topic);
                    apns_pusher
                }
                None => {
                    warn!("APNS_KEY_PATH is unset: owner-KAS requests queue without an alert");
                    None
                }
            };
            info!(
                "Owner KAS relay enabled, issuer={}, client={}",
                s.issuer, s.client.client_id
            );
            owner_kas::api::router(Arc::new(owner_kas::api::OwnerKasState {
                receivers: owner_kas::token::OwnerKasVerifier {
                    issuer: s.issuer.clone(),
                    keys: authzen::cose_keys::CoseKeyCache::new(s.cose_keys_url.clone()),
                },
                owners: modules::license::person_token::PersonTokenVerifier::new(
                    authzen::cose_keys::CoseKeyCache::new(s.cose_keys_url.clone()),
                    s.issuer.clone(),
                    s.platform_audience.clone(),
                ),
                directory: Arc::new(owner_kas::identity::IdentityDirectory::new(
                    owner_kas::identity::IdentityDirectoryConfig {
                        relay_url: s.relay_url.clone(),
                        push_url: s.push_url.clone(),
                        client: s.client.clone(),
                    },
                )),
                queue: Arc::new(owner_kas::store::RedisQueueStore::new(
                    server_state.redis_client.clone(),
                )),
                pusher,
            }))
        }
        None => owner_kas::api::unconfigured_router(),
    };

    // Media DRM router
    let media_router = Router::new()
        .route(
            "/media/v1/key-request",
            post(media_api::media_key_request)
                // Read only after the person token verifies (`VerifiedPerson`).
                .layer(axum::extract::DefaultBodyLimit::max(
                    media_api::MAX_KEY_REQUEST_BODY,
                )),
        )
        .route(
            "/media/v1/certificate",
            get(media_api::fairplay_certificate),
        )
        .route("/media/v1/envelope-key", get(media_api::envelope_key))
        .route("/media/v1/session/start", post(media_api::session_start))
        .route(
            "/media/v1/session/:session_id/heartbeat",
            post(media_api::session_heartbeat),
        )
        .route(
            "/media/v1/session/:session_id",
            delete(media_api::session_terminate),
        )
        .with_state(media_api_state);

    // C2PA signing router (optional - only if configured)
    #[cfg(feature = "c2pa_signing")]
    let c2pa_router = if let Some(c2pa_state) = c2pa_signing_state {
        Router::new()
            .route("/c2pa/v1/sign", post(c2pa_signing::sign_manifest))
            .route("/c2pa/v1/validate", post(c2pa_signing::validate_manifest))
            .with_state(c2pa_state)
    } else {
        Router::new() // Empty router if C2PA not configured
    };

    #[cfg(not(feature = "c2pa_signing"))]
    let c2pa_router = Router::new(); // Empty router if C2PA feature disabled

    // Create WebSocket state for /ws route
    let ws_state = Arc::new(WebSocketState {
        server_state: server_state.clone(),
        nats_connection: nats_connection.clone(),
        apple_app_site_association: apple_app_site_association.clone(),
        session_tokens: Arc::new(modules::license::config::person_verifier_from_env()),
    });

    // Combine all routers
    let app = Router::new()
        .route("/ws", get(ws_handler))
        .route(
            "/.well-known/apple-app-site-association",
            get(apple_app_site_association_handler),
        )
        .with_state(ws_state)
        .merge(opentdf_router)
        .merge(wellknown_router)
        .merge(connect_router)
        .merge(authz_router)
        .merge(authzen_router)
        .merge(moderation_router)
        .merge(owner_kas_router)
        .merge(media_router)
        .merge(c2pa_router)
        .layer(
            tower::ServiceBuilder::new().layer(axum::middleware::from_fn(log_request_middleware)),
        );

    // HTTP/3 (feature-gated). Bind the QUIC UDP socket up-front so a hard bind
    // error (e.g. UDP port conflict) is visible at startup, and only advertise
    // `Alt-Svc: h3` when H3 is actually listening — otherwise clients waste
    // round-trips chasing a dead endpoint. The H3 server serves the base `app`
    // (Alt-Svc is only meaningful to a TCP client). QUIC mandates TLS 1.3, so
    // H3 only runs when TLS is enabled; the cert/key are already validated by
    // the TCP path, so a successful UDP bind reliably implies a working listener.
    if preflight {
        info!("preflight: ok");
        return Ok(());
    }

    // Merkle Tree Certificates live a week or less: pick up a renewed pair
    // without a restart.
    if let Some(store) = &tls_mtc {
        store.spawn_reload();
    }

    if inherited.is_some() && !settings.tls_enabled {
        return Err("LISTEN_FDS needs TLS (TLS_CERT_PATH and TLS_KEY_PATH)".into());
    }
    let (inherited_tcp, inherited_udp) = match inherited {
        Some(i) => (Some(i.tcp), Some(i.udp)),
        None => (None, None),
    };
    #[cfg(not(feature = "http3"))]
    drop(inherited_udp);
    #[cfg(feature = "http3")]
    let (app, h3_listener) = {
        let h3_app_base = app.clone();
        if settings.tls_enabled {
            // Bind host for the QUIC listener (default: all interfaces). On a
            // multi-homed host QUIC must reply from the address clients dialed;
            // a wildcard (0.0.0.0) socket sources replies from the default-route
            // interface, so on a box with inbound on one WAN and default egress
            // on another the handshake reply carries the wrong source IP and the
            // client drops it. Set H3_BIND_HOST to the public-facing interface IP
            // (the address inbound :443 is DNAT'd to) so replies are sourced
            // correctly. TCP is unaffected (accepted sockets pin their source).
            let h3_host = env::var("H3_BIND_HOST").unwrap_or_else(|_| "0.0.0.0".to_string());
            // Parse as an IP first so IPv6 literals bind correctly: `format!("{}:{}")`
            // would turn a bare "::1" into the invalid "::1:443". Values that aren't
            // an IP literal (hostnames) fall back to (host, port) resolution.
            let h3_bind = match (inherited_udp, h3_host.parse::<std::net::IpAddr>()) {
                (Some(socket), _) => Ok(socket),
                (None, Ok(ip)) => {
                    std::net::UdpSocket::bind(std::net::SocketAddr::new(ip, settings.port))
                }
                (None, Err(_)) => std::net::UdpSocket::bind((h3_host.as_str(), settings.port)),
            };
            match h3_bind {
                Ok(socket) => {
                    let alt_svc = modules::h3::alt_svc_header_value(settings.port);
                    let app = app.layer(axum::middleware::map_response(
                        move |mut res: axum::response::Response| {
                            let alt_svc = alt_svc.clone();
                            async move {
                                res.headers_mut()
                                    .insert(axum::http::header::ALT_SVC, alt_svc);
                                res
                            }
                        },
                    ));
                    (app, Some((socket, h3_app_base)))
                }
                Err(e) => {
                    error!(
                        "HTTP/3 disabled: failed to bind UDP host={} port={} ({}); TCP unaffected, Alt-Svc not advertised",
                        h3_host, settings.port, e
                    );
                    (app, None)
                }
            }
        } else {
            warn!(
                "http3 feature is enabled but TLS is disabled; HTTP/3 (QUIC) requires TLS and will NOT start"
            );
            (app, None)
        }
    };

    // Start RTMP server if RTMP_PORT is configured
    if let Ok(rtmp_port_str) = env::var("RTMP_PORT") {
        let rtmp_port: u16 = rtmp_port_str.parse().unwrap_or(1935);
        // RTMP_BIND_HOST pins RTMP to one address (an IP literal); unset keeps all
        // addresses. A daemon must not run with RTMP silently off, so with the host
        // set a bad value or a failed bind stops startup.
        let rtmp_listener = match env::var("RTMP_BIND_HOST") {
            Ok(host) => {
                let ip: std::net::IpAddr = host
                    .parse()
                    .map_err(|_| format!("RTMP_BIND_HOST must be an IP address, got {:?}", host))?;
                let addr = std::net::SocketAddr::new(ip, rtmp_port);
                Some(
                    tokio::net::TcpListener::bind(addr)
                        .await
                        .map_err(|e| format!("RTMP: cannot bind {}: {}", addr, e))?,
                )
            }
            Err(_) => None,
        };
        let rtmp_redis_client = Arc::new(server_state.redis_client.clone());
        let rtmp_kas_key = kas_private_key_array;

        // Get NATS client for stream event broadcasting
        let rtmp_nats_client = nats_connection.get_client().await;
        let rtmp_base_url =
            env::var("RTMP_BASE_URL").unwrap_or_else(|_| format!("rtmp://localhost:{}", rtmp_port));

        // Create stream event broadcaster
        let event_broadcaster = Arc::new(modules::rtmp::StreamEventBroadcaster::new(
            rtmp_nats_client,
            settings.nats_subject.clone(),
            rtmp_base_url,
        ));

        tokio::spawn(async move {
            let rtmp_server = modules::rtmp::RtmpServer::with_broadcaster(
                rtmp_port,
                rtmp_redis_client,
                rtmp_kas_key,
                event_broadcaster,
            );
            let result = match rtmp_listener {
                Some(listener) => rtmp_server.serve(listener).await,
                None => rtmp_server.run().await,
            };
            if let Err(e) = result {
                error!("RTMP server error: {}", e);
            }
        });
        info!("NTDF-RTMP server started on port {}", rtmp_port);
    }

    // Set up unified server on single port
    let addr = format!("0.0.0.0:{}", settings.port);
    info!("Starting unified server (HTTP + WebSocket) on {}", addr);

    let stop_by = tokio::spawn(async {
        shutdown_signal().await;
        tokio::time::Instant::now() + DRAIN
    });

    // Serve with or without TLS
    if let Some(tls_acceptor) = tls_acceptor {
        // TLS enabled - manual accept loop with per-connection TLS handshake
        // This avoids axum-server's synchronous TLS accept which can deadlock
        // if any client stalls during handshake.
        info!("TLS enabled - using rustls (async accept)");

        // Spawn the HTTP/3 (QUIC) listener on the pre-bound UDP socket (same port
        // as TCP). Serves the base router (no Alt-Svc). Requires UDP ingress open.
        #[cfg(feature = "http3")]
        if let Some((h3_socket, h3_app)) = h3_listener {
            let h3_cert = settings.tls_cert_path.clone();
            let h3_key = settings.tls_key_path.clone();
            let h3_mtc = tls_mtc.clone();
            tokio::spawn(async move {
                if let Err(e) =
                    modules::h3::run_h3_server(h3_socket, h3_app, &h3_cert, &h3_key, h3_mtc).await
                {
                    error!("HTTP/3 server error: {}", e);
                }
            });
        }

        let listener = match inherited_tcp {
            Some(tcp) => tokio::net::TcpListener::from_std(tcp)?,
            None => tokio::net::TcpListener::bind(&addr).await?,
        };

        serve_tls_listener(listener, tls_acceptor, app, shutdown_signal(), DRAIN).await;
    } else {
        // TLS disabled - plain HTTP
        info!("TLS disabled - using plain HTTP");
        let listener = tokio::net::TcpListener::bind(&addr).await?;
        // Graceful shutdown on the signal, then at most DRAIN for open
        // connections, as on the TLS path.
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let server = axum::serve(listener, app.into_make_service()).with_graceful_shutdown(async {
            let _ = stop_rx.await;
        });
        let mut serving = tokio::spawn(async move { server.await });
        tokio::select! {
            r = &mut serving => return Ok(r??),
            _ = shutdown_signal() => {}
        }
        let _ = stop_tx.send(());
        match tokio::time::timeout(DRAIN, &mut serving).await {
            Ok(r) => r??,
            Err(_) => {
                warn!("Shutdown: drain time over; closing the remaining connections");
                serving.abort();
            }
        }
    }
    // An approval action goes on after its client has left: it has the same
    // time as the connections.
    if !approval_turns.settled(stop_by.await?).await {
        warn!("Shutdown: an approval action was cut short; its record stays pending");
    }

    Ok(())
}

/// Log targets of the AWS SDK, kept at WARN unless RUST_LOG names them.
const AWS_LOG_TARGETS: &[&str] = &[
    "aws_config",
    "aws_runtime",
    "aws_sdk_dynamodb",
    "aws_sdk_kms",
    "aws_sdk_sso",
    "aws_sdk_ssooidc",
    "aws_sdk_sts",
    "aws_smithy_runtime",
    "aws_smithy_runtime_api",
    "aws_credential_types",
];

/// How long arks lets open HTTP connections finish after SIGTERM. launchd's
/// ExitTimeOut for the daemon is longer (15 s).
const DRAIN: Duration = Duration::from_secs(10);

/// Resolves on SIGTERM or SIGINT.
async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        match signal(SignalKind::terminate()) {
            Ok(mut term) => {
                tokio::select! {
                    _ = term.recv() => {}
                    _ = tokio::signal::ctrl_c() => {}
                }
            }
            Err(e) => {
                error!("cannot listen for SIGTERM ({e}); only SIGINT drains");
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    let _ = tokio::signal::ctrl_c().await;
}

/// Accepts TLS connections and serves each on its own task until `shutdown`
/// resolves; then stops accepting, asks open HTTP connections to finish (HTTP/1.1
/// closes after the current response, HTTP/2 sends GOAWAY) and waits up to
/// `DRAIN` for them. WebSocket upgrades are not waited for.
async fn serve_tls_listener(
    listener: tokio::net::TcpListener,
    tls_acceptor: TlsAcceptor,
    app: axum::Router,
    shutdown: impl std::future::Future<Output = ()>,
    drain: Duration,
) {
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    // Each connection task holds a sender; recv() returns None once all are gone.
    let (open_tx, mut open_rx) = tokio::sync::mpsc::channel::<()>(1);
    tokio::pin!(shutdown);
    loop {
        let (tcp_stream, _) = tokio::select! {
            accepted = listener.accept() => match accepted {
                Ok(conn) => conn,
                Err(e) => {
                    error!("TCP accept error: {}", e);
                    continue;
                }
            },
            _ = &mut shutdown => break,
        };
        let tls_acceptor = tls_acceptor.clone();
        let app = app.clone();
        let stop = stop_rx.clone();
        let open = open_tx.clone();
        tokio::spawn(async move {
            serve_tls_connection(tls_acceptor, tcp_stream, app, stop).await;
            drop(open);
        });
    }
    drop(listener);
    drop(open_tx);
    let _ = stop_tx.send(true);
    info!("Shutting down: no new connections; draining open ones for up to {drain:?}");
    match tokio::time::timeout(drain, open_rx.recv()).await {
        Ok(_) => info!("Shutdown: all connections closed"),
        Err(_) => warn!("Shutdown: drain time over; closing the remaining connections"),
    }
}

/// Handshakes one accepted TCP connection and serves HTTP/1.1 or HTTP/2 on it
/// (ALPN from `rustls_server_config`), including the `/ws` upgrade. The peer's
/// address is neither logged nor given to a handler.
async fn serve_tls_connection(
    tls_acceptor: TlsAcceptor,
    tcp_stream: tokio::net::TcpStream,
    app: axum::Router,
    mut stop: tokio::sync::watch::Receiver<bool>,
) {
    // TLS handshake with 10-second timeout - never blocks the accept loop
    let tls_stream = match tokio::time::timeout(
        Duration::from_secs(10),
        tls_acceptor.accept(tcp_stream),
    )
    .await
    {
        Ok(Ok(stream)) => stream,
        Ok(Err(e)) => {
            error!("TLS handshake failed: {}", e);
            return;
        }
        Err(_) => {
            warn!("TLS handshake timeout");
            return;
        }
    };

    let io = hyper_util::rt::TokioIo::new(tls_stream);

    let hyper_service =
        hyper::service::service_fn(move |request: hyper::Request<hyper::body::Incoming>| {
            let tower_service = app.clone();
            async move { tower_service.oneshot(request).await }
        });

    let builder = {
        let mut b =
            hyper_util::server::conn::auto::Builder::new(hyper_util::rt::TokioExecutor::new());
        b.http2().max_header_list_size(MAX_HEADER_LIST_BYTES);
        b
    };
    let conn = builder.serve_connection_with_upgrades(io, hyper_service);
    tokio::pin!(conn);
    // The stop may have been sent while the TLS handshake ran.
    if *stop.borrow() {
        conn.as_mut().graceful_shutdown();
    }
    let result = loop {
        tokio::select! {
            r = conn.as_mut() => break r,
            changed = stop.changed(), if !*stop.borrow() => {
                if changed.is_err() || *stop.borrow() {
                    conn.as_mut().graceful_shutdown();
                }
            }
        }
    };
    if let Err(e) = result {
        let err_str = e.to_string();
        if !err_str.contains("reset")
            && !err_str.contains("closed")
            && !err_str.contains("shutting down")
        {
            error!("HTTP connection error: {}", e);
        }
    }
}

fn load_tls_config(
    cert_path: &str,
    key_path: &str,
    allow_tls12: bool,
    mtc: Option<Arc<modules::tls_mtc::MtcStore>>,
) -> Result<TlsAcceptor, Box<dyn std::error::Error>> {
    let config = load_rustls_config(cert_path, key_path, allow_tls12, mtc)?;
    let acceptor = TlsAcceptor::from(std::sync::Arc::new(config));
    Ok(acceptor)
}

fn load_rustls_config(
    cert_path: &str,
    key_path: &str,
    allow_tls12: bool,
    mtc: Option<Arc<modules::tls_mtc::MtcStore>>,
) -> Result<rustls::ServerConfig, Box<dyn std::error::Error>> {
    info!("Loading TLS configuration...");
    info!("Certificate path: {}", cert_path);
    info!("Key path: {}", key_path);

    // Load certificates
    let cert_chain: Vec<rustls::pki_types::CertificateDer<'static>> =
        rustls::pki_types::CertificateDer::pem_file_iter(cert_path)?
            .collect::<Result<Vec<_>, _>>()?;

    info!(
        "Certificate chain loaded: {} certificates",
        cert_chain.len()
    );

    // Load private key
    let private_key = rustls::pki_types::PrivateKeyDer::Pkcs8(
        rustls::pki_types::PrivatePkcs8KeyDer::from_pem_file(key_path)?,
    );
    info!("Private key loaded successfully");

    let config = modules::tls_profile::server_config(
        cert_chain,
        private_key,
        allow_tls12,
        mtc.map(|m| m as _),
    )?;
    if allow_tls12 {
        warn!("TLS_ALLOW_TLS12=true: the listener accepts TLS 1.2 as well as TLS 1.3");
    } else {
        info!("TLS configuration created successfully (TLS 1.3 only)");
    }
    Ok(config)
}

/// The listener's TLS: TLS 1.3 only (`Profile::Preferred`, PQ-first), unless
/// `allow_tls12` (the `TLS_ALLOW_TLS12` rollback) also admits TLS 1.2
/// (`Profile::Fips1403`). See docs/tls.md. No Merkle Tree Certificate: the
/// listener itself is built by `load_rustls_config`.
#[cfg(test)]
fn rustls_server_config(
    cert_chain: Vec<rustls::pki_types::CertificateDer<'static>>,
    private_key: rustls::pki_types::PrivateKeyDer<'static>,
    allow_tls12: bool,
) -> Result<ServerConfig, Box<dyn std::error::Error>> {
    modules::tls_profile::server_config(cert_chain, private_key, allow_tls12, None)
}

// Old handle_websocket and handle_connection functions removed - replaced by handle_websocket_axum

async fn handle_binary_message(
    connection_state: &Arc<ConnectionState>,
    server_state: &Arc<ServerState>,
    data: Vec<u8>,
    nats_connection: Arc<NatsConnection>,
) -> Option<Message> {
    if data.is_empty() {
        println!("Invalid message format");
        return None;
    }
    let message_type = MessageType::from_u8(data[0]);
    let payload = &data[1..data.len()];

    match message_type {
        Some(MessageType::PublicKey) => handle_public_key(connection_state, payload).await, // incoming
        Some(MessageType::KasPublicKey) => handle_kas_public_key(payload).await, // outgoing
        Some(MessageType::Rewrap) => {
            handle_rewrap(connection_state, payload, &server_state.settings).await
        } // incoming
        Some(MessageType::RewrappedKey) => None,                                 // outgoing
        Some(MessageType::Nats) => {
            handle_nats_publish(
                connection_state,
                payload,
                &server_state.settings,
                nats_connection,
            )
            .await
        } // internal
        Some(MessageType::Event) => handle_event(server_state, payload, nats_connection).await, // embedded
        Some(MessageType::Cbor) => {
            handle_cbor_message(connection_state, server_state, payload).await
        }
        Some(MessageType::Error) => {
            // Error messages are sent from server to client, not received
            error!("Received unexpected Error message type from client");
            None
        }
        None => {
            // Unknown message type
            None
        }
    }
}

async fn handle_nats_publish(
    _: &Arc<ConnectionState>,
    payload: &[u8],
    settings: &ServerSettings,
    nats_connection: Arc<NatsConnection>,
) -> Option<Message> {
    match NATSMessage::new(payload) {
        Ok(nanotdf_msg) => {
            // Check if NATS client is available before attempting to send
            if let Some(nats_client) = nats_connection.get_client().await {
                if let Err(e) = nanotdf_msg
                    .send_to_nats(&nats_client, settings.nats_subject.clone())
                    .await
                {
                    error!("Failed to send NanoTDF message to NATS: {}", e);
                } else {
                    info!("NanoTDF message sent to NATS successfully");
                }
            } else {
                error!("NATS client not available - message not sent");
            }
        }
        Err(e) => {
            error!("Failed to create NanoTDFMessage: {}", e);
        }
    }
    None
}

async fn handle_rewrap(
    connection_state: &Arc<ConnectionState>,
    payload: &[u8],
    settings: &ServerSettings,
) -> Option<Message> {
    // Validate payload size before processing
    if payload.len() > MAX_NANOTDF_SIZE {
        error!(
            "Rewrap request exceeds maximum size: {} bytes (max: {} bytes)",
            payload.len(),
            MAX_NANOTDF_SIZE
        );
        return Some(
            ErrorResponse::invalid_format(format!(
                "Rewrap request exceeds maximum size: {} bytes (max: {} bytes)",
                payload.len(),
                MAX_NANOTDF_SIZE
            ))
            .to_message(),
        );
    }

    // timing
    let start_time = Instant::now();
    // session shared secret
    let session_shared_secret = {
        let shared_secret = connection_state.shared_secret_lock.read().unwrap();
        shared_secret.clone()
    };
    if session_shared_secret.is_none() {
        error!("Rewrap attempted before key agreement - no session secret");
        return Some(
            ErrorResponse::invalid_format("Session not established - perform key agreement first")
                .to_message(),
        );
    }
    let session_shared_secret = session_shared_secret.unwrap();
    // Parse NanoTDF header
    let mut parser = BinaryParser::new(payload);
    let header = match BinaryParser::parse_header(&mut parser) {
        Ok(header) => header,
        Err(e) => {
            error!("Failed to parse NanoTDF header: {:?}", e);
            return Some(
                ErrorResponse::invalid_format(format!("Invalid NanoTDF header: {}", e))
                    .to_message(),
            );
        }
    };
    // timing
    let parse_time = start_time.elapsed();
    log_timing(settings, "Time to parse header", parse_time);
    // TDF ephemeral key
    let tdf_ephemeral_key_bytes = header.get_ephemeral_key();
    if tdf_ephemeral_key_bytes.len() != 33 {
        error!(
            "Invalid NanoTDF ephemeral key length: {} (expected 33)",
            tdf_ephemeral_key_bytes.len()
        );
        return Some(
            ErrorResponse::invalid_format(format!(
                "Invalid ephemeral key size: {} bytes",
                tdf_ephemeral_key_bytes.len()
            ))
            .to_message(),
        );
    }
    // TDF contract
    let policy = header.get_policy();
    // println!("policy: {:?}", policy);
    let locator: Option<ResourceLocator>;
    let policy_body: Option<&[u8]> = None;
    let mut metadata: Option<Metadata> = None;

    match policy.policy_type {
        PolicyType::Remote => {
            info!("Processing remote policy");
            locator = policy.get_locator().clone();

            // Fetch remote policy if HTTP/HTTPS URL
            if let Some(ref loc) = locator
                && (loc.protocol_enum == ProtocolEnum::Http
                    || loc.protocol_enum == ProtocolEnum::Https)
            {
                info!("Remote policy locator received");
                // TODO: Implement actual HTTP fetch of remote policy
                // For now, return error indicating feature not complete
                error!("Remote policy fetching not yet implemented");
                return Some(
                    ErrorResponse::invalid_format(
                        "Remote policy fetching via HTTP/HTTPS not yet implemented",
                    )
                    .to_message(),
                );

                // Future implementation:
                // match reqwest::get(&loc.body).await {
                //     Ok(response) => {
                //         match response.bytes().await {
                //             Ok(bytes) => {
                //                 metadata = match root_as_metadata(&bytes) {
                //                     Ok(meta) => Some(meta),
                //                     Err(e) => {
                //                         error!("Failed to parse remote policy metadata: {}", e);
                //                         return Some(
                //                             ErrorResponse::invalid_format(format!(
                //                                 "Invalid remote policy metadata: {}",
                //                                 e
                //                             ))
                //                             .to_message(),
                //                         );
                //                     }
                //                 };
                //             }
                //             Err(e) => {
                //                 error!("Failed to read remote policy response: {}", e);
                //                 return Some(
                //                     ErrorResponse::invalid_format(format!(
                //                         "Failed to fetch remote policy: {}",
                //                         e
                //                     ))
                //                     .to_message(),
                //                 );
                //             }
                //         }
                //     }
                //     Err(e) => {
                //         error!("Failed to fetch remote policy: {}", e);
                //         return Some(
                //             ErrorResponse::invalid_format(format!(
                //                 "Failed to fetch remote policy: {}",
                //                 e
                //             ))
                //             .to_message(),
                //         );
                //     }
                // }
            }
        }
        PolicyType::Embedded => {
            info!("Processing embedded policy");
            if let Some(body) = &policy.body {
                info!("Metadata buffer size: {}", body.len());
                metadata = match root_as_metadata(body) {
                    Ok(metadata) => Some(metadata),
                    Err(e) => {
                        error!("Failed to parse embedded policy metadata: {}", e);
                        return Some(
                            ErrorResponse::invalid_format(format!(
                                "Invalid embedded policy metadata: {}",
                                e
                            ))
                            .to_message(),
                        );
                    }
                };

                // For embedded policies with rating metadata, infer content rating contract
                // TODO: Add contract_id field to metadata schema or use policy binding
                // to explicitly specify which contract to use
                if let Some(ref meta) = metadata {
                    if meta.rating().is_some() {
                        locator = Some(ResourceLocator {
                            protocol_enum: ProtocolEnum::SharedResource,
                            body: "5HKLo6CKbt1Z5dU4wZ3MiufeZzjM6JGwKUWUQ6a91fmuA6RB".to_string(),
                        });
                        info!("Inferred content rating contract from metadata");
                    } else {
                        // Metadata present but no rating - no contract enforcement
                        locator = None;
                        info!("No rating in metadata - skipping contract enforcement");
                    }
                } else {
                    locator = None;
                }
            } else {
                locator = None;
            }
        }
    }

    // Verify policy binding if present
    // Policy binding ensures integrity of the policy by cryptographically binding it
    // to either an ECDSA signature or GMAC tag
    if let Some(binding_bytes) = policy.get_binding() {
        info!("Policy binding present ({} bytes)", binding_bytes.len());

        let ecc_mode = header.get_ecc_mode();

        // Validate binding format based on binding type
        if ecc_mode.use_ecdsa_binding {
            // ECDSA binding - validate signature format
            let expected_size = match ecc_mode.ephemeral_ecc_params_enum {
                nanotdf::ECDSAParams::Secp256r1 | nanotdf::ECDSAParams::Secp256k1 => 64,
                nanotdf::ECDSAParams::Secp384r1 => 96,
                nanotdf::ECDSAParams::Secp521r1 => 132,
            };

            if binding_bytes.len() != expected_size {
                error!(
                    "Invalid ECDSA binding size: {} bytes (expected {} for {:?})",
                    binding_bytes.len(),
                    expected_size,
                    ecc_mode.ephemeral_ecc_params_enum
                );
                return Some(
                    ErrorResponse::invalid_format(format!(
                        "Invalid policy binding signature size: {} bytes (expected {})",
                        binding_bytes.len(),
                        expected_size
                    ))
                    .to_message(),
                );
            }

            info!(
                "ECDSA policy binding format validated ({:?})",
                ecc_mode.ephemeral_ecc_params_enum
            );

            // For full ECDSA verification, we need the public key from the policy authority
            // This would typically be:
            // 1. Embedded in the policy metadata as a JWK or raw bytes
            // 2. Retrieved from a trusted authority/certificate
            // 3. Derived from a known policy signing key
            //
            // Without the public key, we can only validate format
            nanotdf::warn!(
                "ECDSA policy binding signature format valid, but cryptographic verification \
                 requires policy authority public key (not implemented)"
            );
        } else {
            // GMAC binding - validate tag size
            if binding_bytes.len() != 16 {
                error!(
                    "Invalid GMAC binding size: {} bytes (expected 16)",
                    binding_bytes.len()
                );
                return Some(
                    ErrorResponse::invalid_format(format!(
                        "Invalid policy binding GMAC tag size: {} bytes (expected 16)",
                        binding_bytes.len()
                    ))
                    .to_message(),
                );
            }

            info!("GMAC policy binding format validated");

            // GMAC verification requires the symmetric key derived during rewrap
            // The GMAC tag is computed over the policy bytes using the payload key
            // We'll verify this later in the rewrap process after deriving the key
            nanotdf::warn!(
                "GMAC policy binding tag format valid, but cryptographic verification \
                 requires payload key (deferred to rewrap)"
            );
        }
    } else {
        info!("No policy binding present");
    }

    if let Some(locator) = &locator
        && locator.protocol_enum == ProtocolEnum::SharedResource
    {
        info!("Evaluating contract: {}", locator.body.clone());
        if !locator.body.is_empty() {
            // geo_fence_contract
            if locator
                .body
                .contains("5H6sLwXKBv3cdm5VVRxrvA8p5cux2Rrni5CQ4GRyYKo4b9B4")
            {
                info!("Processing geofence contract");
                let _contract = geo_fence_contract::GeoFenceContract::new();

                // Parse geofence bounds from policy body
                // Expected format: 6 f64 values (48 bytes total)
                // min_lat, max_lat, min_lon, max_lon, min_alt, max_alt
                let _geofence = if let Some(body) = policy_body {
                    if body.len() >= 48 {
                        // Parse 6 f64 values from little-endian bytes
                        let mut values = [0f64; 6];
                        for (i, value) in values.iter_mut().enumerate() {
                            let start = i * 8;
                            let bytes = &body[start..start + 8];
                            *value = f64::from_le_bytes(bytes.try_into().unwrap_or([0u8; 8]));
                        }
                        Geofence3D {
                            min_latitude: values[0],
                            max_latitude: values[1],
                            min_longitude: values[2],
                            max_longitude: values[3],
                            min_altitude: values[4],
                            max_altitude: values[5],
                        }
                    } else {
                        error!(
                            "Policy body too small for geofence data: {} bytes (expected 48)",
                            body.len()
                        );
                        return Some(
                            ErrorResponse::invalid_format(
                                "Geofence policy body must contain 48 bytes (6 f64 values)",
                            )
                            .to_message(),
                        );
                    }
                } else {
                    error!("Geofence policy missing body data");
                    return Some(
                        ErrorResponse::invalid_format("Geofence policy requires body data")
                            .to_message(),
                    );
                };

                // No connection carries a location.
                error!("Geofence validation is not implemented: no location to check");
                return Some(
                    ErrorResponse::invalid_format("Geofence validation is not supported")
                        .to_message(),
                );
            }
            // content_rating
            else if locator
                .body
                .contains("5HKLo6CKbt1Z5dU4wZ3MiufeZzjM6JGwKUWUQ6a91fmuA6RB")
            {
                println!("contract content rating");
                let contract = ContentRating::new();
                // Parse the content rating data from the policy body
                // get entitlements
                // No connection carries a verified age.
                let age_level = AgeLevel::Kids;
                if metadata.is_none() {
                    println!("metadata is null");
                    return None;
                }
                let rating_data = metadata.unwrap().rating()?;
                let rating = Rating {
                    violent: convert_rating_level(rating_data.violent()),
                    sexual: convert_rating_level(rating_data.sexual()),
                    profane: convert_rating_level(rating_data.profane()),
                    substance: convert_rating_level(rating_data.substance()),
                    hate: convert_rating_level(rating_data.hate()),
                    harm: convert_rating_level(rating_data.harm()),
                    mature: convert_rating_level(rating_data.mature()),
                    bully: convert_rating_level(rating_data.bully()),
                };
                // Format age level before check_content consumes it
                let age_level_str = format!("{:?}", age_level);
                if !contract.check_content(age_level, rating) {
                    error!(
                        "Content rating policy denied access for age level: {}",
                        age_level_str
                    );
                    return Some(
                        ErrorResponse::policy_denied(format!(
                            "Content not suitable for age level: {}",
                            age_level_str
                        ))
                        .to_message(),
                    );
                }
            }
            // simple_abac
            else if locator
                .body
                .contains("5Cqk3ERPToSMuY8UoKJtcmo4fs1iVyQpq6ndzWzpzWezAF1W")
            {
                // It decides on a claim no connection carries.
                error!("ABAC policy denied access: no claim to check");
                log_timing(settings, "Time to deny (ABAC)", start_time.elapsed());
                return Some(
                    ErrorResponse::policy_denied(
                        "Access denied by attribute-based access control policy",
                    )
                    .to_message(),
                );
            }
        }
    }
    // Deserialize the public key sent by the client
    let tdf_ephemeral_public_key = match PublicKey::from_sec1_bytes(tdf_ephemeral_key_bytes) {
        Ok(key) => key,
        Err(e) => {
            info!("Error deserializing TDF ephemeral public key: {:?}", e);
            return None;
        }
    };
    // KAS key
    let kas_private_key_bytes = get_kas_private_key_bytes().unwrap();
    let kas_private_key_array: [u8; 32] = match kas_private_key_bytes.try_into() {
        Ok(key) => key,
        Err(_) => return None,
    };
    let kas_private_key = SecretKey::from_bytes(&kas_private_key_array.into())
        .map_err(|_| "Invalid private key")
        .ok()?;

    // Perform custom ECDH
    let ecdh_start = Instant::now();
    let dek_shared_secret_bytes = match custom_ecdh(&kas_private_key, &tdf_ephemeral_public_key) {
        Ok(secret) => secret,
        Err(e) => {
            info!("Error performing ECDH: {:?}", e);
            return None;
        }
    };
    let ecdh_time = ecdh_start.elapsed();
    log_timing(settings, "Time for ECDH operation", ecdh_time);

    // Determine HKDF salt based on NanoTDF version
    let dek_salt = if let Some(version) = detect_nanotdf_version(payload) {
        compute_nanotdf_salt(version)
    } else {
        // Fallback to v12 for backward compatibility
        compute_nanotdf_salt(NanoTdfVersion::V12)
    };
    // Session salt is always v1.2 (matches Go reference KAS and all SDK clients)
    let session_salt = compute_nanotdf_salt(NanoTdfVersion::V12);

    // Use NanoTDF-compatible HKDF: empty info parameter per spec section 4
    let info = b"";

    let encryption_start = Instant::now();
    let (nonce_vec, wrapped_dek) = match rewrap_dek(
        &dek_shared_secret_bytes,
        &session_shared_secret,
        &dek_salt,
        &session_salt,
        info,
    ) {
        Ok(result) => result,
        Err(e) => {
            error!("Rewrap DEK failed: {}", e);
            return Some(
                ErrorResponse::crypto_error(format!("Failed to rewrap key: {}", e)).to_message(),
            );
        }
    };
    let encryption_time = encryption_start.elapsed();
    log_timing(settings, "Time for AES-GCM encryption", encryption_time);

    // binary response
    let mut response_data = Vec::new();
    response_data.push(MessageType::RewrappedKey as u8);
    response_data.extend_from_slice(tdf_ephemeral_key_bytes);
    response_data.extend_from_slice(&nonce_vec);
    response_data.extend_from_slice(&wrapped_dek);

    let total_time = start_time.elapsed();
    log_timing(settings, "Total time for handle_rewrap", total_time);

    Some(Message::Binary(response_data))
}

/// Handle CBOR-encoded messages (0x08 type prefix).
///
/// Supports chain-validated rewrap and other CBOR message types.
async fn handle_cbor_message(
    connection_state: &Arc<ConnectionState>,
    server_state: &Arc<ServerState>,
    payload: &[u8],
) -> Option<Message> {
    use cbor_protocol::CborRequest;

    // Decode CBOR request
    let request = match CborRequest::decode(payload) {
        Ok(req) => req,
        Err(e) => {
            error!("Failed to decode CBOR message: {}", e);
            return Some(cbor_error_response(
                "invalid_format",
                &format!("Failed to decode CBOR: {}", e),
            ));
        }
    };

    info!(
        "Received CBOR message: {:?}",
        std::mem::discriminant(&request)
    );

    match request {
        CborRequest::ChainRewrap { header, chain } => {
            handle_chain_rewrap(connection_state, server_state, &header, chain).await
        }
        CborRequest::KeyExchange { public_key } => {
            handle_cbor_key_exchange(connection_state, &public_key).await
        }
        CborRequest::MediaKeyRequest { .. } => {
            // Media key requests should go through HTTP API for now
            Some(cbor_error_response(
                "not_implemented",
                "Media key requests should use HTTP API /media/v1/key-request",
            ))
        }
        CborRequest::UserEvent { .. }
        | CborRequest::CacheEvent { .. }
        | CborRequest::RouteEvent { .. } => {
            // Events can be handled through the existing FlatBuffer path
            // or we can implement CBOR event handling later
            Some(cbor_error_response(
                "not_implemented",
                "Event types not yet implemented in CBOR protocol",
            ))
        }
    }
}

/// Handle chain-validated rewrap via CBOR.
async fn handle_chain_rewrap(
    connection_state: &Arc<ConnectionState>,
    server_state: &Arc<ServerState>,
    header: &[u8],
    chain: cbor_protocol::ChainValidation,
) -> Option<Message> {
    use cbor_protocol::{CBOR_MESSAGE_TYPE, CborResponse};
    use nanotdf::chain::{ChainValidationRequest, ValidationError};

    let start_time = Instant::now();

    // 1. Validate session is established
    let session_shared_secret = {
        let shared_secret = connection_state.shared_secret_lock.read().unwrap();
        shared_secret.clone()
    };
    let session_shared_secret = match session_shared_secret {
        Some(secret) => secret,
        None => {
            error!("Chain rewrap attempted before key agreement");
            return Some(cbor_error_response(
                "invalid_request",
                "Session not established - perform key agreement first",
            ));
        }
    };

    // 2. Perform chain validation
    let chain_validator = match server_state.chain_validator.as_ref() {
        Some(v) => v,
        None => {
            error!("Chain validation not configured");
            return Some(cbor_error_response(
                "internal_error",
                "Chain validation not configured on server",
            ));
        }
    };

    // Parse session_id from bytes to hex string for validation request
    if chain.session_id.len() != 32 {
        error!(
            "Invalid chain session_id length: {} (expected 32)",
            chain.session_id.len()
        );
        return Some(cbor_error_response(
            "invalid_request",
            "chain.session_id must be 32 bytes",
        ));
    }

    // DPoP Header Binding: Verify client-provided header_hash matches server computation
    let server_header_hash: [u8; 32] = {
        use sha2::{Digest, Sha256};
        Sha256::digest(header).into()
    };

    // Verify header_hash is correct length
    if chain.header_hash.len() != 32 {
        error!(
            "Invalid header_hash length: {} (expected 32)",
            chain.header_hash.len()
        );
        return Some(cbor_error_response(
            "invalid_request",
            "header_hash must be exactly 32 bytes",
        ));
    }
    let client_header_hash: [u8; 32] = chain.header_hash.clone().try_into().unwrap();

    // Critical security check: client's header_hash must match server-computed hash
    // This binds the signature to the actual header content (DPoP-style binding)
    if client_header_hash != server_header_hash {
        error!(
            "Header hash mismatch: client={} server={}",
            hex::encode(client_header_hash),
            hex::encode(server_header_hash)
        );
        return Some(cbor_error_response(
            "authentication_failed",
            "header_hash does not match actual header content",
        ));
    }

    // Build validation request with verified header_hash
    let validation_request = ChainValidationRequest {
        session_id: hex::encode(&chain.session_id),
        header_hash: server_header_hash, // Use server-computed (verified) hash
        resource_id: hex::encode(server_header_hash), // Keep for logging
        signature: chain.signature.clone(),
        algorithm: chain.algorithm.clone(),
        nonce: chain.nonce,
    };

    match chain_validator.validate(&validation_request).await {
        Ok(validated) => {
            info!(
                "Chain validation passed for session {}, scope {}",
                hex::encode(validated.grant.session_id),
                hex::encode(validated.grant.scope_id)
            );
        }
        Err(e) => {
            nanotdf::warn!("Chain validation failed: {:?}", e);
            let (code, message) = match e {
                ValidationError::SessionNotFound { session_id } => (
                    "policy_denied",
                    format!("Session not found: {}", session_id),
                ),
                ValidationError::SessionExpired {
                    expired_at,
                    current,
                } => (
                    "policy_denied",
                    format!(
                        "Session expired at block {} (current: {})",
                        expired_at, current
                    ),
                ),
                ValidationError::SessionRevoked => {
                    ("policy_denied", "Session has been revoked".to_string())
                }
                ValidationError::SignatureInvalid { reason } => (
                    "authentication_failed",
                    format!("Invalid signature: {}", reason),
                ),
                ValidationError::NonceReplay => (
                    "authentication_failed",
                    "Nonce already used (replay attack detected)".to_string(),
                ),
                ValidationError::ScopeMismatch { resource_id } => (
                    "policy_denied",
                    format!("Resource {} not in session scope", resource_id),
                ),
                ValidationError::HeaderHashMismatch { client, server } => (
                    "authentication_failed",
                    format!("Header hash mismatch: client={}, server={}", client, server),
                ),
                ValidationError::Chain(chain_err) => (
                    "internal_error",
                    format!("Chain query failed: {}", chain_err),
                ),
                ValidationError::Crypto(err) => {
                    ("internal_error", format!("Crypto error: {}", err))
                }
            };
            return Some(cbor_error_response(code, &message));
        }
    }

    // 3. Parse NanoTDF header and perform rewrap
    let mut parser = BinaryParser::new(header);
    let parsed_header = match parser.parse_header() {
        Ok(h) => h,
        Err(e) => {
            error!("Failed to parse NanoTDF header: {:?}", e);
            return Some(cbor_error_response(
                "invalid_format",
                &format!("Invalid NanoTDF header: {}", e),
            ));
        }
    };

    let tdf_ephemeral_key_bytes = parsed_header.get_ephemeral_key();
    if tdf_ephemeral_key_bytes.len() != 33 {
        error!(
            "Invalid ephemeral key size: {} (expected 33)",
            tdf_ephemeral_key_bytes.len()
        );
        return Some(cbor_error_response(
            "invalid_format",
            &format!(
                "Invalid ephemeral key size: {} bytes",
                tdf_ephemeral_key_bytes.len()
            ),
        ));
    }

    let tdf_ephemeral_public_key = match PublicKey::from_sec1_bytes(tdf_ephemeral_key_bytes) {
        Ok(key) => key,
        Err(e) => {
            error!("Failed to parse TDF ephemeral key: {:?}", e);
            return Some(cbor_error_response(
                "invalid_format",
                "Invalid TDF ephemeral public key",
            ));
        }
    };

    // 4. Perform ECDH and rewrap
    let kas_private_key_bytes = match get_kas_private_key_bytes() {
        Some(bytes) => bytes,
        None => {
            error!("KAS private key not available");
            return Some(cbor_error_response(
                "internal_error",
                "KAS private key not configured",
            ));
        }
    };

    let kas_private_key_array: [u8; 32] = match kas_private_key_bytes.try_into() {
        Ok(arr) => arr,
        Err(_) => {
            error!("Invalid KAS private key size");
            return Some(cbor_error_response(
                "internal_error",
                "Invalid KAS private key",
            ));
        }
    };

    let kas_private_key = match SecretKey::from_bytes(&kas_private_key_array.into()) {
        Ok(key) => key,
        Err(_) => {
            error!("Failed to create KAS secret key");
            return Some(cbor_error_response(
                "internal_error",
                "Invalid KAS private key",
            ));
        }
    };

    let dek_shared_secret_bytes = match custom_ecdh(&kas_private_key, &tdf_ephemeral_public_key) {
        Ok(secret) => secret,
        Err(e) => {
            error!("ECDH failed: {:?}", e);
            return Some(cbor_error_response(
                "internal_error",
                &format!("Key agreement failed: {}", e),
            ));
        }
    };

    // Determine HKDF salt based on NanoTDF version
    let dek_salt = if let Some(version) = detect_nanotdf_version(header) {
        compute_nanotdf_salt(version)
    } else {
        compute_nanotdf_salt(NanoTdfVersion::V12)
    };
    // Session salt is always v1.2 (matches Go reference KAS and all SDK clients)
    let session_salt = compute_nanotdf_salt(NanoTdfVersion::V12);

    let (nonce_vec, wrapped_dek) = match rewrap_dek(
        &dek_shared_secret_bytes,
        &session_shared_secret,
        &dek_salt,
        &session_salt,
        b"", // Empty info per NanoTDF spec
    ) {
        Ok(result) => result,
        Err(e) => {
            error!("Failed to rewrap DEK: {}", e);
            return Some(cbor_error_response(
                "internal_error",
                &format!("Failed to rewrap key: {}", e),
            ));
        }
    };

    let total_time = start_time.elapsed();
    info!(
        "Chain rewrap completed in {:?} for session {}",
        total_time,
        hex::encode(&chain.session_id)
    );

    // 5. Build CBOR response
    let response = CborResponse::RewrappedKey {
        ephemeral_key: tdf_ephemeral_key_bytes.to_vec(),
        nonce: nonce_vec.clone(),
        wrapped_dek: wrapped_dek.clone(),
    };

    match response.encode() {
        Ok(cbor_bytes) => {
            let mut response_data = Vec::with_capacity(1 + cbor_bytes.len());
            response_data.push(CBOR_MESSAGE_TYPE);
            response_data.extend_from_slice(&cbor_bytes);
            Some(Message::Binary(response_data))
        }
        Err(e) => {
            error!("Failed to encode CBOR response: {}", e);
            Some(cbor_error_response(
                "internal_error",
                "Failed to encode response",
            ))
        }
    }
}

/// Handle CBOR key exchange request.
async fn handle_cbor_key_exchange(
    connection_state: &Arc<ConnectionState>,
    public_key: &[u8],
) -> Option<Message> {
    use cbor_protocol::{CBOR_MESSAGE_TYPE, CborResponse};

    // Check if session already established
    {
        let shared_secret_lock = connection_state.shared_secret_lock.read();
        let shared_secret = shared_secret_lock.unwrap();
        if shared_secret.is_some() {
            return None; // Already established
        }
    }

    if public_key.len() != 33 && public_key.len() != 65 {
        error!("Invalid client public key size: {} bytes", public_key.len());
        return Some(cbor_error_response(
            "invalid_format",
            &format!(
                "Invalid public key size: {} bytes (expected 33 or 65 for P-256)",
                public_key.len()
            ),
        ));
    }

    let client_public_key = match PublicKey::from_sec1_bytes(public_key) {
        Ok(key) => key,
        Err(e) => {
            error!("Failed to deserialize client public key: {:?}", e);
            return Some(cbor_error_response(
                "invalid_format",
                "Invalid P-256 public key",
            ));
        }
    };

    // Generate ephemeral key pair
    let server_ephemeral_secret = EphemeralSecret::generate();
    let server_ephemeral_public = PublicKey::from(&server_ephemeral_secret);

    // Perform ECDH
    let shared_secret = server_ephemeral_secret.diffie_hellman(&client_public_key);

    // Generate random salt
    let mut session_salt = [0u8; 32];
    OsRng.fill_bytes(&mut session_salt);

    // Derive session key using HKDF
    let hk = hkdf::Hkdf::<sha2::Sha256>::new(Some(&session_salt), shared_secret.raw_secret_bytes());
    let mut session_key = vec![0u8; 32];
    hk.expand(b"arkavo-session-key", &mut session_key)
        .expect("HKDF expansion failed");

    // Store session shared secret
    {
        let mut shared_secret_lock = connection_state.shared_secret_lock.write().unwrap();
        *shared_secret_lock = Some(session_key);
    }

    // Build response
    let response = CborResponse::KeyExchangeResponse {
        kas_public_key: server_ephemeral_public
            .to_sec1_point(true)
            .as_bytes()
            .to_vec(),
        session_salt: session_salt.to_vec(),
    };

    match response.encode() {
        Ok(cbor_bytes) => {
            let mut response_data = Vec::with_capacity(1 + cbor_bytes.len());
            response_data.push(CBOR_MESSAGE_TYPE);
            response_data.extend_from_slice(&cbor_bytes);
            Some(Message::Binary(response_data))
        }
        Err(e) => {
            error!("Failed to encode CBOR key exchange response: {}", e);
            Some(cbor_error_response(
                "internal_error",
                "Failed to encode response",
            ))
        }
    }
}

/// Helper to create a CBOR error response message.
fn cbor_error_response(code: &str, message: &str) -> Message {
    use cbor_protocol::{CBOR_MESSAGE_TYPE, CborResponse};

    let response = CborResponse::error(code, message);
    match response.encode() {
        Ok(cbor_bytes) => {
            let mut response_data = Vec::with_capacity(1 + cbor_bytes.len());
            response_data.push(CBOR_MESSAGE_TYPE);
            response_data.extend_from_slice(&cbor_bytes);
            Message::Binary(response_data)
        }
        Err(_) => {
            // Fallback to JSON error if CBOR encoding fails
            let json_error = serde_json::json!({
                "type": "error",
                "code": code,
                "message": message
            });
            Message::Text(json_error.to_string())
        }
    }
}

async fn handle_public_key(
    connection_state: &Arc<ConnectionState>,
    payload: &[u8],
) -> Option<Message> {
    {
        let shared_secret_lock = connection_state.shared_secret_lock.read();
        let shared_secret = shared_secret_lock.unwrap();
        if shared_secret.is_some() {
            // Session already established - ignore duplicate key exchange
            return None;
        }
    }

    if payload.len() != 33 {
        error!(
            "Invalid client public key size: {} bytes (expected 33)",
            payload.len()
        );
        return Some(
            ErrorResponse::invalid_format(format!(
                "Invalid public key size: {} bytes (expected 33 for compressed P-256)",
                payload.len()
            ))
            .to_message(),
        );
    }

    // Deserialize the public key sent by the client
    let client_public_key = match PublicKey::from_sec1_bytes(payload) {
        Ok(key) => key,
        Err(e) => {
            error!("Failed to deserialize client public key: {:?}", e);
            return Some(
                ErrorResponse::crypto_error(format!("Invalid P-256 public key: {}", e))
                    .to_message(),
            );
        }
    };
    // Generate an ephemeral private key
    let server_private_key = EphemeralSecret::generate();
    let server_public_key = PublicKey::from(&server_private_key);
    // Perform the key agreement
    let shared_secret = server_private_key.diffie_hellman(&client_public_key);
    let shared_secret_bytes = shared_secret.raw_secret_bytes();
    // println!("Shared Secret +++++++++++++");
    // println!("Shared Secret: {}", hex::encode(shared_secret_bytes));
    // println!("Shared Secret +++++++++++++");
    {
        let shared_secret = connection_state.shared_secret_lock.write();
        *shared_secret.unwrap() = Some(shared_secret_bytes.to_vec());
    }
    // session salt
    let mut salt = [0u8; 32];
    OsRng.fill_bytes(&mut salt);
    {
        let mut salt_lock = connection_state.salt_lock.write().unwrap();
        *salt_lock = Some(salt.to_vec());
    }
    // println!("Session Salt: {}", hex::encode(salt));
    // Convert to compressed representation
    let compressed_public_key = server_public_key.to_sec1_point(true);
    let compressed_public_key_bytes = compressed_public_key.as_bytes();
    // Send server_public_key as publicKey message
    let mut response_data = Vec::new();
    // Appending MessageType::PublicKey
    response_data.push(MessageType::PublicKey as u8);
    // Appending server_public_key bytes
    response_data.extend_from_slice(compressed_public_key_bytes);
    // Appending salt bytes
    response_data.extend_from_slice(&salt);
    Some(Message::Binary(response_data))
}

async fn handle_kas_public_key(_: &[u8]) -> Option<Message> {
    // println!("Handling KAS public key");
    if let Some(kas_public_key_bytes) = get_kas_public_key() {
        // println!("KAS Public Key Size: {} bytes", kas_public_key_bytes.len());
        // println!("KAS Public Key Hex: {}", hex::encode(&kas_public_key_bytes));
        let mut response_data = Vec::new();
        response_data.push(MessageType::KasPublicKey as u8);
        response_data.extend_from_slice(&kas_public_key_bytes);
        return Some(Message::Binary(response_data));
    }
    None
}

async fn handle_nats_subscription(
    nats_connection: Arc<NatsConnection>,
    subject: String,
    connection_state: Arc<ConnectionState>,
) {
    loop {
        if let Some(client) = nats_connection.get_client().await {
            match client.subscribe(subject.clone()).await {
                Ok(mut subscription) => {
                    info!("Subscribed to NATS subject: {}", subject);
                    while let Some(msg) = subscription.next().await {
                        if let Err(e) = handle_nats(msg, connection_state.clone()).await {
                            error!("Error handling NATS message: {}", e);
                        }
                    }
                }
                Err(e) => {
                    error!(
                        "Failed to subscribe to NATS subject: {}. Retrying in {:?}...",
                        e, NATS_RETRY_INTERVAL
                    );
                }
            }
        }
        tokio::time::sleep(NATS_RETRY_INTERVAL).await;
    }
}

async fn handle_nats(
    msg: NatsMessage,
    connection_state: Arc<ConnectionState>,
) -> Result<(), Box<dyn std::error::Error>> {
    // it nanotdf, then do a message, otherwise it is a Flatbuffers event
    let message_type = if msg.payload.starts_with(b"L1L") {
        MessageType::Nats
    } else {
        MessageType::Event
    };

    let ws_message = Message::Binary(
        vec![message_type as u8]
            .into_iter()
            .chain(msg.payload)
            .collect(),
    );
    connection_state.outgoing_tx.send(ws_message)?;
    Ok(())
}

/// Where a client's event `id` is kept: under a prefix of its own, so that no
/// event reads or writes any other record in Redis.
fn event_key(id: &[u8]) -> Vec<u8> {
    [b"event:", id].concat()
}

async fn handle_event(
    server_state: &Arc<ServerState>,
    payload: &[u8],
    nats_connection: Arc<NatsConnection>,
) -> Option<Message> {
    let start_time = Instant::now();
    println!(
        "Payload (first 20 bytes in hex, space-delimited): {}",
        payload
            .iter()
            .take(20)
            .map(|byte| format!("{:02x}", byte))
            .collect::<Vec<String>>()
            .join(" ")
    );
    // Size validation for type 0x06
    const MAX_EVENT_SIZE: usize = 2000; // Adjust this value as needed
    if payload.len() > MAX_EVENT_SIZE {
        error!(
            "Event payload exceeds maximum allowed size of {} bytes",
            MAX_EVENT_SIZE
        );
        return None;
    }
    let mut event_data: Option<Vec<u8>> = None;
    if let Ok(event) = root::<Event>(payload) {
        println!("Event Action: {:?}", event.action());
        println!("Event Timestamp: {:?}", event.timestamp());
        println!("Event Status: {:?}", event.status());
        println!("Event Data Type: {:?}", event.data_type());
        // redis connection
        let mut redis_conn = match server_state
            .redis_client
            .get_multiplexed_async_connection()
            .await
        {
            Ok(conn) => conn,
            Err(e) => {
                error!("Failed to connect to Redis: {}", e);
                return None;
            }
        };
        // Deserialize the event data based on its type
        match event.data_type() {
            EventData::UserEvent => {
                if let Some(user_event) = event.data_as_user_event() {
                    println!("User Event:");
                    println!("  Source Type: {:?}", user_event.source_type());
                    println!("  Target Type: {:?}", user_event.target_type());
                    println!("  Source ID: {:?}", user_event.source_id());
                    println!("  Target ID: {:?}", user_event.target_id());
                    let Some(target_id) = user_event.target_id() else {
                        error!("User event without a target");
                        return None;
                    };
                    // Retrieve the event object from Redis
                    event_data = match redis_conn
                        .get::<_, Vec<u8>>(event_key(target_id.bytes()))
                        .await
                    {
                        Ok(data) => {
                            println!("redis target_id: {:?}", target_id);
                            println!("redis data size: {} bytes", data.len());
                            if data.is_empty() {
                                error!("Retrieved data from Redis has size 0");
                                return None;
                            }
                            Some(data)
                        }
                        Err(e) => {
                            error!("Failed to retrieve event from Redis: {}", e);
                            return None;
                        }
                    };
                    // TODO if cache miss then route to device
                } else {
                    error!("Failed to parse user event from payload");
                    return None;
                }
            }
            EventData::CacheEvent => {
                if let Some(cache_event) = event.data_as_cache_event() {
                    println!("Cache Event:");
                    println!("  Target ID: {:?}", cache_event.target_id());
                    println!("  Target Payload: {:?}", cache_event.target_payload());
                    println!(
                        "  Target Payload Size: {:?}",
                        cache_event.target_payload()?.bytes().len()
                    );
                    println!("  TTL: {:?}", cache_event.ttl());
                    println!("  One Time Access: {:?}", cache_event.one_time_access());
                    // Cache the object in Redis with specified TTL
                    let ttl = cache_event.ttl();
                    if ttl > 0 {
                        if let (Some(target_id), Some(target_payload)) =
                            (cache_event.target_id(), cache_event.target_payload())
                        {
                            let key = event_key(target_id.bytes());
                            let target_payload_bytes = target_payload.bytes();
                            redis_conn
                                .set_ex::<_, _, String>(key, target_payload_bytes, ttl as u64)
                                .await
                                .map_err(|e| {
                                    error!("Failed to cache data in Redis: {}", e);
                                })
                                .ok()?;
                        } else {
                            error!("target_id or target_payload was None while caching with TTL");
                            return None;
                        }
                    } else if let (Some(target_id), Some(target_payload)) =
                        (cache_event.target_id(), cache_event.target_payload())
                    {
                        let key = event_key(target_id.bytes());
                        let target_payload_bytes = target_payload.bytes();
                        redis_conn
                            .set::<_, _, String>(key, target_payload_bytes)
                            .await
                            .map_err(|e| {
                                error!("Failed to cache data in Redis: {}", e);
                            })
                            .ok()?;
                    } else {
                        error!("target_id or target_payload was None while caching without TTL");
                    }
                    event_data = Some(cache_event.target_payload().unwrap().bytes().to_vec());
                }
            }
            EventData::RouteEvent => {
                if let Some(route_event) = event.data_as_route_event() {
                    if let Some(target_id) = route_event.target_id() {
                        println!("Route Event:");
                        println!("  Target ID: {:?}", target_id);
                        let public_id = bs58::encode(target_id.bytes()).into_string();
                        println!("  Public ID: {}", public_id);
                        let subject = format!("profile.{}", public_id);
                        println!("  subject: {}", subject);
                        // Create NATS message
                        // Create NATS message
                        let nats_message = match NATSMessage::new(payload) {
                            Ok(msg) => msg,
                            Err(e) => {
                                error!("Failed to create NATS message: {}", e);
                                return None;
                            }
                        };
                        // Get NATS client
                        if let Some(nats_client) = nats_connection.get_client().await {
                            // Send the event to NATS
                            match nats_message.send_to_nats(&nats_client, subject).await {
                                Ok(_) => {
                                    println!("Successfully sent route event to NATS");
                                    return None;
                                }
                                Err(e) => {
                                    error!("Failed to send route event to NATS: {}", e);
                                    return None;
                                }
                            }
                        } else {
                            error!("NATS client not available");
                            return None;
                        }
                    } else {
                        error!("Target ID is missing.");
                        return None;
                    }
                }
            }
            EventData::NONE => {
                error!("No event data");
            }
            _ => {
                error!("Unknown event data type: {:?}", event.data_type());
            }
        }
    } else {
        error!("Failed to parse Event from payload");
        return None;
    }
    let response_data = match event_data {
        Some(data) => {
            let mut response = Vec::new();
            response.push(MessageType::Event as u8);
            response.extend_from_slice(&data);
            response
        }
        None => {
            error!("Event not found in Redis");
            let mut response = Vec::new();
            response.push(MessageType::Event as u8);
            response.extend_from_slice(b"Event not found");
            response
        }
    };

    let total_time = start_time.elapsed();
    log_timing(
        &server_state.settings,
        "Total time for handle_event",
        total_time,
    );

    Some(Message::Binary(response_data))
}

fn init_kas_keys(key_path: &str) -> Result<(), Box<dyn std::error::Error>> {
    let pem_content = std::fs::read_to_string(key_path)?;
    let ec_pem_contents = pem_content.as_bytes();
    let pem = pem::parse(ec_pem_contents)?;
    if pem.tag() != "EC PRIVATE KEY" {
        return Err("Not an EC private key".into());
    }
    let kas_private_key = SecretKey::from_sec1_der(pem.contents())?;
    // Derive the public key from the private key
    let kas_public_key = kas_private_key.public_key();
    // Get the compressed representation of the public key
    let kas_public_key_compressed = kas_public_key.to_sec1_point(true);
    let kas_public_key_bytes = kas_public_key_compressed.as_bytes().to_vec();
    // Ensure the public key is 33 bytes
    assert_eq!(
        kas_public_key_bytes.len(),
        33,
        "KAS public key should be 33 bytes"
    );
    let kas_keys = KasKeys {
        public_key: kas_public_key_bytes,
        private_key: kas_private_key.to_bytes().to_vec(),
    };
    KAS_KEYS
        .set(Arc::new(kas_keys))
        .map_err(|_| "KAS keys already initialized".into())
}

fn load_rsa_key(
    key_path: &str,
) -> Result<(modules::rsa_key::RsaPrivateKey, String), Box<dyn std::error::Error>> {
    let pem_content = std::fs::read_to_string(key_path)?;

    // Parse as PKCS#8 RSA private key (constant-time AWS-LC backend)
    let private_key = modules::rsa_key::RsaPrivateKey::from_pkcs8_pem(&pem_content)?;
    let public_key_pem = private_key.public_key_pem();

    Ok((private_key, public_key_pem))
}

fn get_kas_public_key() -> Option<Vec<u8>> {
    KAS_KEYS.get().map(|keys| keys.public_key.clone())
}

fn get_kas_private_key_bytes() -> Option<Vec<u8>> {
    KAS_KEYS.get().map(|keys| keys.private_key.clone())
}

struct ServerState {
    settings: ServerSettings,
    redis_client: RedisClient,
    chain_validator: Option<Arc<dyn chain::SessionValidator>>,
}

/// WebSocket route state - contains all dependencies needed for WebSocket handling
#[derive(Clone)]
struct WebSocketState {
    server_state: Arc<ServerState>,
    nats_connection: Arc<NatsConnection>,
    apple_app_site_association: Arc<RwLock<String>>,
    /// Verifies a session CWT sent as `X-Auth-Token` on `/ws` (arkavo-rs#71)
    session_tokens: Arc<modules::license::person_token::PersonTokenVerifier>,
}

impl ServerState {
    async fn new(
        settings: ServerSettings,
        redis_client: RedisClient,
        chain_validator: Option<Arc<dyn chain::SessionValidator>>,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        Ok(ServerState {
            settings,
            redis_client,
            chain_validator,
        })
    }
}

#[derive(Debug, Deserialize, Clone)]
struct ServerSettings {
    port: u16,
    tls_enabled: bool,
    tls_cert_path: String,
    tls_key_path: String,
    /// `TLS_ALLOW_TLS12`: ops rollback that re-admits TLS 1.2 on the listener
    tls_allow_tls12: bool,
    kas_key_path: String,
    enable_timing_logs: bool,
    nats_url: String,
    nats_subject: String,
    redis_url: String,
    /// Chain RPC URL for blockchain connectivity (optional - disables chain validation if not set)
    chain_rpc_url: Option<String>,
    /// Expected audience for NTDF token validation
    ntdf_expected_audience: String,
}

fn log_timing(settings: &ServerSettings, message: &str, duration: std::time::Duration) {
    if settings.enable_timing_logs {
        info!("{}: {:?}", message, duration);
    }
}
fn load_config() -> Result<ServerSettings, Box<dyn std::error::Error>> {
    let current_dir = env::current_dir()?;

    Ok(ServerSettings {
        port: env::var("PORT")
            .unwrap_or_else(|_| "8080".to_string())
            .parse()?,
        tls_enabled: env::var("TLS_CERT_PATH").is_ok(),
        tls_cert_path: env::var("TLS_CERT_PATH").unwrap_or_else(|_| {
            current_dir
                .join("fullchain.pem")
                .to_str()
                .unwrap()
                .to_string()
        }),
        tls_key_path: env::var("TLS_KEY_PATH").unwrap_or_else(|_| {
            current_dir
                .join("privkey.pem")
                .to_str()
                .unwrap()
                .to_string()
        }),
        tls_allow_tls12: modules::env_flag::from_env("TLS_ALLOW_TLS12")?,
        kas_key_path: env::var("KAS_KEY_PATH").unwrap_or_else(|_| {
            current_dir
                .join("recipient_private_key.pem")
                .to_str()
                .unwrap()
                .to_string()
        }),
        enable_timing_logs: env::var("ENABLE_TIMING_LOGS")
            .unwrap_or_else(|_| "false".to_string())
            .parse()
            .unwrap_or(false),
        nats_url: env::var("NATS_URL").unwrap_or_else(|_| "nats://localhost:4222".to_string()),
        nats_subject: env::var("NATS_SUBJECT").unwrap_or_else(|_| "nanotdf.messages".to_string()),
        redis_url: env::var("REDIS_URL").unwrap_or_else(|_| "redis://localhost:6379".to_string()),
        chain_rpc_url: env::var("CHAIN_RPC_URL").ok(),
        ntdf_expected_audience: env::var("NTDF_EXPECTED_AUDIENCE")
            .unwrap_or_else(|_| "https://platform.arkavo.net".to_string()),
    })
}

/// Validate configuration parameters with clear error messages
fn validate_config(settings: &ServerSettings) -> Result<(), Box<dyn std::error::Error>> {
    // Validate port range
    if settings.port == 0 {
        return Err("PORT must be greater than 0".into());
    }

    // Validate TLS configuration
    if settings.tls_enabled {
        if settings.tls_cert_path.is_empty() {
            return Err("TLS_CERT_PATH must be set when TLS is enabled".into());
        }
        if settings.tls_key_path.is_empty() {
            return Err("TLS_KEY_PATH must be set when TLS is enabled".into());
        }
        // Check if cert file exists
        if !std::path::Path::new(&settings.tls_cert_path).exists() {
            return Err(
                format!("TLS certificate file not found: {}", settings.tls_cert_path).into(),
            );
        }
        // Check if key file exists
        if !std::path::Path::new(&settings.tls_key_path).exists() {
            return Err(format!("TLS key file not found: {}", settings.tls_key_path).into());
        }
    }

    // Validate KAS key path
    if settings.kas_key_path.is_empty() {
        return Err("KAS_KEY_PATH must be set".into());
    }
    if !std::path::Path::new(&settings.kas_key_path).exists() {
        return Err(format!("KAS private key file not found: {}", settings.kas_key_path).into());
    }

    // Validate NATS URL format
    if !settings.nats_url.starts_with("nats://") && !settings.nats_url.starts_with("tls://") {
        return Err(format!(
            "NATS_URL must start with 'nats://' or 'tls://': {}",
            settings.nats_url
        )
        .into());
    }

    // Validate NATS subject is not empty
    if settings.nats_subject.is_empty() {
        return Err("NATS_SUBJECT must not be empty".into());
    }

    // Validate Redis URL format
    if !settings.redis_url.starts_with("redis://") && !settings.redis_url.starts_with("rediss://") {
        return Err(format!(
            "REDIS_URL must start with 'redis://' or 'rediss://': {}",
            settings.redis_url
        )
        .into());
    }

    // Validate Chain RPC URL format (only if configured)
    if let Some(ref chain_url) = settings.chain_rpc_url
        && !chain_url.starts_with("ws://")
        && !chain_url.starts_with("wss://")
        && !chain_url.starts_with("http://")
        && !chain_url.starts_with("https://")
    {
        return Err(format!(
            "CHAIN_RPC_URL must be a valid WebSocket or HTTP URL: {}",
            chain_url
        )
        .into());
    }

    info!("✓ Configuration validation passed");
    Ok(())
}

/// Validate media DRM configuration parameters
fn validate_media_config(
    max_concurrent_streams: u32,
    media_metrics_subject: &str,
    enable_analytics: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    // Validate max concurrent streams range
    if max_concurrent_streams == 0 {
        return Err("MAX_CONCURRENT_STREAMS must be greater than 0".into());
    }
    if max_concurrent_streams > 100 {
        return Err("MAX_CONCURRENT_STREAMS must not exceed 100 (current: {})".into());
    }

    // Validate metrics subject when analytics is enabled
    if enable_analytics && media_metrics_subject.is_empty() {
        return Err(
            "MEDIA_METRICS_SUBJECT must not be empty when ENABLE_MEDIA_ANALYTICS=true".into(),
        );
    }

    info!(
        "✓ Media DRM configuration validation passed (max_streams={}, analytics={})",
        max_concurrent_streams, enable_analytics
    );
    Ok(())
}

/// `APPLE_APP_SITE_ASSOCIATION_PATH`, or `apple-app-site-association.json` in the
/// working directory when unset (the launchd daemon runs in `/`, so it sets it).
async fn load_apple_app_site_association() -> Result<Arc<RwLock<String>>, String> {
    let path = env::var("APPLE_APP_SITE_ASSOCIATION_PATH")
        .unwrap_or_else(|_| "apple-app-site-association.json".to_string());
    let content = fs::read_to_string(&path)
        .await
        .map_err(|e| format!("cannot read the Apple app site association file {path}: {e}"))?;
    Ok(Arc::new(RwLock::new(content)))
}

// RewindableStream removed - no longer needed with Axum routing

fn convert_rating_level(level: arkavo::RatingLevel) -> RatingLevel {
    match level.0 {
        x if x == arkavo::RatingLevel::unused.0 => RatingLevel::Unused,
        x if x == arkavo::RatingLevel::none.0 => RatingLevel::None,
        x if x == arkavo::RatingLevel::mild.0 => RatingLevel::Mild,
        x if x == arkavo::RatingLevel::moderate.0 => RatingLevel::Moderate,
        x if x == arkavo::RatingLevel::severe.0 => RatingLevel::Severe,
        _ => RatingLevel::Unused, // Default to Unused for any invalid values
    }
}

#[cfg(test)]
mod ws_session_token_tests {
    use super::*;
    use ciborium::value::Value as Cbor;
    use modules::authzen::cose_keys::CoseKeyCache;
    use modules::authzen::cwt_verify::test_support::{keypair, mint_map};
    use modules::license::person_token::PersonTokenVerifier;

    const ISS: &str = "https://identity.test";
    const PLATFORM: &str = "https://platform.arkavo.net";
    const KID: &[u8] = b"kid-1";

    fn verifier() -> PersonTokenVerifier {
        let (_, vk) = keypair();
        PersonTokenVerifier::new(
            CoseKeyCache::with_static_keys(vec![(KID.to_vec(), vk)]),
            ISS.into(),
            PLATFORM.into(),
        )
    }

    /// A session CWT as identity mints one: a one-hour lifetime ending at `exp`.
    fn session(exp: i64, aud: &[&str], kid: &[u8]) -> String {
        session_for("arkavo:9b1d3c5e-0000-4000-8000-000000000001", exp, aud, kid)
    }

    fn session_for(sub: &str, exp: i64, aud: &[&str], kid: &[u8]) -> String {
        let (sk, _) = keypair();
        mint_map(
            &sk,
            kid,
            vec![
                (Cbor::Integer(1.into()), Cbor::Text(ISS.into())),
                (Cbor::Integer(2.into()), Cbor::Text(sub.into())),
                (
                    Cbor::Integer(3.into()),
                    Cbor::Array(aud.iter().map(|a| Cbor::Text((*a).into())).collect()),
                ),
                (Cbor::Integer(4.into()), Cbor::Integer(exp.into())),
                (Cbor::Integer(6.into()), Cbor::Integer((exp - 3600).into())),
                (Cbor::Integer(7.into()), Cbor::Bytes(vec![7u8; 16])),
            ],
        )
    }

    fn headers(token: Option<&str>) -> HeaderMap {
        let mut h = HeaderMap::new();
        if let Some(t) = token {
            h.insert(WS_SESSION_TOKEN_HEADER, t.parse().unwrap());
        }
        h
    }

    async fn status(token: Option<&str>) -> Option<StatusCode> {
        session_person(&headers(token), &verifier())
            .await
            .err()
            .map(|r| r.status())
    }

    #[tokio::test]
    async fn a_valid_session_token_opens_the_socket() {
        let now = chrono::Utc::now().timestamp();
        let live = session(now + 1800, &["arkavo", PLATFORM], KID);
        assert_eq!(status(Some(&live)).await, None);
    }

    #[tokio::test]
    async fn the_connection_ends_with_its_token() {
        let exp = chrono::Utc::now().timestamp() + 1800;
        let live = session(exp, &["arkavo", PLATFORM], KID);
        let got = session_person(&headers(Some(&live)), &verifier()).await;
        assert_eq!(got.unwrap().exp, exp);
        let left = deadline_at(exp) - tokio::time::Instant::now();
        assert!((1795..=1800).contains(&left.as_secs()), "{left:?}");
        // Past what the clock can hold: far off, not a panic.
        assert!(deadline_at(i64::MAX) > tokio::time::Instant::now());
    }

    /// Opens a socket whose session ends in `left`; `chatty` clients send
    /// without pausing. Returns the close frame the client got.
    async fn close_after(left: Duration, chatty: bool) -> (u16, String) {
        use futures_util::{SinkExt, StreamExt};
        use tokio_tungstenite::tungstenite::Message as Client;
        let app = axum::Router::new().route(
            "/ws",
            axum::routing::get(move |ws: WebSocketUpgrade| async move {
                ws.on_upgrade(move |socket| async move {
                    let deadline = tokio::time::Instant::now() + left;
                    let (sender, mut receiver) = socket.split();
                    let (tx, rx) = mpsc::unbounded_channel();
                    let task = tokio::spawn(forward_outgoing(sender, rx));
                    let expired = loop {
                        match next_incoming(&mut receiver, deadline).await {
                            Incoming::Message(Ok(_)) => {}
                            Incoming::Message(Err(_)) | Incoming::Closed => break false,
                            Incoming::Expired => break true,
                        }
                    };
                    finish_outgoing(expired, &tx, task).await;
                })
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("ws://{}/ws", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let (client, _) = tokio_tungstenite::connect_async(url).await.unwrap();
        let (mut tx, mut rx) = client.split();
        if chatty {
            tokio::spawn(async move { while tx.send(Client::text("x")).await.is_ok() {} });
        }
        let wait = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                if let Client::Close(Some(f)) = rx.next().await.unwrap().unwrap() {
                    return (u16::from(f.code), f.reason.to_string());
                }
            }
        });
        wait.await.expect("the server closes an expired session")
    }

    /// An open socket used to outlive its token for as long as the client kept it.
    #[tokio::test]
    async fn an_expired_session_is_closed() {
        for chatty in [false, true] {
            let got = close_after(Duration::from_millis(300), chatty).await;
            assert_eq!(got, (1008, "session expired".to_string()), "{chatty}");
        }
    }

    /// A handshake with no session token used to open the socket.
    #[tokio::test]
    async fn no_session_token_is_401() {
        assert_eq!(status(None).await, Some(StatusCode::UNAUTHORIZED));
    }

    /// An NTDF `Authorization` alone no longer opens the socket: the session
    /// token is required first.
    #[tokio::test]
    async fn an_ntdf_header_without_a_session_token_is_401() {
        let mut h = headers(None);
        h.insert(AUTHORIZATION, "NTDF abc".parse().unwrap());
        assert_eq!(
            session_person(&h, &verifier())
                .await
                .err()
                .map(|r| r.status()),
            Some(StatusCode::UNAUTHORIZED)
        );
    }

    /// A device-check or agent-style token (wrong audience or subject) is refused.
    #[tokio::test]
    async fn a_device_or_agent_token_is_refused() {
        let now = chrono::Utc::now().timestamp();
        let device = session(now + 1800, &["arkavo:devicecheck"], KID);
        assert_eq!(status(Some(&device)).await, Some(StatusCode::UNAUTHORIZED));
    }

    /// A verified token for both audiences that is not a person's is 403.
    #[tokio::test]
    async fn a_valid_service_token_is_403() {
        let now = chrono::Utc::now().timestamp();
        let svc = session_for(
            "client:catalog-node",
            now + 1800,
            &["arkavo", PLATFORM],
            KID,
        );
        assert_eq!(status(Some(&svc)).await, Some(StatusCode::FORBIDDEN));
    }

    /// arkavo-rs#71: a token 4.65 days past `exp` was accepted
    #[tokio::test]
    async fn an_expired_session_token_is_401() {
        let now = chrono::Utc::now().timestamp();
        let stale = session(now - 401_993, &["arkavo", PLATFORM], KID);
        assert_eq!(status(Some(&stale)).await, Some(StatusCode::UNAUTHORIZED));
    }

    #[tokio::test]
    async fn a_blank_foreign_or_wrong_audience_token_is_refused() {
        let now = chrono::Utc::now().timestamp();
        assert_eq!(status(Some(" ")).await, Some(StatusCode::UNAUTHORIZED));
        assert_eq!(
            status(Some("not-a-cwt")).await,
            Some(StatusCode::UNAUTHORIZED)
        );
        let unknown_key = session(now + 1800, &["arkavo", PLATFORM], b"other-kid");
        assert_eq!(
            status(Some(&unknown_key)).await,
            Some(StatusCode::UNAUTHORIZED)
        );
        let no_platform = session(now + 1800, &["arkavo"], KID);
        assert_eq!(
            status(Some(&no_platform)).await,
            Some(StatusCode::UNAUTHORIZED)
        );
    }
}

/// A text message on `/ws` says nothing about who is connected: that is the
/// session token's to say, at the handshake.
#[cfg(test)]
mod ws_text_message_tests {
    use super::*;
    use modules::authzen::cose_keys::CoseKeyCache;
    use modules::authzen::cwt_verify::test_support::{keypair, mint_map};
    use modules::license::person_token::PersonTokenVerifier;
    use std::collections::HashMap;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    const ISS: &str = "https://identity.test";
    const PLATFORM: &str = "https://platform.arkavo.net";

    /// A NATS server that takes any client and reports each subject
    /// subscribed to.
    async fn nats() -> (String, mpsc::UnboundedReceiver<String>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("nats://{}", listener.local_addr().unwrap());
        let (tx, rx) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let tx = tx.clone();
                tokio::spawn(async move {
                    let (read, mut write) = stream.into_split();
                    let info = concat!(
                        r#"INFO {"server_id":"t","server_name":"t","version":"2.10.0","#,
                        r#""go":"","host":"127.0.0.1","port":4222,"headers":true,"#,
                        r#""max_payload":1048576,"proto":1}"#,
                        "\r\n"
                    );
                    write.write_all(info.as_bytes()).await.unwrap();
                    let mut lines = BufReader::new(read).lines();
                    while let Ok(Some(line)) = lines.next_line().await {
                        if line.starts_with("PING") {
                            let _ = write.write_all(b"PONG\r\n").await;
                        } else if let Some(sub) = line.strip_prefix("SUB ") {
                            let _ = tx.send(sub.split(' ').next().unwrap().to_string());
                        }
                    }
                });
            }
        });
        (url, rx)
    }

    const ACCOUNT: &str = "9b1d3c5e-0000-4000-8000-000000000001";

    /// This process's KAS key, set up on first use.
    fn kas_key() -> p256::PublicKey {
        let keys = KAS_KEYS.get_or_init(|| {
            let key = SecretKey::from_bytes(&[5u8; 32].into()).unwrap();
            Arc::new(KasKeys {
                public_key: key.public_key().to_sec1_point(true).as_bytes().to_vec(),
                private_key: key.to_bytes().to_vec(),
            })
        });
        PublicKey::from_sec1_bytes(&keys.public_key).unwrap()
    }

    /// An `Authorization` header whose NTDF token names `account`.
    fn ntdf_header(account: &str) -> String {
        let id = *uuid::Uuid::parse_str(account).unwrap().as_bytes();
        let aud = load_config().unwrap().ntdf_expected_audience;
        ntdf_token::test_support::mint(&kas_key(), id, &aud)
    }

    type Client = tokio_tungstenite::WebSocketStream<
        tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
    >;

    /// Opens `/ws` with a session token and, when given, an `Authorization`;
    /// the error is the refusal's status.
    async fn open(
        addr: std::net::SocketAddr,
        session: &str,
        authorization: Option<&str>,
    ) -> Result<Client, u16> {
        use tokio_tungstenite::tungstenite::{Error, client::IntoClientRequest};
        let mut request = format!("ws://{addr}/ws").into_client_request().unwrap();
        let h = request.headers_mut();
        h.insert(WS_SESSION_TOKEN_HEADER, session.parse().unwrap());
        if let Some(a) = authorization {
            h.insert(AUTHORIZATION, a.parse().unwrap());
        }
        match tokio_tungstenite::connect_async(request).await {
            Ok((client, _)) => Ok(client),
            Err(Error::Http(r)) => Err(r.status().as_u16()),
            Err(e) => panic!("{e}"),
        }
    }

    /// Sends `texts`, waits until the server has handled them, and returns
    /// the first `expected` subjects subscribed to; more than that fails.
    async fn subjects_after(
        mut client: Client,
        texts: &[String],
        subjects: &mut mpsc::UnboundedReceiver<String>,
        expected: usize,
    ) -> std::collections::BTreeSet<String> {
        use tokio_tungstenite::tungstenite::Message as Frame;
        for t in texts {
            client.send(Frame::text(t.clone())).await.unwrap();
        }
        // Messages are handled in order, so this answer follows the texts.
        client.send(Frame::binary(vec![0x02])).await.unwrap();
        let wait = Duration::from_secs(5);
        let answer = tokio::time::timeout(wait, client.next()).await;
        assert_eq!(answer.unwrap().unwrap().unwrap().into_data()[0], 0x02);
        let mut got = std::collections::BTreeSet::new();
        for _ in 0..expected {
            let subject = tokio::time::timeout(wait, subjects.recv()).await;
            got.insert(subject.unwrap().unwrap());
        }
        let more = tokio::time::timeout(Duration::from_millis(200), subjects.recv()).await;
        assert!(more.is_err(), "also subscribed to {more:?}");
        got
    }

    /// Text a client might send to name another subject: a JWT and plain JSON.
    fn texts() -> Vec<String> {
        use base64::Engine;
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let part = |json: &str| URL_SAFE_NO_PAD.encode(json);
        let claims = r#"{"sub":"someone-else","age":"Verified 18+"}"#;
        vec![
            format!(
                "{}.{}.{}",
                part(r#"{"alg":"ES256","typ":"JWT"}"#),
                part(claims),
                part("no signature")
            ),
            claims.to_string(),
        ]
    }

    /// Serves the real `/ws` route; returns its address and a session token it takes.
    async fn serve(nats_url: &str) -> (std::net::SocketAddr, String) {
        use ciborium::value::Value as Cbor;
        kas_key();
        let (sk, vk) = keypair();
        let exp = chrono::Utc::now().timestamp() + 1800;
        let text = |t: &str| Cbor::Text(t.into());
        let int = |n: i64| Cbor::Integer(n.into());
        let session = mint_map(
            &sk,
            b"kid-1",
            vec![
                (int(1), text(ISS)),
                (int(2), text(&format!("arkavo:{ACCOUNT}"))),
                (int(3), Cbor::Array(vec![text("arkavo"), text(PLATFORM)])),
                (int(4), int(exp)),
                (int(6), int(exp - 3600)),
                (int(7), Cbor::Bytes(vec![7u8; 16])),
            ],
        );
        let nats_connection = Arc::new(NatsConnection::new(nats_url.into()));
        nats_connection.connect().await.unwrap();
        let settings = load_config().unwrap();
        // Opened, never connected to: nothing here reads Redis.
        let redis = RedisClient::open("redis://127.0.0.1:1").unwrap();
        let server_state = ServerState::new(settings, redis, None).await.unwrap();
        let state = Arc::new(WebSocketState {
            server_state: Arc::new(server_state),
            nats_connection,
            apple_app_site_association: Arc::new(RwLock::new(String::new())),
            session_tokens: Arc::new(PersonTokenVerifier::new(
                CoseKeyCache::with_static_keys(vec![(b"kid-1".to_vec(), vk)]),
                ISS.into(),
                PLATFORM.into(),
            )),
        });
        let app = axum::Router::new()
            .route("/ws", axum::routing::get(ws_handler))
            .with_state(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (addr, session)
    }

    #[tokio::test]
    async fn a_text_message_subscribes_to_nothing() {
        let (nats_url, mut subjects) = nats().await;
        let (addr, session) = serve(&nats_url).await;
        let client = open(addr, &session, None).await.unwrap();
        let got = subjects_after(client, &texts(), &mut subjects, 1).await;
        assert_eq!(got, [load_config().unwrap().nats_subject].into());
    }

    /// With an NTDF token for the session's own account, the connection also
    /// gets that account's subject, and text still adds nothing.
    #[tokio::test]
    async fn an_ntdf_token_adds_its_accounts_subject() {
        let (nats_url, mut subjects) = nats().await;
        let (addr, session) = serve(&nats_url).await;
        let token = ntdf_header(ACCOUNT);
        let client = open(addr, &session, Some(&token)).await.unwrap();
        let got = subjects_after(client, &texts(), &mut subjects, 2).await;
        let own = format!("profile.{}", ACCOUNT.replace('-', ""));
        assert_eq!(got, [load_config().unwrap().nats_subject, own].into());
    }

    #[tokio::test]
    async fn an_ntdf_token_for_another_account_is_refused() {
        let (nats_url, mut subjects) = nats().await;
        let (addr, session) = serve(&nats_url).await;
        let token = ntdf_header("9b1d3c5e-0000-4000-8000-000000000002");
        let refused = open(addr, &session, Some(&token)).await.err();
        assert_eq!(refused, Some(401));
        assert!(subjects.try_recv().is_err());
    }

    /// A NATS message of any length reaches the client under its type.
    #[tokio::test]
    async fn a_nats_message_of_any_length_is_forwarded() {
        for (payload, kind) in [("", 0x06), ("L1", 0x06), ("abc", 0x06), ("L1L", 0x05)] {
            let (tx, mut rx) = mpsc::unbounded_channel();
            let message = NatsMessage {
                subject: "s".into(),
                reply: None,
                payload: payload.into(),
                headers: None,
                status: None,
                description: None,
                length: payload.len(),
            };
            handle_nats(message, Arc::new(ConnectionState::new(tx)))
                .await
                .unwrap();
            let mut expected = vec![kind];
            expected.extend(payload.as_bytes());
            assert_eq!(rx.recv().await.unwrap(), Message::Binary(expected));
        }
    }

    /// What `/ws` answers to a rewrap of a NanoTDF with this policy (its type
    /// byte and body).
    async fn rewrap_under(policy: Vec<u8>) -> String {
        let (tx, _rx) = mpsc::unbounded_channel();
        let connection = Arc::new(ConnectionState::new(tx));
        *connection.shared_secret_lock.write().unwrap() = Some(vec![1u8; 32]);
        let mut nano = b"L1L".to_vec();
        nano.extend(locator("kas.arkavo.net"));
        nano.extend([0x80, 0x05]);
        nano.extend(policy);
        nano.extend([0u8; 64]);
        nano.extend([2u8; 33]);
        let answer = handle_rewrap(&connection, &nano, &load_config().unwrap()).await;
        let Some(Message::Binary(body)) = &answer else {
            panic!("not refused: {answer:?}");
        };
        assert_eq!(body[0], MessageType::Error as u8);
        String::from_utf8_lossy(body).into_owned()
    }

    fn locator(body: &str) -> Vec<u8> {
        let mut l = vec![0xFF, body.len() as u8];
        l.extend(body.as_bytes());
        l
    }

    fn contract(id: &str) -> Vec<u8> {
        [vec![0x00], locator(id)].concat()
    }

    /// No connection carries the claim the attribute rule decides on, so
    /// nothing under it is released.
    #[tokio::test]
    async fn the_attribute_rule_refuses() {
        let policy = contract("5Cqk3ERPToSMuY8UoKJtcmo4fs1iVyQpq6ndzWzpzWezAF1W");
        let body = rewrap_under(policy).await;
        assert!(body.contains("attribute-based access control"), "{body}");
    }

    #[tokio::test]
    async fn the_geofence_rule_refuses() {
        let policy = contract("5H6sLwXKBv3cdm5VVRxrvA8p5cux2Rrni5CQ4GRyYKo4b9B4");
        let body = rewrap_under(policy).await;
        assert!(body.contains("Geofence"), "{body}");
    }

    /// No connection carries a verified age, so mature content is refused.
    #[tokio::test]
    async fn the_rating_rule_refuses_mature_content() {
        use schemas::metadata_generated::arkavo as meta;
        let mut b = flatbuffers::FlatBufferBuilder::new();
        let level = meta::RatingLevel::severe;
        let rating = meta::Rating::create(
            &mut b,
            &meta::RatingArgs {
                violent: level,
                sexual: level,
                profane: level,
                substance: level,
                hate: level,
                harm: level,
                mature: level,
                bully: level,
            },
        );
        let args = meta::MetadataArgs {
            rating: Some(rating),
            ..Default::default()
        };
        let metadata = Metadata::create(&mut b, &args);
        b.finish(metadata, None);
        let body = b.finished_data();
        let mut policy = vec![0x01];
        policy.extend((body.len() as u16).to_be_bytes());
        policy.extend(body);
        let body = rewrap_under(policy).await;
        assert!(body.contains("not suitable for age level"), "{body}");
    }

    /// What a Redis stand-in holds: by key, the arguments it was set with; the
    /// value is the last, after a `SETEX`'s seconds.
    type Stored = HashMap<Vec<u8>, Vec<Vec<u8>>>;

    /// A Redis stand-in holding `data`, for `GET`, `SET` and `SETEX`.
    async fn redis(data: Arc<RwLock<Stored>>) -> RedisClient {
        use tokio::io::AsyncReadExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("redis://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let data = data.clone();
                tokio::spawn(async move {
                    let (read, mut write) = stream.into_split();
                    let mut read = BufReader::new(read);
                    let mut line = String::new();
                    while read.read_line(&mut line).await.is_ok_and(|n| n > 0) {
                        let n: usize = line.trim()[1..].parse().unwrap();
                        let mut args = Vec::new();
                        for _ in 0..n {
                            line.clear();
                            read.read_line(&mut line).await.unwrap();
                            let mut arg = vec![0; line.trim()[1..].parse::<usize>().unwrap() + 2];
                            read.read_exact(&mut arg).await.unwrap();
                            arg.truncate(arg.len() - 2);
                            args.push(arg);
                        }
                        line.clear();
                        let answer = match args[0].to_ascii_uppercase().as_slice() {
                            b"GET" => {
                                match data.read().unwrap().get(&args[1]).and_then(|a| a.last()) {
                                    Some(v) => [format!("${}\r\n", v.len()).as_bytes(), v, b"\r\n"]
                                        .concat(),
                                    None => b"$-1\r\n".to_vec(),
                                }
                            }
                            command => {
                                if command == b"SET" || command == b"SETEX" {
                                    let set = args[2..].to_vec();
                                    data.write().unwrap().insert(args[1].clone(), set);
                                }
                                b"+OK\r\n".to_vec()
                            }
                        };
                        write.write_all(&answer).await.unwrap();
                    }
                });
            }
        });
        RedisClient::open(url).unwrap()
    }

    /// The answer to an event sent by a client.
    async fn event(redis: &RedisClient, event: Vec<u8>) -> Option<Vec<u8>> {
        let state = ServerState::new(load_config().unwrap(), redis.clone(), None);
        let state = Arc::new(state.await.unwrap());
        let nats = Arc::new(NatsConnection::new("nats://127.0.0.1:1".into()));
        match handle_event(&state, &event, nats).await? {
            Message::Binary(body) => Some(body),
            other => panic!("{other:?}"),
        }
    }

    fn finish(
        mut b: flatbuffers::FlatBufferBuilder,
        data_type: EventData,
        data: flatbuffers::WIPOffset<flatbuffers::UnionWIPOffset>,
    ) -> Vec<u8> {
        use schemas::event_generated::arkavo as ev;
        let args = ev::EventArgs {
            data_type,
            data: Some(data),
            ..Default::default()
        };
        let event = Event::create(&mut b, &args);
        b.finish(event, None);
        b.finished_data().to_vec()
    }

    fn cache(key: &[u8], value: &[u8], ttl: u32) -> Vec<u8> {
        use schemas::event_generated::arkavo as ev;
        let mut b = flatbuffers::FlatBufferBuilder::new();
        let args = ev::CacheEventArgs {
            target_id: Some(b.create_vector(key)),
            target_payload: Some(b.create_vector(value)),
            ttl,
            one_time_access: false,
        };
        let data = ev::CacheEvent::create(&mut b, &args).as_union_value();
        finish(b, EventData::CacheEvent, data)
    }

    fn read(key: Option<&[u8]>) -> Vec<u8> {
        use schemas::event_generated::arkavo as ev;
        let mut b = flatbuffers::FlatBufferBuilder::new();
        let args = ev::UserEventArgs {
            target_id: key.map(|k| b.create_vector(k)),
            ..Default::default()
        };
        let data = ev::UserEvent::create(&mut b, &args).as_union_value();
        finish(b, EventData::UserEvent, data)
    }

    /// A client's event is stored under `event:<target_id>`, for its TTL.
    #[tokio::test]
    async fn events_are_stored_under_their_prefix() {
        let other = (b"other:1".to_vec(), vec![b"arks".to_vec()]);
        let data = Arc::new(RwLock::new(HashMap::from([other.clone()])));
        let redis = redis(data.clone()).await;
        assert_eq!(event(&redis, read(Some(&other.0))).await, None);
        for (ttl, set) in [(0, vec!["a"]), (60, vec!["60", "b"])] {
            let set: Vec<_> = set.iter().map(|a| a.as_bytes().to_vec()).collect();
            let value = set.last().unwrap();
            let answer = [b"\x06", value.as_slice()].concat();
            let cached = event(&redis, cache(&other.0, value, ttl)).await;
            assert_eq!(cached, Some(answer.clone()));
            let stored = HashMap::from([other.clone(), (b"event:other:1".to_vec(), set)]);
            assert_eq!(*data.read().unwrap(), stored);
            assert_eq!(event(&redis, read(Some(&other.0))).await, Some(answer));
        }
    }

    #[tokio::test]
    async fn a_user_event_without_a_target_is_dropped() {
        let redis = redis(Arc::default()).await;
        assert_eq!(event(&redis, read(None)).await, None);
    }
}

#[cfg(test)]
mod h2_header_limit_tests {
    use super::*;

    /// Serves `/healthz` over the production TLS connection path on a loopback
    /// port; returns the port and the self-signed certificate (DER).
    async fn spawn_listener() -> (u16, Vec<u8>) {
        modules::tls_profile::install_default_provider().unwrap();
        let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert = ck.cert.der().clone();
        let key = rustls::pki_types::PrivateKeyDer::Pkcs8(
            rustls::pki_types::PrivatePkcs8KeyDer::from(ck.key_pair.serialize_der()),
        );
        let server = rustls_server_config(vec![cert.clone()], key, false).unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(server));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let app = axum::Router::new().route("/healthz", axum::routing::get(|| async { "ok" }));
        tokio::spawn(serve_tls_listener(
            listener,
            acceptor,
            app,
            std::future::pending(),
            DRAIN,
        ));
        (port, cert.to_vec())
    }

    /// After the shutdown signal the listener stops accepting, lets a request in
    /// flight finish, and returns; a request that outlives the drain time is cut.
    #[tokio::test]
    async fn shutdown_drains_in_flight_requests_then_returns() {
        modules::tls_profile::install_default_provider().unwrap();
        let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert = ck.cert.der().clone();
        let key = rustls::pki_types::PrivateKeyDer::Pkcs8(
            rustls::pki_types::PrivatePkcs8KeyDer::from(ck.key_pair.serialize_der()),
        );
        let server = rustls_server_config(vec![cert.clone()], key, false).unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(server));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let app = axum::Router::new()
            .route(
                "/slow",
                axum::routing::get(|| async {
                    tokio::time::sleep(Duration::from_millis(500)).await;
                    "done"
                }),
            )
            .route(
                "/stuck",
                axum::routing::get(|| async {
                    tokio::time::sleep(Duration::from_secs(60)).await;
                    "never"
                }),
            );
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(serve_tls_listener(
            listener,
            acceptor,
            app,
            async {
                let _ = stopped.await;
            },
            Duration::from_secs(2),
        ));
        let client = reqwest::Client::builder()
            .use_rustls_tls()
            .add_root_certificate(reqwest::Certificate::from_der(&cert).unwrap())
            .build()
            .unwrap();
        let slow = tokio::spawn(client.get(format!("https://localhost:{port}/slow")).send());
        let stuck = tokio::spawn(client.get(format!("https://localhost:{port}/stuck")).send());
        tokio::time::sleep(Duration::from_millis(150)).await;
        let started = std::time::Instant::now();
        stop.send(()).unwrap();

        let r = slow.await.unwrap().expect("the in-flight request finishes");
        assert_eq!(r.text().await.unwrap(), "done");
        tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .expect("the listener returns after the drain time")
            .unwrap();
        let waited = started.elapsed();
        assert!(
            waited >= Duration::from_secs(2) && waited < Duration::from_secs(4),
            "{waited:?}"
        );
        drop(stuck);
        assert!(
            tokio::net::TcpStream::connect(("127.0.0.1", port))
                .await
                .is_err(),
            "no new connections after shutdown"
        );
    }

    /// A connection accepted before the shutdown whose TLS handshake finishes
    /// after it is closed at once (it has no request in flight; graceful
    /// shutdown closes idle connections), and the listener returns well before
    /// the drain time instead of waiting for it.
    #[tokio::test]
    async fn a_handshake_finishing_after_shutdown_is_closed_too() {
        use tokio::io::AsyncReadExt;
        modules::tls_profile::install_default_provider().unwrap();
        let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert = ck.cert.der().clone();
        let key = rustls::pki_types::PrivateKeyDer::Pkcs8(
            rustls::pki_types::PrivatePkcs8KeyDer::from(ck.key_pair.serialize_der()),
        );
        let server = rustls_server_config(vec![cert.clone()], key, false).unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(server));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let app = axum::Router::new().route("/healthz", axum::routing::get(|| async { "ok" }));
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(serve_tls_listener(
            listener,
            acceptor,
            app,
            async {
                let _ = stopped.await;
            },
            Duration::from_secs(5),
        ));

        // Connected and accepted, but no ClientHello yet.
        let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(150)).await;
        let started = std::time::Instant::now();
        stop.send(()).unwrap();
        tokio::time::sleep(Duration::from_millis(150)).await;

        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert).unwrap();
        let mut client = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        client.alpn_protocols = vec![b"http/1.1".to_vec()];
        let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
        let mut tls = tokio_rustls::TlsConnector::from(Arc::new(client))
            .connect(name, tcp)
            .await
            .expect("the handshake completes after the shutdown");
        let mut response = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), tls.read_to_end(&mut response))
            .await
            .expect("the server closes the connection without waiting out the drain")
            .ok();
        assert!(
            response.is_empty(),
            "{:?}",
            String::from_utf8_lossy(&response)
        );
        tokio::time::timeout(Duration::from_secs(3), server)
            .await
            .expect("the listener returns without waiting out the drain")
            .unwrap();
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "{:?}",
            started.elapsed()
        );
    }

    /// An HTTP/2 request carries a bearer far past hyper's default 16 KiB
    /// header list: a patron's CWT naming many Patreon memberships, with a
    /// DeviceCheck CWT as large beside it. Headers past `MAX_HEADER_LIST_BYTES` are
    /// still refused.
    #[tokio::test]
    async fn tls_listener_takes_large_headers_over_h2() {
        let (port, cert) = spawn_listener().await;
        let client = reqwest::Client::builder()
            .use_rustls_tls()
            .add_root_certificate(reqwest::Certificate::from_der(&cert).unwrap())
            .http2_prior_knowledge()
            .build()
            .unwrap();
        let send = |bearer_bytes: usize| {
            client
                .get(format!("https://localhost:{port}/healthz"))
                .header(
                    "authorization",
                    format!("Bearer {}", "a".repeat(bearer_bytes)),
                )
                .header("x-entity-token", "b".repeat(64 * 1024))
                .send()
        };
        let r = send(64 * 1024).await.expect("a 64 KiB bearer is accepted");
        assert_eq!(r.version(), reqwest::Version::HTTP_2);
        assert_eq!(r.status(), reqwest::StatusCode::OK);
        let over = send(MAX_HEADER_LIST_BYTES as usize).await;
        assert!(
            over.is_err() || !over.unwrap().status().is_success(),
            "headers over the limit must be refused"
        );
    }
}

#[cfg(test)]
mod tls_version_tests {
    use super::*;
    use tokio_rustls::TlsConnector;

    /// Handshakes a client limited to `client_versions` against the listener
    /// config; returns the negotiated version.
    async fn handshake(
        allow_tls12: bool,
        client_versions: &[&'static rustls::SupportedProtocolVersion],
    ) -> Result<rustls::ProtocolVersion, std::io::Error> {
        modules::tls_profile::install_default_provider().unwrap();
        let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert = ck.cert.der().clone();
        let key = rustls::pki_types::PrivateKeyDer::Pkcs8(
            rustls::pki_types::PrivatePkcs8KeyDer::from(ck.key_pair.serialize_der()),
        );
        let server = rustls_server_config(vec![cert.clone()], key, allow_tls12).unwrap();

        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert).unwrap();
        let client = rustls::ClientConfig::builder_with_protocol_versions(client_versions)
            .with_root_certificates(roots)
            .with_no_client_auth();

        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let acceptor = TlsAcceptor::from(Arc::new(server));
        let server_task = tokio::spawn(async move { acceptor.accept(server_io).await.is_ok() });
        let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
        let result = TlsConnector::from(Arc::new(client))
            .connect(name, client_io)
            .await
            .map(|s| s.get_ref().1.protocol_version().unwrap());
        let _ = server_task.await;
        result
    }

    #[tokio::test]
    async fn listener_negotiates_tls13() {
        let v = handshake(false, &[&rustls::version::TLS13]).await.unwrap();
        assert_eq!(v, rustls::ProtocolVersion::TLSv1_3);
    }

    #[tokio::test]
    async fn listener_refuses_a_tls12_only_client() {
        let err = handshake(false, &[&rustls::version::TLS12])
            .await
            .unwrap_err();
        let tls = err
            .get_ref()
            .and_then(|e| e.downcast_ref::<rustls::Error>())
            .unwrap_or_else(|| panic!("not a TLS error: {err:?}"));
        assert_eq!(
            tls,
            &rustls::Error::AlertReceived(rustls::AlertDescription::ProtocolVersion)
        );
    }

    #[tokio::test]
    async fn rollback_admits_tls12_and_still_prefers_tls13() {
        let v = handshake(true, &[&rustls::version::TLS12]).await.unwrap();
        assert_eq!(v, rustls::ProtocolVersion::TLSv1_2);
        let v = handshake(true, &[&rustls::version::TLS13, &rustls::version::TLS12])
            .await
            .unwrap();
        assert_eq!(v, rustls::ProtocolVersion::TLSv1_3);
    }
}

#[cfg(test)]
mod tests {
    use std::error::Error;

    use super::*;

    /// A store that accepts the connection and never answers.
    #[tokio::test]
    async fn a_dynamodb_call_ends() {
        let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", silent.local_addr().unwrap());
        let db = dynamodb_client(Some(&url), "Test").await;
        let call = db.describe_table().table_name("t").send();
        let ended = tokio::time::timeout(std::time::Duration::from_secs(8), call).await;
        assert!(ended.expect("an answer").is_err());
    }

    #[tokio::test]
    async fn test_ephemeral_key_pair_and_custom_ecdh() {
        // A server key pair, and an ephemeral client key pair
        let secret_key = SecretKey::generate();
        let client_private_key = EphemeralSecret::generate();
        let client_public_key = PublicKey::from(&client_private_key);
        // Serialize the client public key
        let client_public_key_compressed = client_public_key.to_sec1_point(true);
        let client_public_key_bytes = client_public_key_compressed.as_bytes().to_vec();

        // The library's key agreement, from the server's side
        let shared_secret = p256::ecdh::diffie_hellman(
            secret_key.to_nonzero_scalar(),
            client_public_key.as_affine(),
        );
        let key_agreement_secret = hex::encode(shared_secret.raw_secret_bytes());

        // Deserialize the public key of client
        let public_key = PublicKey::from_sec1_bytes(&client_public_key_bytes)
            .expect("Error deserializing client public key");

        // Run custom ECDH
        let result = custom_ecdh(&secret_key, &public_key).expect("Error performing ECDH");

        let computed_secret = hex::encode(result);
        // println!("Computed shared secret: {}", computed_secret);

        assert_eq!(
            key_agreement_secret, computed_secret,
            "Key agreement secret does not match with computed shared secret."
        );
    }

    #[test]
    fn test_ecdh_known_values() -> Result<(), Box<dyn Error>> {
        // These are example values and should be replaced with actual test vectors
        // kas_private_key_bytes
        let server_private = "472c179ab235274ecb6678bcc5aa0a8578fc59b7431dd8dd37adbeb60c637618";
        let server_public = "03689f8463a91340e347847414f5ef67a6013ab7236b2229c70b717974ee74eb6c";
        // tdf_ephemeral_key
        let client_public = "02c8eee0d2c24780cbc29169739acc68904bdee3c0553d5ec1183ba476942de686";
        // kas_private_key_bytes
        let private_key_bytes = hex::decode(server_private).unwrap();
        // tdf_ephemeral_public_key
        let public_key_bytes = hex::decode(client_public).unwrap();
        // dek_shared_secret - from swift client
        // let expected_shared_secret = "0c53a5afa08acf1f2000cd9c050d35eca472d625a010146991aed9da05114e3b";
        let expected_shared_secret =
            "d5da0342ae4458cece9b3eb2d253c6212e9612ab9f8c9a4249ee4c9c59ccda13";

        let client_public_key = PublicKey::from_sec1_bytes(&public_key_bytes).unwrap();
        let kas_private_key_option: Option<[u8; 32]> = private_key_bytes.clone().try_into().ok();
        let kas_private_key_array = match kas_private_key_option {
            Some(array) => array,
            None => {
                return Err(Box::new(std::io::Error::other(
                    "Could not convert to array.",
                )));
            }
        };
        let server_secret_key = SecretKey::from_bytes(&kas_private_key_array.into())
            .map_err(|_| "Invalid private key")
            .ok();
        let server_secret_key = server_secret_key.unwrap();

        let server_public_key = server_secret_key.public_key();
        let compressed_public_key = server_public_key.to_sec1_point(true);
        let compressed_public_key_bytes = compressed_public_key.as_bytes();
        // println!("KAS Public Key Hex: {}", hex::encode(compressed_public_key_bytes));
        assert_eq!(hex::encode(compressed_public_key_bytes), server_public);

        let result = custom_ecdh(&server_secret_key, &client_public_key).unwrap();
        assert_eq!(hex::encode(result), expected_shared_secret);
        Ok(())
    }
}
