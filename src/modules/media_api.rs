/// Media-specific API endpoints for FairPlay DRM
///
/// Provides dedicated endpoints for streaming media key delivery,
/// session management, and rental window tracking.
use crate::modules::fairplay::MediaProtocol;
use crate::modules::http_rewrap::RewrapState;
use crate::modules::license::LicenseError;
use crate::modules::license::issuer::{IssueError, IssuedLicense, LicenseContentType};
use crate::modules::license::person_token::Person;
use crate::modules::license::tdf_policy::{CheckedPolicy, ComponentKind, PolicyKeys};
use axum::{
    Json, async_trait,
    extract::{FromRequestParts, Path, State},
    http::{StatusCode, request::Parts},
    response::{IntoResponse, Response},
};
use base64::Engine;
use chrono::Utc;
use nanotdf::{error, info, warn};
#[cfg(test)]
use p256::elliptic_curve::Generate;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use uuid::Uuid;

// Constants for input validation
const MAX_MANIFEST_SIZE: usize = 2 * 1024 * 1024;
const MAX_SPC_DATA_SIZE: usize = 64 * 1024; // 64KB max for SPC data
use crate::modules::license::key_envelope::MAX_ENCRYPTED_PAYLOAD;
/// The key-request body limit: room for a base64 manifest and a base64
/// key-envelope payload. Only read once the person token has verified.
pub const MAX_KEY_REQUEST_BODY: usize = 6 * 1024 * 1024;

// Re-import session manager types
use crate::media_metrics::{
    KeyRequestResult, MediaEvent, MediaMetrics, RequestTimer, SessionEndReason,
};
use crate::session_manager::{PlaybackSession, SessionManager, SessionState};

/// Shared state for media API endpoints
pub struct MediaApiState {
    pub rewrap_state: Arc<RewrapState>,
    pub session_manager: Arc<SessionManager>,
    pub media_metrics: Arc<MediaMetrics>,
    /// Pre-loaded FairPlay certificate (.bin) bytes for client certificate fetching.
    /// Loaded once at startup; serving from memory avoids per-request disk I/O.
    pub fairplay_certificate_data: Option<Arc<Vec<u8>>>,
    /// Verifies the viewer's passkey CWT on every /media/v1 call except /certificate.
    pub person_tokens: Arc<crate::modules::license::person_token::PersonTokenVerifier>,
    /// None → FairPlay key requests fail closed with 503.
    pub license: Option<Arc<crate::modules::license::config::LicenseAuthz>>,
    /// None when the fairplay feature is off.
    pub issuer: Option<Arc<dyn crate::modules::license::issuer::LicenseIssuer>>,
    /// Active takedowns by policy uuid (moderation). None when takedowns are
    /// off: key release does not check.
    pub takedowns: Option<Arc<crate::modules::moderation::takedown::TakedownList>>,
}

// ==================== Request/Response Types ====================

/// Unknown JSON fields (the old `userId`, `tdfWrappedKey` and `chain*`
/// fields) are ignored, so old clients still parse.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MediaKeyRequest {
    pub session_id: String,
    pub asset_id: String,
    pub segment_index: Option<u32>,
    // TDF3 fields (detected only to refuse them)
    pub client_public_key: Option<String>, // PEM format (for TDF3)
    pub nanotdf_header: Option<String>,    // Base64-encoded (for TDF3)
    // FairPlay fields
    pub spc_data: Option<String>, // Base64-encoded (for FairPlay)
    /// Base64-encoded manifest.json from Standard TDF (required for FairPlay)
    pub tdf_manifest: Option<String>,
    /// Base64 encrypted 0.payload for the OpenTDF FairPlay key-envelope profile.
    pub tdf_payload: Option<String>,
    /// Profile v2 (arkavo-ios ADR-0055): the component whose key is
    /// requested, e.g. "video". Required for v2 manifests, ignored for v1.
    pub component: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MediaKeyResponse {
    pub session_public_key: String, // PEM format
    pub wrapped_key: String,        // Base64 (nonce + encrypted DEK)
    pub status: String,             // "success" or "denied"
    pub metadata: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionStartRequest {
    /// Ignored: the session is keyed by the verified token `sub`. Still
    /// accepted so old clients parse.
    #[serde(rename = "userId", default)]
    pub _user_id: String,
    pub asset_id: String,
    pub protocol: Option<MediaProtocol>, // Auto-detected if not specified
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionStartResponse {
    pub session_id: String,
    pub status: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionHeartbeatRequest {
    pub state: Option<String>, // "playing", "paused", "stopped"
    pub segment_index: Option<u32>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionHeartbeatResponse {
    pub status: String,
    pub last_heartbeat: i64,
}

#[derive(Debug, Serialize)]
pub struct ErrorResponse {
    pub error: String,
    pub message: String,
    /// A machine reason, `content_removed` (a takedown) or `assessment_refused`. Absent,
    /// not null, on every other error, so shipped viewers decode as before.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl IntoResponse for ErrorResponse {
    fn into_response(self) -> Response {
        let status = match self.error.as_str() {
            "authentication_failed" => StatusCode::UNAUTHORIZED,
            "policy_denied" => StatusCode::FORBIDDEN,
            "session_not_found" => StatusCode::NOT_FOUND,
            "concurrency_limit" => StatusCode::TOO_MANY_REQUESTS,
            "invalid_request" => StatusCode::BAD_REQUEST,
            "forbidden" => StatusCode::FORBIDDEN,
            "service_unavailable" => StatusCode::SERVICE_UNAVAILABLE,
            _ => StatusCode::INTERNAL_SERVER_ERROR,
        };
        (status, Json(self)).into_response()
    }
}

impl From<LicenseError> for ErrorResponse {
    fn from(e: LicenseError) -> Self {
        ErrorResponse {
            error: e.error_code().to_string(),
            message: e.reason().to_string(),
            reason: e.machine_reason().map(str::to_string),
        }
    }
}

// ==================== Helper Functions ====================

/// Detect protocol from request payload
fn detect_protocol(payload: &MediaKeyRequest) -> Option<MediaProtocol> {
    if payload.spc_data.is_some() {
        Some(MediaProtocol::FairPlay)
    } else if payload.nanotdf_header.is_some() && payload.client_public_key.is_some() {
        Some(MediaProtocol::TDF3)
    } else {
        None
    }
}

/// What one license request issues. Holds a content key: never log it.
struct LicenseTerms {
    key: [u8; 16],
    iv: [u8; 16],
    content_type: LicenseContentType,
    /// The SDK `asset-id`; under profile v2 also what the SPC's must be.
    asset_id: String,
    /// Profile v2 refuses an SPC asset id other than `asset_id`; v1 logs it.
    exact_spc_asset_id: bool,
}

/// Profile v1 issues the first 16 bytes of its one DEK as `uhd` under the
/// bare policy uuid, and ignores `component`. Profile v2 (ADR-0055 §7 step 4)
/// needs `assetId` to be the policy uuid and `component` to name one of the
/// package's components, and issues that component's key under its kind's
/// content type as `<policy uuid>/<id>`.
fn select_terms(
    policy: &CheckedPolicy,
    payload: &MediaKeyRequest,
    session_asset_id: &str,
) -> Result<LicenseTerms, LicenseError> {
    // A key-envelope session is started for the policy uuid, which the
    // envelope authenticates as its `contentKeyId` (arkavo-rs#89).
    // The policy uuid is lowercase; the client may have written it in either case.
    if policy.session_bound && !session_asset_id.eq_ignore_ascii_case(&policy.policy_uuid) {
        return Err(LicenseError::Forbidden(
            "session was started for another asset",
        ));
    }
    match &policy.keys {
        PolicyKeys::Single { dek, content_iv } => {
            let mut key = [0u8; 16];
            key.copy_from_slice(&dek[..16]);
            Ok(LicenseTerms {
                key,
                iv: *content_iv,
                content_type: LicenseContentType::Uhd,
                asset_id: policy.policy_uuid.clone(),
                exact_spc_asset_id: false,
            })
        }
        PolicyKeys::Components(components) => {
            if !payload.asset_id.eq_ignore_ascii_case(&policy.policy_uuid) {
                return Err(LicenseError::Forbidden("assetId is not the policy uuid"));
            }
            let id = payload
                .component
                .as_deref()
                .ok_or(LicenseError::Forbidden("component is required"))?;
            let component = components
                .iter()
                .find(|c| c.id == id)
                .ok_or(LicenseError::Forbidden("unknown component"))?;
            Ok(LicenseTerms {
                key: component.key,
                iv: component.content_iv,
                content_type: match component.kind {
                    ComponentKind::Video => LicenseContentType::Uhd,
                    ComponentKind::Audio => LicenseContentType::Audio,
                },
                asset_id: format!("{}/{}", policy.policy_uuid, component.id),
                exact_spc_asset_id: true,
            })
        }
    }
}

/// Authorize and issue a FairPlay license: TDF manifest check, the request's
/// component and identities (profile v2), platform decision for the person,
/// then a leased CKC under the component's terms (arkavo-ios ADR-0055 §7).
/// `session_asset_id` is the owned session's asset id.
pub async fn authorize_license(
    state: &MediaApiState,
    person: &Person,
    payload: &MediaKeyRequest,
    session_asset_id: &str,
    rid: &str,
) -> Result<IssuedLicense, LicenseError> {
    let license = state
        .license
        .as_ref()
        .ok_or(LicenseError::Unavailable("licensing not configured"))?;
    let issuer = state
        .issuer
        .as_ref()
        .ok_or(LicenseError::Unavailable("FairPlay not available"))?;
    let manifest_b64 = payload
        .tdf_manifest
        .as_deref()
        .ok_or(LicenseError::BadRequest("tdfManifest is required"))?;
    if manifest_b64.len() > MAX_MANIFEST_SIZE.div_ceil(3) * 4 {
        return Err(LicenseError::BadRequest("tdfManifest too large"));
    }
    let manifest = base64::engine::general_purpose::STANDARD
        .decode(manifest_b64)
        .map_err(|_| LicenseError::BadRequest("tdfManifest is not base64"))?;
    if manifest.len() > MAX_MANIFEST_SIZE {
        return Err(LicenseError::BadRequest("tdfManifest too large"));
    }
    let spc_b64 = payload
        .spc_data
        .as_deref()
        .ok_or(LicenseError::BadRequest("spcData is required"))?;
    if spc_b64.len() > MAX_SPC_DATA_SIZE * 4 / 3 {
        return Err(LicenseError::BadRequest("spcData too large"));
    }
    let spc = base64::engine::general_purpose::STANDARD
        .decode(spc_b64)
        .map_err(|_| LicenseError::BadRequest("spcData is not base64"))?;

    let encrypted_payload = payload
        .tdf_payload
        .as_deref()
        .map(|encoded| {
            if encoded.len() > MAX_ENCRYPTED_PAYLOAD.div_ceil(3) * 4 {
                return Err(LicenseError::BadRequest("tdfPayload too large"));
            }
            base64::engine::general_purpose::STANDARD
                .decode(encoded)
                .map_err(|_| LicenseError::BadRequest("tdfPayload is not base64"))
        })
        .transpose()?;

    // Every manifest refusal reaches the client as one generic reason, so the
    // endpoint is not an oracle for which check failed. The specific reason
    // (a static string, never key material) is logged here.
    // RSA unwrap, AES-GCM over up to 2 MiB and JSON scans: off the async
    // workers, so a key request does not stall unrelated traffic.
    let rsa = state.rewrap_state.kas_rsa_private_key.clone();
    let envelope_keys = license.envelope_keys.clone();
    let kas_urls = license.kas_urls.clone();
    let policy = tokio::task::spawn_blocking(move || {
        crate::modules::license::tdf_policy::check_manifest_with_payload(
            &manifest,
            encrypted_payload.as_deref(),
            rsa.as_ref(),
            envelope_keys.as_deref(),
            &kas_urls,
        )
    })
    .await
    .map_err(|_| LicenseError::Unavailable("manifest check failed"))?
    .map_err(|e| {
        warn!("license {rid}: manifest refused: {}", e.reason());
        match e {
            LicenseError::Forbidden(_) => LicenseError::Forbidden("manifest refused"),
            other => other,
        }
    })?;
    // A takedown, looked up by the verified policy uuid (already lowercase)
    // and policy bindings in memory (no I/O), before the platform decision.
    if state
        .takedowns
        .as_ref()
        .is_some_and(|t| t.refuses(&policy.policy_uuid, &policy.policy_bindings))
    {
        info!(
            "license {rid}: refused takedown policy={}",
            policy.policy_uuid
        );
        return Err(crate::modules::license::CONTENT_REMOVED);
    }
    // A v2 request without a component, naming another, or for another asset
    // is refused like a bad manifest, before the platform decision.
    let terms = select_terms(&policy, payload, session_asset_id).map_err(|e| {
        warn!("license {rid}: manifest refused: {}", e.reason());
        LicenseError::Forbidden("manifest refused")
    })?;
    if let Some(assessment) = &license.assessment {
        assessment
            .check(&policy, &license.pdp)
            .await
            .map_err(|e| match e {
                LicenseError::Forbidden(reason) => {
                    warn!("license {rid}: assessment refused: {reason}");
                    crate::modules::license::ASSESSMENT_REFUSED
                }
                other => {
                    warn!("license {rid}: assessment unavailable: {}", other.reason());
                    other
                }
            })?;
    }
    // Same for the platform: an explicit deny and a bad-input refusal (e.g. an
    // unknown attribute) look identical to the client; 503s pass through.
    license
        .pdp
        .decide(&person.token, &policy.policy_uuid, &policy.fqns, rid)
        .await
        .map_err(|e| {
            warn!("license {rid}: platform decision refused: {}", e.reason());
            match e {
                LicenseError::Forbidden(_) => LicenseError::Forbidden("platform refused"),
                other => other,
            }
        })?;

    let issued = issuer
        .issue(
            spc,
            terms.key,
            terms.iv,
            &terms.asset_id,
            terms.content_type,
            license.lease_secs,
        )
        .await
        .map_err(|e| match e {
            IssueError::MalformedSpc(detail) => {
                warn!("license {rid}: FairPlay SDK refused a malformed SPC: {detail}");
                LicenseError::BadRequest("spcData is malformed")
            }
            IssueError::Sdk(detail) => {
                error!("license {rid}: FairPlay SDK failed: {detail}");
                LicenseError::Unavailable("FairPlay license service unavailable")
            }
        })?;
    if !issued
        .spc_asset_id
        .as_deref()
        .is_some_and(|spc| spc_asset_id_matches(spc, &terms.asset_id))
    {
        if terms.exact_spc_asset_id {
            // The SDK reads the SPC's asset id in the call that makes the CKC,
            // so the CKC exists here; it is dropped, never returned.
            warn!("license {rid}: manifest refused: SPC asset id does not name the component");
            return Err(LicenseError::Forbidden("manifest refused"));
        }
        warn!("license {rid}: SPC asset id does not match the policy uuid");
    }
    // Both fields are the service's own, not the client's: the SDK asset id is
    // the policy uuid (v1) or `<uuid>/<id>` (v2). Never the SPC's asset id.
    info!(
        "license {rid}: issued asset_id={} content_type={}",
        terms.asset_id,
        terms.content_type.sdk_name()
    );
    Ok(issued)
}

/// Whether the SPC's asset id names `expected` (`<uuid>` or `<uuid>/<id>`,
/// the uuid lowercase): the 36-byte uuid compared without case, so a client
/// that copied an uppercase uuid from its manifest still matches, and the rest
/// exactly.
fn spc_asset_id_matches(spc: &str, expected: &str) -> bool {
    match (
        spc.get(..36),
        spc.get(36..),
        expected.get(..36),
        expected.get(36..),
    ) {
        (Some(su), Some(sr), Some(eu), Some(er)) => su.eq_ignore_ascii_case(eu) && sr == er,
        _ => spc == expected,
    }
}

async fn require_owned_session(
    state: &MediaApiState,
    session_id: &str,
    person: &Person,
) -> Result<PlaybackSession, LicenseError> {
    match state.session_manager.get_session(session_id).await {
        Ok(Some(s)) if s.user_id == person.sub => Ok(s),
        Ok(_) => Err(LicenseError::Forbidden(
            "session not found for this subject",
        )),
        Err(_) => Err(LicenseError::Unavailable("session store unavailable")),
    }
}

/// The viewer, verified from the headers alone. As an extractor ahead of
/// `Json`, it refuses an unauthenticated request before its body is read.
pub struct VerifiedPerson(pub Person);

#[async_trait]
impl FromRequestParts<Arc<MediaApiState>> for VerifiedPerson {
    type Rejection = ErrorResponse;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &Arc<MediaApiState>,
    ) -> Result<Self, Self::Rejection> {
        Ok(VerifiedPerson(
            state
                .person_tokens
                .verify(&parts.headers, Utc::now().timestamp())
                .await?,
        ))
    }
}

// ==================== API Handlers ====================

/// POST /media/v1/key-request
/// FairPlay license delivery: person token → owned session → TDF policy →
/// platform decision → leased CKC. TDF3 media keys are refused.
pub async fn media_key_request(
    State(state): State<Arc<MediaApiState>>,
    VerifiedPerson(person): VerifiedPerson,
    Json(payload): Json<MediaKeyRequest>,
) -> Result<Json<MediaKeyResponse>, ErrorResponse> {
    let timer = RequestTimer::start();
    let rid = Uuid::new_v4().to_string();
    match detect_protocol(&payload) {
        Some(MediaProtocol::FairPlay) => {}
        Some(MediaProtocol::TDF3) => {
            return Err(LicenseError::Forbidden(
                "TDF3 media keys are disabled pending policy enforcement",
            )
            .into());
        }
        None => return Err(LicenseError::BadRequest("spcData is required").into()),
    }
    let session = require_owned_session(&state, &payload.session_id, &person).await?;
    if session.protocol != MediaProtocol::FairPlay {
        return Err(LicenseError::BadRequest("session protocol is not fairplay").into());
    }
    // A key request (including AVFoundation lease renewal) keeps the session
    // alive, as the old validate_session did; phase 2 adds explicit heartbeats.
    state
        .session_manager
        .heartbeat(&payload.session_id, None, payload.segment_index)
        .await
        .map_err(|e| match e {
            crate::session_manager::SessionManagerError::SessionNotFound => {
                LicenseError::Forbidden("session not found for this subject")
            }
            _ => LicenseError::Unavailable("session store unavailable"),
        })?;
    let result = authorize_license(&state, &person, &payload, &session.asset_id, &rid).await;
    let outcome = match &result {
        Ok(_) => KeyRequestResult::Success,
        Err(LicenseError::Forbidden(_)) => KeyRequestResult::PolicyDenied,
        Err(LicenseError::Unauthenticated(_)) => KeyRequestResult::AuthenticationFailed,
        Err(_) => KeyRequestResult::InvalidRequest,
    };
    if let Err(e) = &result {
        info!(
            "license {rid}: refused {} ({})",
            e.status().as_u16(),
            e.reason()
        );
    }
    let event = MediaEvent::KeyRequest {
        session_id: payload.session_id.clone(),
        user_id: person.sub.clone(),
        asset_id: payload.asset_id.clone(),
        segment_index: payload.segment_index,
        result: outcome,
        latency_ms: timer.elapsed_ms(),
        timestamp: Utc::now().timestamp(),
    };
    state.media_metrics.publish_event(event.clone()).await;
    state.media_metrics.log_event(&event);
    let issued = result?;
    Ok(Json(MediaKeyResponse {
        session_public_key: String::new(),
        wrapped_key: base64::engine::general_purpose::STANDARD.encode(&issued.ckc),
        status: "success".to_string(),
        metadata: Some(serde_json::json!({
            "protocol": "fairplay",
            "lease_seconds": state.license.as_ref().map(|l| l.lease_secs),
        })),
    }))
}

/// GET /media/v1/certificate
/// Serve the FairPlay Streaming certificate for client SPC generation
pub async fn fairplay_certificate(
    State(state): State<Arc<MediaApiState>>,
) -> Result<Response, ErrorResponse> {
    let cert_data = state.fairplay_certificate_data.as_ref().ok_or_else(|| {
        warn!("FairPlay certificate requested but not configured");
        ErrorResponse {
            error: "not_configured".to_string(),
            message: "FairPlay certificate not configured".to_string(),
            reason: None,
        }
    })?;

    info!("FairPlay certificate served ({} bytes)", cert_data.len());

    Ok((
        StatusCode::OK,
        [
            (axum::http::header::CONTENT_TYPE, "application/octet-stream"),
            (axum::http::header::CACHE_CONTROL, "public, max-age=86400"),
        ],
        cert_data.as_ref().clone(),
    )
        .into_response())
}

/// The current key-envelope wrapping key, for producers.
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EnvelopeKeyResponse {
    /// Write this as the key access object's `kid`.
    pub kid: String,
    /// `ML-KEM-1024` (`mlkem-wrapped`), or `RSA-OAEP` (SHA-1) before the
    /// ML-KEM cutover.
    pub alg: String,
    /// SubjectPublicKeyInfo PEM.
    pub public_key: String,
}

/// GET /media/v1/envelope-key
/// The public half of the current KSM-only envelope key and its `kid`.
/// Public, like the FairPlay certificate: it only lets a producer wrap a
/// DEK that arks alone can unwrap (arkavo-rs#89).
pub async fn envelope_key(
    State(state): State<Arc<MediaApiState>>,
) -> Result<Response, ErrorResponse> {
    let keys = state
        .license
        .as_ref()
        .and_then(|l| l.envelope_keys.as_ref())
        .ok_or(LicenseError::Unavailable(
            "key-envelope profile not configured",
        ))?;
    let public_key = keys.current_public_pem().map_err(|e| {
        error!("envelope key: {e}");
        ErrorResponse::from(LicenseError::Unavailable("envelope key unavailable"))
    })?;
    let body = EnvelopeKeyResponse {
        kid: keys.current_kid().to_string(),
        alg: keys.current_alg().to_string(),
        public_key,
    };
    Ok((
        StatusCode::OK,
        // Short: after a rotation producers pick up the new key quickly.
        [(axum::http::header::CACHE_CONTROL, "public, max-age=300")],
        Json(body),
    )
        .into_response())
}

/// POST /media/v1/session/start
/// Initialize a new playback session
pub async fn session_start(
    State(state): State<Arc<MediaApiState>>,
    headers: axum::http::HeaderMap,
    Json(payload): Json<SessionStartRequest>,
) -> Result<Json<SessionStartResponse>, ErrorResponse> {
    let person = state
        .person_tokens
        .verify(&headers, Utc::now().timestamp())
        .await?;
    // A hint only: `assetId` is the caller's text here. Key release, on the
    // verified policy uuid, is the check that enforces a takedown.
    if let Some(t) = &state.takedowns
        && let Some(policy_uuid) =
            crate::modules::license::tdf_policy::hyphenated_uuid(&payload.asset_id)
                .and_then(|u| t.taken_down(&u))
    {
        info!("session start refused: takedown policy={policy_uuid}");
        return Err(crate::modules::license::CONTENT_REMOVED.into());
    }
    // Generate cryptographically secure session ID with UUID v4
    let session_id = format!("{}:{}:{}", person.sub, payload.asset_id, Uuid::new_v4());

    // Default to TDF3 for backwards compatibility if protocol not specified
    let protocol = payload.protocol.unwrap_or(MediaProtocol::TDF3);

    let session = PlaybackSession {
        session_id: session_id.clone(),
        user_id: person.sub.clone(),
        asset_id: payload.asset_id.clone(),
        protocol,
        segment_index: None,
        state: SessionState::Starting,
        start_timestamp: Utc::now().timestamp(),
        first_play_timestamp: None,
        last_heartbeat_timestamp: Utc::now().timestamp(),
        c2pa_metadata: None, // C2PA metadata populated during key requests
    };

    match state.session_manager.create_session(session.clone()).await {
        Ok(_) => {
            // Publish session start event
            let event = MediaEvent::SessionStart {
                session_id: session_id.clone(),
                user_id: person.sub.clone(),
                asset_id: payload.asset_id.clone(),
                timestamp: Utc::now().timestamp(),
            };
            state.media_metrics.publish_event(event.clone()).await;
            state.media_metrics.log_event(&event);

            Ok(Json(SessionStartResponse {
                session_id,
                status: "started".to_string(),
            }))
        }
        Err(e) => {
            error!("Failed to create session: {}", e);

            // Check if concurrency limit error
            if let crate::session_manager::SessionManagerError::ConcurrencyLimitExceeded {
                current,
                max,
            } = e
            {
                let event = MediaEvent::ConcurrencyLimit {
                    user_id: person.sub.clone(),
                    current_streams: current,
                    max_streams: max,
                    timestamp: Utc::now().timestamp(),
                };
                state.media_metrics.publish_event(event.clone()).await;
                state.media_metrics.log_event(&event);

                return Err(ErrorResponse {
                    error: "concurrency_limit".to_string(),
                    message: format!(
                        "Maximum concurrent streams ({}) exceeded. Current: {}",
                        max, current
                    ),
                    reason: None,
                });
            }

            Err(LicenseError::Unavailable("session store unavailable").into())
        }
    }
}

/// POST /media/v1/session/{session_id}/heartbeat
/// Update session activity
pub async fn session_heartbeat(
    State(state): State<Arc<MediaApiState>>,
    Path(session_id): Path<String>,
    headers: axum::http::HeaderMap,
    Json(payload): Json<SessionHeartbeatRequest>,
) -> Result<Json<SessionHeartbeatResponse>, ErrorResponse> {
    let person = state
        .person_tokens
        .verify(&headers, Utc::now().timestamp())
        .await?;
    require_owned_session(&state, &session_id, &person).await?;
    // Parse state string
    let session_state = payload.state.as_ref().and_then(|s| match s.as_str() {
        "playing" => Some(SessionState::Playing),
        "paused" => Some(SessionState::Paused),
        "stopped" => Some(SessionState::Stopped),
        _ => None,
    });

    match state
        .session_manager
        .heartbeat(&session_id, session_state, payload.segment_index)
        .await
    {
        Ok(session) => Ok(Json(SessionHeartbeatResponse {
            status: "ok".to_string(),
            last_heartbeat: session.last_heartbeat_timestamp,
        })),
        // The session was owned a moment ago; it can still expire in between.
        Err(crate::session_manager::SessionManagerError::SessionNotFound) => Err(ErrorResponse {
            error: "session_not_found".to_string(),
            message: "session not found".to_string(),
            reason: None,
        }),
        Err(e) => {
            error!("Session heartbeat failed: {}", e);
            Err(LicenseError::Unavailable("session store unavailable").into())
        }
    }
}

/// DELETE /media/v1/session/{session_id}
/// Terminate a playback session
pub async fn session_terminate(
    State(state): State<Arc<MediaApiState>>,
    Path(session_id): Path<String>,
    headers: axum::http::HeaderMap,
) -> Result<StatusCode, ErrorResponse> {
    let person = state
        .person_tokens
        .verify(&headers, Utc::now().timestamp())
        .await?;
    require_owned_session(&state, &session_id, &person).await?;
    // Get session info before terminating
    if let Ok(Some(session)) = state.session_manager.get_session(&session_id).await {
        let duration = Utc::now().timestamp() - session.start_timestamp;

        // Publish session end event
        let event = MediaEvent::SessionEnd {
            session_id: session_id.clone(),
            user_id: session.user_id.clone(),
            asset_id: session.asset_id.clone(),
            duration_seconds: duration,
            reason: SessionEndReason::UserTerminated,
            timestamp: Utc::now().timestamp(),
        };
        state.media_metrics.publish_event(event.clone()).await;
        state.media_metrics.log_event(&event);
    }

    match state.session_manager.terminate_session(&session_id).await {
        Ok(_) => Ok(StatusCode::NO_CONTENT),
        Err(e) => {
            error!("Failed to terminate session: {}", e);
            Err(LicenseError::Unavailable("session store unavailable").into())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_detect_protocol_tdf3() {
        let request = MediaKeyRequest {
            session_id: "test-session".to_string(),
            asset_id: "test-asset".to_string(),
            segment_index: Some(0),
            client_public_key: Some(
                "-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----".to_string(),
            ),
            nanotdf_header: Some("base64header".to_string()),
            spc_data: None,
            tdf_manifest: None,
            tdf_payload: None,
            component: None,
        };

        assert_eq!(detect_protocol(&request), Some(MediaProtocol::TDF3));
    }

    #[test]
    fn test_detect_protocol_fairplay() {
        let request = MediaKeyRequest {
            session_id: "test-session".to_string(),
            asset_id: "test-asset".to_string(),
            segment_index: Some(0),
            client_public_key: None,
            nanotdf_header: None,
            spc_data: Some("base64spc".to_string()),
            tdf_manifest: None,
            tdf_payload: None,
            component: None,
        };

        assert_eq!(detect_protocol(&request), Some(MediaProtocol::FairPlay));
    }

    #[test]
    fn test_detect_protocol_fairplay_with_tdf_manifest() {
        // FairPlay with Standard TDF manifest should still detect as FairPlay
        let request = MediaKeyRequest {
            session_id: "test-session".to_string(),
            asset_id: "test-asset".to_string(),
            segment_index: Some(0),
            client_public_key: None,
            nanotdf_header: None,
            spc_data: Some("base64spc".to_string()),
            tdf_manifest: Some("base64manifest".to_string()),
            tdf_payload: None,
            component: None,
        };

        assert_eq!(detect_protocol(&request), Some(MediaProtocol::FairPlay));
    }

    #[test]
    fn test_detect_protocol_invalid_missing_all_fields() {
        let request = MediaKeyRequest {
            session_id: "test-session".to_string(),
            asset_id: "test-asset".to_string(),
            segment_index: Some(0),
            client_public_key: None,
            nanotdf_header: None,
            spc_data: None,
            tdf_manifest: None,
            tdf_payload: None,
            component: None,
        };

        assert_eq!(detect_protocol(&request), None);
    }

    #[test]
    fn test_detect_protocol_invalid_incomplete_tdf3() {
        // Missing nanotdf_header
        let request = MediaKeyRequest {
            session_id: "test-session".to_string(),
            asset_id: "test-asset".to_string(),
            segment_index: Some(0),
            client_public_key: Some("pubkey".to_string()),
            nanotdf_header: None,
            spc_data: None,
            tdf_manifest: None,
            tdf_payload: None,
            component: None,
        };

        assert_eq!(detect_protocol(&request), None);
    }

    #[test]
    fn test_error_response_status_codes() {
        let auth_error = ErrorResponse {
            error: "authentication_failed".to_string(),
            message: "Auth failed".to_string(),
            reason: None,
        };
        let response = auth_error.into_response();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

        let policy_error = ErrorResponse {
            error: "policy_denied".to_string(),
            message: "Policy denied".to_string(),
            reason: None,
        };
        let response = policy_error.into_response();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);

        let not_found_error = ErrorResponse {
            error: "session_not_found".to_string(),
            message: "Not found".to_string(),
            reason: None,
        };
        let response = not_found_error.into_response();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);

        let rate_limit_error = ErrorResponse {
            error: "concurrency_limit".to_string(),
            message: "Too many".to_string(),
            reason: None,
        };
        let response = rate_limit_error.into_response();
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);

        let bad_request_error = ErrorResponse {
            error: "invalid_request".to_string(),
            message: "Bad request".to_string(),
            reason: None,
        };
        let response = bad_request_error.into_response();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);

        let forbidden_error = ErrorResponse {
            error: "forbidden".to_string(),
            message: "Forbidden".to_string(),
            reason: None,
        };
        assert_eq!(
            forbidden_error.into_response().status(),
            StatusCode::FORBIDDEN
        );

        let unavailable_error = ErrorResponse {
            error: "service_unavailable".to_string(),
            message: "Unavailable".to_string(),
            reason: None,
        };
        assert_eq!(
            unavailable_error.into_response().status(),
            StatusCode::SERVICE_UNAVAILABLE
        );

        let unknown_error = ErrorResponse {
            error: "unknown".to_string(),
            message: "Unknown".to_string(),
            reason: None,
        };
        let response = unknown_error.into_response();
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    }
}

#[cfg(test)]
mod license_pipeline_tests {
    use super::*;
    use crate::modules::authzen::cose_keys::CoseKeyCache;
    use crate::modules::license::config::LicenseAuthz;
    use crate::modules::license::issuer::LicenseContentType;
    use crate::modules::license::issuer::test_support::FakeIssuer;
    use crate::modules::license::pdp::PlatformPdp;
    use crate::modules::license::person_token::{Person, PersonTokenVerifier};
    use crate::modules::rsa_key::{RsaPrivateKey, RsaPublicKey};
    use serde_json::json;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    /// The owned session's asset id: the envelope fixture's recording.
    /// The owned session's asset id: the policy uuid, as clients send it.
    const SESSION_ASSET: &str = UUID;

    const UUID: &str = "3f1c9e2a-7b4d-4e8f-9a21-5c6d7e8f9a0b";

    fn video_key() -> [u8; 16] {
        std::array::from_fn(|i| i as u8)
    }
    fn audio_key() -> [u8; 16] {
        std::array::from_fn(|i| 0x10 + i as u8)
    }
    fn iv() -> [u8; 16] {
        std::array::from_fn(|i| 0xf0 + i as u8)
    }

    fn manifest_v2() -> &'static str {
        &crate::modules::license::fixtures::fixtures().manifest_v2
    }

    /// A key request for the profile v2 fixture with `assetId` and, when
    /// given, `component`.
    fn payload_v2(asset_id: &str, component: Option<&str>) -> MediaKeyRequest {
        let b64 = base64::engine::general_purpose::STANDARD;
        let mut body = json!({
            "sessionId": "s", "assetId": asset_id,
            "spcData": b64.encode([1u8, 2, 3]),
            "tdfManifest": b64.encode(manifest_v2()),
        });
        if let Some(component) = component {
            body["component"] = json!(component);
        }
        serde_json::from_value(body).unwrap()
    }

    pub(super) fn manifest() -> &'static str {
        &crate::modules::license::fixtures::fixtures().manifest_allowed
    }
    fn key_pem() -> &'static str {
        &crate::modules::license::fixtures::fixtures().key_pem
    }

    /// A wiremock platform: service token plus a fixed GetDecision answer.
    pub(super) async fn platform(decision: &str) -> MockServer {
        let s = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/oauth/token"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({"access_token":"svc","expires_in":3600})),
            )
            .mount(&s)
            .await;
        Mock::given(method("POST"))
            .and(path("/authorization.v2.AuthorizationService/GetDecision"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({"decision":{"decision":decision}})),
            )
            .mount(&s)
            .await;
        s
    }

    /// Rewrap state holding the test KAS RSA key the fixture manifest is wrapped to.
    pub(super) fn rewrap_state_with_rsa() -> Arc<RewrapState> {
        let rsa = RsaPrivateKey::from_pkcs8_pem(key_pem()).unwrap();
        Arc::new(RewrapState {
            kas_ec_private_key: p256::SecretKey::generate(),
            kas_ec_public_key_pem: String::new(),
            kas_rsa_private_key: Some(rsa),
            kas_rsa_public_key_pem: None,
            oauth_public_key_pem: None,
            chain_validator: None,
        })
    }

    /// Licensing against `server`, for the fixture manifest's KAS, 3600 s lease.
    pub(super) fn license_authz(server: &MockServer) -> Arc<LicenseAuthz> {
        Arc::new(LicenseAuthz {
            pdp: PlatformPdp::new(
                &server.uri(),
                format!("{}/oauth/token", server.uri()),
                "arks-media".into(),
                "s".into(),
            )
            .unwrap(),
            kas_urls: vec![
                crate::modules::license::tdf_policy::normalize_kas_url(
                    "https://platform.arkavo.net",
                )
                .unwrap(),
            ],
            lease_secs: 3600,
            envelope_keys: Some(Arc::new(
                crate::modules::license::key_envelope::EnvelopeKeys::new(
                    RsaPrivateKey::from_pkcs8_pem(
                        &crate::modules::license::fixtures::fixtures().envelope_key_pem,
                    )
                    .unwrap(),
                    vec![],
                )
                .unwrap(),
            )),
            assessment: None,
        })
    }

    fn state(server: &MockServer, issuer: Arc<FakeIssuer>) -> MediaApiState {
        let redis = redis::Client::open(
            std::env::var("REDIS_URL").unwrap_or_else(|_| "redis://localhost:6379".into()),
        )
        .unwrap();
        MediaApiState {
            rewrap_state: rewrap_state_with_rsa(),
            session_manager: Arc::new(SessionManager::new(Arc::new(redis), Some(100))),
            media_metrics: Arc::new(MediaMetrics::new(None, "media.metrics".to_string(), false)),
            fairplay_certificate_data: None,
            person_tokens: Arc::new(PersonTokenVerifier::new(
                CoseKeyCache::with_static_keys::<p256::ecdsa::VerifyingKey>(vec![]),
                "i".into(),
                "a".into(),
            )),
            license: Some(license_authz(server)),
            issuer: Some(issuer),
            takedowns: None,
        }
    }

    fn payload(manifest: &str) -> MediaKeyRequest {
        serde_json::from_value(json!({
            "sessionId": "s", "userId": "ignored", "assetId": "a",
            "spcData": base64::engine::general_purpose::STANDARD.encode([1u8, 2, 3]),
            "tdfManifest": base64::engine::general_purpose::STANDARD.encode(manifest),
        }))
        .unwrap()
    }

    fn person() -> Person {
        Person {
            exp: i64::MAX,
            sub: "550e8400-e29b-41d4-a716-446655440000".into(),
            entitlements: vec![],
            iss: "https://identity.arkavo.net".into(),
            arkavo_account_id: Some("550e8400-e29b-41d4-a716-446655440000".into()),
            token: "user-cwt".into(),
        }
    }

    #[tokio::test]
    async fn permit_issues_with_truncated_key_and_lease() {
        let server = platform("DECISION_PERMIT").await;
        let fake = Arc::new(FakeIssuer::new(Some(
            "3f1c9e2a-7b4d-4e8f-9a21-5c6d7e8f9a0b",
        )));
        let st = state(&server, fake.clone());
        let out = authorize_license(&st, &person(), &payload(manifest()), SESSION_ASSET, "rid")
            .await
            .unwrap();
        assert_eq!(out.ckc, b"fake-ckc");
        // First 16 bytes of the fixture DEK, and only after the binding passed on all 32.
        assert_eq!(
            fake.seen_key.lock().unwrap().unwrap(),
            [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]
        );
        assert_eq!(*fake.seen_lease.lock().unwrap(), Some(3600));
        // The manifest's method.iv, decoded from base64.
        assert_eq!(
            fake.seen_iv.lock().unwrap().unwrap(),
            [
                0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd,
                0xfe, 0xff
            ]
        );
    }

    /// Profile v1 is issued as before: `uhd`, under the bare policy uuid.
    #[tokio::test]
    async fn v1_is_issued_as_uhd_under_the_policy_uuid() {
        let server = platform("DECISION_PERMIT").await;
        let fake = Arc::new(FakeIssuer::new(Some(UUID)));
        let st = state(&server, fake.clone());
        authorize_license(&st, &person(), &payload(manifest()), SESSION_ASSET, "rid")
            .await
            .unwrap();
        assert_eq!(
            *fake.seen_content_type.lock().unwrap(),
            Some(LicenseContentType::Uhd)
        );
        assert_eq!(fake.seen_asset_id.lock().unwrap().as_deref(), Some(UUID));
    }

    #[tokio::test]
    async fn deny_never_reaches_issuer() {
        let server = platform("DECISION_DENY").await;
        let fake = Arc::new(FakeIssuer::new(None));
        let st = state(&server, fake.clone());
        let err = authorize_license(&st, &person(), &payload(manifest()), SESSION_ASSET, "rid")
            .await
            .err()
            .unwrap();
        assert_eq!(err, LicenseError::Forbidden("platform refused"));
        assert!(fake.seen_key.lock().unwrap().is_none());
    }

    /// A platform bad-input refusal (e.g. unknown attribute FQN) and an
    /// explicit deny must look identical to the client, so the endpoint is
    /// not an oracle for which attributes exist.
    #[tokio::test]
    async fn platform_refusals_share_one_reason() {
        let s = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/oauth/token"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({"access_token":"svc","expires_in":3600})),
            )
            .mount(&s)
            .await;
        Mock::given(method("POST"))
            .and(path("/authorization.v2.AuthorizationService/GetDecision"))
            .respond_with(
                ResponseTemplate::new(400).set_body_json(json!({"code":"invalid_argument"})),
            )
            .mount(&s)
            .await;
        let fake = Arc::new(FakeIssuer::new(None));
        let st = state(&s, fake.clone());
        let err = authorize_license(&st, &person(), &payload(manifest()), SESSION_ASSET, "rid")
            .await
            .err()
            .unwrap();
        assert_eq!(err, LicenseError::Forbidden("platform refused"));
        assert!(fake.seen_key.lock().unwrap().is_none());
    }

    #[tokio::test]
    async fn empty_content_iv_is_400_not_403() {
        // A broken package must not read as "no access" in the viewer.
        let server = platform("DECISION_PERMIT").await;
        let fake = Arc::new(FakeIssuer::new(None));
        let st = state(&server, fake.clone());
        let mut m: serde_json::Value = serde_json::from_str(manifest()).unwrap();
        m["encryptionInformation"]["method"]["iv"] = json!("");
        let err = authorize_license(
            &st,
            &person(),
            &payload(&m.to_string()),
            SESSION_ASSET,
            "rid",
        )
        .await
        .err()
        .unwrap();
        assert_eq!(err, LicenseError::BadRequest("content iv must be 16 bytes"));
        assert_eq!(err.status(), axum::http::StatusCode::BAD_REQUEST);
        assert!(fake.seen_key.lock().unwrap().is_none());
    }

    #[tokio::test]
    async fn missing_manifest_is_400_and_wrapped_key_is_ignored() {
        let server = platform("DECISION_PERMIT").await;
        let st = state(&server, Arc::new(FakeIssuer::new(None)));
        let p: MediaKeyRequest = serde_json::from_value(json!({
            "sessionId":"s","userId":"u","assetId":"a","spcData":"AQID","tdfWrappedKey":"AAAA"}))
        .unwrap();
        assert!(matches!(
            authorize_license(&st, &person(), &p, SESSION_ASSET, "rid").await,
            Err(LicenseError::BadRequest(_))
        ));
    }

    #[tokio::test]
    async fn unconfigured_licensing_is_503() {
        let server = platform("DECISION_PERMIT").await;
        let mut st = state(&server, Arc::new(FakeIssuer::new(None)));
        st.license = None;
        assert!(matches!(
            authorize_license(&st, &person(), &payload(manifest()), SESSION_ASSET, "rid").await,
            Err(LicenseError::Unavailable(_))
        ));
    }

    /// An SDK or credential fault is the server's (503); a malformed SPC is
    /// the client's (400). Neither is a policy refusal.
    #[tokio::test]
    async fn issuer_failures_map_to_503_and_400() {
        use crate::modules::license::issuer::IssueError;
        let server = platform("DECISION_PERMIT").await;
        for (fail, want) in [
            (
                IssueError::Sdk("status -42605".into()),
                LicenseError::Unavailable("FairPlay license service unavailable"),
            ),
            (
                IssueError::MalformedSpc("status -42581".into()),
                LicenseError::BadRequest("spcData is malformed"),
            ),
        ] {
            let st = state(&server, Arc::new(FakeIssuer::failing(fail)));
            let err = authorize_license(&st, &person(), &payload(manifest()), SESSION_ASSET, "rid")
                .await
                .err()
                .unwrap();
            assert_eq!(err, want);
        }
    }

    /// A tampered manifest must not tell the client which check failed.
    #[tokio::test]
    async fn tampered_manifest_gets_one_generic_refusal() {
        let server = platform("DECISION_PERMIT").await;
        let fake = Arc::new(FakeIssuer::new(None));
        let st = state(&server, fake.clone());
        let mut m: serde_json::Value = serde_json::from_str(manifest()).unwrap();
        // Swap in a different policy: the binding no longer matches.
        m["encryptionInformation"]["policy"] = json!(base64::engine::general_purpose::STANDARD
            .encode(r#"{"uuid":"x","body":{"dataAttributes":[{"attribute":"https://e/attr/a/value/b"}]}}"#));
        let tampered = m.to_string();

        // The native reason is specific...
        let native = crate::modules::license::tdf_policy::check_manifest(
            tampered.as_bytes(),
            st.rewrap_state.kas_rsa_private_key.as_ref().unwrap(),
            &st.license.as_ref().unwrap().kas_urls,
        )
        .err()
        .unwrap();
        assert_ne!(native, LicenseError::Forbidden("manifest refused"));

        // ...but the client only ever sees the generic one.
        let err = authorize_license(&st, &person(), &payload(&tampered), SESSION_ASSET, "rid")
            .await
            .err()
            .unwrap();
        assert_eq!(err, LicenseError::Forbidden("manifest refused"));
        assert!(fake.seen_key.lock().unwrap().is_none());
    }

    #[tokio::test]
    async fn oversized_manifest_is_rejected_before_decoding_or_issuing() {
        let server = platform("DECISION_PERMIT").await;
        let fake = Arc::new(FakeIssuer::new(None));
        let st = state(&server, fake.clone());
        let mut request = payload(manifest());
        request.tdf_manifest = Some("A".repeat(MAX_MANIFEST_SIZE.div_ceil(3) * 4 + 1));
        let err = authorize_license(&st, &person(), &request, SESSION_ASSET, "rid")
            .await
            .err()
            .unwrap();
        assert_eq!(err, LicenseError::BadRequest("tdfManifest too large"));
        assert!(fake.seen_key.lock().unwrap().is_none());
    }

    #[tokio::test]
    async fn envelope_issues_only_ckc_for_the_requested_track() {
        let server = platform("DECISION_PERMIT").await;
        let (manifest, encrypted) = envelope_fixture();
        for (component, key, iv, kind) in [
            ("video", [1; 16], [3; 16], LicenseContentType::Uhd),
            ("audio", [2; 16], [4; 16], LicenseContentType::Audio),
        ] {
            let fake = Arc::new(FakeIssuer::new(Some(&format!("{UUID}/{component}"))));
            let st = state(&server, fake.clone());
            let mut request = payload(&manifest.to_string());
            request.asset_id = UUID.into();
            request.component = Some(component.into());
            request.tdf_payload =
                Some(base64::engine::general_purpose::STANDARD.encode(&encrypted));
            let out = authorize_license(&st, &person(), &request, SESSION_ASSET, "rid")
                .await
                .unwrap();
            assert_eq!(out.ckc, b"fake-ckc");
            assert_eq!(*fake.seen_key.lock().unwrap(), Some(key));
            assert_eq!(*fake.seen_iv.lock().unwrap(), Some(iv));
            assert_eq!(*fake.seen_content_type.lock().unwrap(), Some(kind));
        }
    }

    /// The key-envelope manifest and its sealed `0.payload`.
    fn envelope_fixture() -> (serde_json::Value, Vec<u8>) {
        let (manifest, _, _, payload) = crate::modules::license::key_envelope::tests::fixture();
        (manifest, payload)
    }

    fn envelope_request(component: &str) -> MediaKeyRequest {
        let (manifest, encrypted) = envelope_fixture();
        let mut request = payload(&manifest.to_string());
        request.asset_id = UUID.into();
        request.component = Some(component.into());
        request.tdf_payload = Some(base64::engine::general_purpose::STANDARD.encode(encrypted));
        request
    }

    #[tokio::test]
    async fn envelope_without_payload_is_a_bad_request() {
        let server = platform("DECISION_PERMIT").await;
        let fake = Arc::new(FakeIssuer::new(None));
        let st = state(&server, fake.clone());
        let mut request = envelope_request("video");
        request.tdf_payload = None;
        let err = authorize_license(&st, &person(), &request, SESSION_ASSET, "rid")
            .await
            .err()
            .unwrap();
        assert_eq!(err, LicenseError::BadRequest("tdfPayload is required"));
        assert!(fake.seen_key.lock().unwrap().is_none());
    }

    #[tokio::test]
    async fn envelope_is_refused_without_a_ksm_key() {
        let server = platform("DECISION_PERMIT").await;
        let fake = Arc::new(FakeIssuer::new(Some(&format!("{UUID}/video"))));
        let mut st = state(&server, fake.clone());
        let license = LicenseAuthz {
            pdp: PlatformPdp::new(
                &server.uri(),
                format!("{}/oauth/token", server.uri()),
                "arks-media".into(),
                "s".into(),
            )
            .unwrap(),
            kas_urls: st.license.as_ref().unwrap().kas_urls.clone(),
            lease_secs: 3600,
            envelope_keys: None,
            assessment: None,
        };
        st.license = Some(Arc::new(license));
        let err = authorize_license(
            &st,
            &person(),
            &envelope_request("video"),
            SESSION_ASSET,
            "rid",
        )
        .await
        .err()
        .unwrap();
        assert_eq!(err, LicenseError::Forbidden("manifest refused"));
        assert!(fake.seen_key.lock().unwrap().is_none());
        // Legacy profiles still issue without it.
        let out =
            authorize_license(&st, &person(), &payload(manifest()), SESSION_ASSET, "rid").await;
        assert!(out.is_ok());
    }

    #[tokio::test]
    async fn envelope_key_publishes_the_current_public_key_and_kid() {
        let server = platform("DECISION_PERMIT").await;
        let st = Arc::new(state(&server, Arc::new(FakeIssuer::new(None))));
        let res = envelope_key(State(st.clone())).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap();
        let body: EnvelopeKeyResponse = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body.alg, "RSA-OAEP");
        assert_eq!(
            body.kid,
            crate::modules::license::fixtures::fixtures().envelope_kid
        );
        let public = RsaPublicKey::from_public_key_pem(&body.public_key).unwrap();
        let expected = RsaPublicKey::from(
            &RsaPrivateKey::from_pkcs8_pem(
                &crate::modules::license::fixtures::fixtures().envelope_key_pem,
            )
            .unwrap(),
        );
        assert_eq!(public, expected);
        assert!(!body.public_key.contains("PRIVATE"));
    }

    #[tokio::test]
    async fn envelope_key_is_not_configured_without_a_key() {
        let server = platform("DECISION_PERMIT").await;
        let mut st = state(&server, Arc::new(FakeIssuer::new(None)));
        st.license = None;
        let err = envelope_key(State(Arc::new(st))).await.err().unwrap();
        assert_eq!(err.error, "service_unavailable");
    }

    #[tokio::test]
    async fn envelope_on_a_session_for_another_asset_is_refused() {
        let server = platform("DECISION_PERMIT").await;
        let fake = Arc::new(FakeIssuer::new(Some(&format!("{UUID}/video"))));
        let st = state(&server, fake.clone());
        let err = authorize_license(
            &st,
            &person(),
            &envelope_request("video"),
            "another-asset",
            "rid",
        )
        .await
        .err()
        .unwrap();
        assert_eq!(err, LicenseError::Forbidden("manifest refused"));
        assert!(fake.seen_key.lock().unwrap().is_none());
    }

    #[tokio::test]
    async fn envelope_refusal_or_pdp_denial_never_calls_issuer() {
        for decision in ["DECISION_DENY", "DECISION_PERMIT"] {
            let server = platform(decision).await;
            let fake = Arc::new(FakeIssuer::new(None));
            let st = state(&server, fake.clone());
            let (manifest, mut encrypted) = envelope_fixture();
            if decision == "DECISION_PERMIT" {
                encrypted[12] ^= 1;
            }
            let mut request = payload(&manifest.to_string());
            request.asset_id = UUID.into();
            request.component = Some("video".into());
            request.tdf_payload = Some(base64::engine::general_purpose::STANDARD.encode(encrypted));
            assert!(
                authorize_license(&st, &person(), &request, SESSION_ASSET, "rid")
                    .await
                    .is_err()
            );
            assert!(fake.seen_key.lock().unwrap().is_none());
        }
    }

    /// ADR-0055 §7: the video key, as `uhd`, under `<uuid>/video`.
    #[tokio::test]
    async fn v2_video_is_issued_as_uhd_under_its_component_id() {
        let server = platform("DECISION_PERMIT").await;
        let fake = Arc::new(FakeIssuer::new(Some(format!("{UUID}/video").as_str())));
        let st = state(&server, fake.clone());
        let out = authorize_license(
            &st,
            &person(),
            &payload_v2(UUID, Some("video")),
            SESSION_ASSET,
            "rid",
        )
        .await
        .unwrap();
        assert_eq!(out.ckc, b"fake-ckc");
        assert_eq!(fake.seen_key.lock().unwrap().unwrap(), video_key());
        assert_eq!(fake.seen_iv.lock().unwrap().unwrap(), iv());
        assert_eq!(*fake.seen_lease.lock().unwrap(), Some(3600));
        assert_eq!(
            *fake.seen_content_type.lock().unwrap(),
            Some(LicenseContentType::Uhd)
        );
        assert_eq!(
            fake.seen_asset_id.lock().unwrap().as_deref(),
            Some(format!("{UUID}/video").as_str())
        );
    }

    /// ADR-0055 §7: the audio key, as `audio`, under `<uuid>/audio`.
    #[tokio::test]
    async fn v2_audio_is_issued_as_audio_under_its_component_id() {
        let server = platform("DECISION_PERMIT").await;
        let fake = Arc::new(FakeIssuer::new(Some(format!("{UUID}/audio").as_str())));
        let st = state(&server, fake.clone());
        let out = authorize_license(
            &st,
            &person(),
            &payload_v2(UUID, Some("audio")),
            SESSION_ASSET,
            "rid",
        )
        .await
        .unwrap();
        assert_eq!(out.ckc, b"fake-ckc");
        assert_eq!(fake.seen_key.lock().unwrap().unwrap(), audio_key());
        assert_eq!(fake.seen_iv.lock().unwrap().unwrap(), iv());
        assert_eq!(
            *fake.seen_content_type.lock().unwrap(),
            Some(LicenseContentType::Audio)
        );
        assert_eq!(
            fake.seen_asset_id.lock().unwrap().as_deref(),
            Some(format!("{UUID}/audio").as_str())
        );
    }

    /// No component, or one the package lacks, is refused like a bad
    /// manifest, before the platform decision (here a deny).
    #[tokio::test]
    async fn v2_component_must_name_one_of_the_package() {
        let server = platform("DECISION_DENY").await;
        let fake = Arc::new(FakeIssuer::new(None));
        let st = state(&server, fake.clone());
        for component in [
            None,
            Some("subtitles"),
            Some("Video"),
            Some(""),
            Some("video "),
        ] {
            let err = authorize_license(
                &st,
                &person(),
                &payload_v2(UUID, component),
                SESSION_ASSET,
                "rid",
            )
            .await
            .err()
            .unwrap();
            assert_eq!(
                err,
                LicenseError::Forbidden("manifest refused"),
                "{component:?}"
            );
        }
        assert!(fake.seen_key.lock().unwrap().is_none());
    }

    /// The platform decision runs for profile v2 as for v1: a valid request
    /// for either component, under a deny, is refused and no key is issued.
    #[tokio::test]
    async fn v2_platform_deny_never_reaches_issuer() {
        let server = platform("DECISION_DENY").await;
        for component in ["video", "audio"] {
            let fake = Arc::new(FakeIssuer::new(Some(
                format!("{UUID}/{component}").as_str(),
            )));
            let st = state(&server, fake.clone());
            let err = authorize_license(
                &st,
                &person(),
                &payload_v2(UUID, Some(component)),
                SESSION_ASSET,
                "rid",
            )
            .await
            .err()
            .unwrap();
            assert_eq!(
                err,
                LicenseError::Forbidden("platform refused"),
                "{component}"
            );
            assert!(fake.seen_key.lock().unwrap().is_none(), "{component}");
        }
    }

    /// A v2 manifest with a broken content IV is the generic 403, where v1
    /// keeps its 400 (see `empty_content_iv_is_400_not_403`).
    #[tokio::test]
    async fn v2_broken_content_iv_is_the_generic_403() {
        let server = platform("DECISION_PERMIT").await;
        let fake = Arc::new(FakeIssuer::new(None));
        let st = state(&server, fake.clone());
        let b64 = base64::engine::general_purpose::STANDARD;
        let bad_ivs = [
            json!(""),
            json!(b64.encode([7u8; 12])),
            json!(b64.encode([7u8; 17])),
        ];
        for (label, bad) in [
            ("empty iv", bad_ivs[0].clone()),
            ("12-byte iv", bad_ivs[1].clone()),
            ("17-byte iv", bad_ivs[2].clone()),
        ] {
            let mut m: serde_json::Value = serde_json::from_str(manifest_v2()).unwrap();
            m["encryptionInformation"]["method"]["iv"] = bad.clone();
            let mut p = payload_v2(UUID, Some("video"));
            p.tdf_manifest = Some(b64.encode(m.to_string()));
            let err = authorize_license(&st, &person(), &p, SESSION_ASSET, "rid")
                .await
                .err()
                .unwrap();
            assert_eq!(err, LicenseError::Forbidden("manifest refused"), "{label}");
        }
        assert!(fake.seen_key.lock().unwrap().is_none());
    }

    /// `assetId` must be the policy uuid itself (either case), before the
    /// decision.
    #[tokio::test]
    async fn v2_asset_id_must_be_the_policy_uuid() {
        let server = platform("DECISION_DENY").await;
        let fake = Arc::new(FakeIssuer::new(None));
        let st = state(&server, fake.clone());
        let with_id = format!("{UUID}/video");
        let braced = format!("{{{UUID}}}");
        for asset_id in ["a", with_id.as_str(), braced.as_str()] {
            let err = authorize_license(
                &st,
                &person(),
                &payload_v2(asset_id, Some("video")),
                SESSION_ASSET,
                "rid",
            )
            .await
            .err()
            .unwrap();
            assert_eq!(
                err,
                LicenseError::Forbidden("manifest refused"),
                "{asset_id}"
            );
        }
        assert!(fake.seen_key.lock().unwrap().is_none());
        // The uuid in another case is the same uuid: past the check, the
        // platform's deny is what refuses it.
        let err = authorize_license(
            &st,
            &person(),
            &payload_v2(&UUID.to_uppercase(), Some("video")),
            SESSION_ASSET,
            "rid",
        )
        .await
        .err()
        .unwrap();
        assert_eq!(err, LicenseError::Forbidden("platform refused"));
    }

    /// The SDK reads the SPC's asset id in the call that makes the CKC: a
    /// profile v2 CKC whose SPC names anything but `<uuid>/<id>` is dropped
    /// and the client gets the generic refusal.
    #[tokio::test]
    async fn v2_spc_asset_id_must_name_the_component() {
        let server = platform("DECISION_PERMIT").await;
        let audio = format!("{UUID}/audio");
        for spc_asset_id in [None, Some(UUID), Some(audio.as_str()), Some("other")] {
            let fake = Arc::new(FakeIssuer::new(spc_asset_id));
            let st = state(&server, fake.clone());
            let err = authorize_license(
                &st,
                &person(),
                &payload_v2(UUID, Some("video")),
                SESSION_ASSET,
                "rid",
            )
            .await
            .err()
            .unwrap();
            assert_eq!(
                err,
                LicenseError::Forbidden("manifest refused"),
                "{spc_asset_id:?}"
            );
            // The one profile v2 refusal that comes after the SDK call.
            assert!(fake.seen_key.lock().unwrap().is_some());
        }
    }

    /// A swap only the service can see never reaches the SDK.
    #[tokio::test]
    async fn v2_swapped_key_access_never_reaches_the_issuer() {
        let server = platform("DECISION_PERMIT").await;
        let fake = Arc::new(FakeIssuer::new(Some(format!("{UUID}/video").as_str())));
        let st = state(&server, fake.clone());
        let mut m: serde_json::Value = serde_json::from_str(manifest_v2()).unwrap();
        m["encryptionInformation"]["keyAccess"]
            .as_array_mut()
            .unwrap()
            .swap(0, 1);
        let mut p = payload_v2(UUID, Some("video"));
        p.tdf_manifest = Some(base64::engine::general_purpose::STANDARD.encode(m.to_string()));
        let err = authorize_license(&st, &person(), &p, SESSION_ASSET, "rid")
            .await
            .err()
            .unwrap();
        assert_eq!(err, LicenseError::Forbidden("manifest refused"));
        assert!(fake.seen_key.lock().unwrap().is_none());
    }

    /// Profile v1 keeps issuing when the SPC's asset id differs from the
    /// policy uuid, or is absent: that is only logged (today's viewer and
    /// packages depend on it). Only profile v2 refuses.
    #[tokio::test]
    async fn v1_still_issues_on_an_spc_asset_id_mismatch() {
        let server = platform("DECISION_PERMIT").await;
        for spc_asset_id in [Some("other"), None] {
            let fake = Arc::new(FakeIssuer::new(spc_asset_id));
            let st = state(&server, fake.clone());
            let out = authorize_license(&st, &person(), &payload(manifest()), SESSION_ASSET, "rid")
                .await
                .unwrap_or_else(|e| panic!("{spc_asset_id:?}: {e:?}"));
            assert_eq!(out.ckc, b"fake-ckc", "{spc_asset_id:?}");
        }
    }

    /// Today's viewer and packages keep working: v1 ignores `component`.
    #[tokio::test]
    async fn v1_ignores_component() {
        let server = platform("DECISION_PERMIT").await;
        let fake = Arc::new(FakeIssuer::new(Some(UUID)));
        let st = state(&server, fake.clone());
        let mut p = payload(manifest());
        p.component = Some("audio".into());
        authorize_license(&st, &person(), &p, SESSION_ASSET, "rid")
            .await
            .unwrap();
        assert_eq!(fake.seen_key.lock().unwrap().unwrap(), video_key());
        assert_eq!(
            *fake.seen_content_type.lock().unwrap(),
            Some(LicenseContentType::Uhd)
        );
        assert_eq!(fake.seen_asset_id.lock().unwrap().as_deref(), Some(UUID));
    }

    // ---- Required assessment (MEDIA_REQUIRE_ASSESSMENT) ----

    /// A state that requires the assessment, and a request for the producer's
    /// `case` with its policy uuid.
    fn assessed(
        server: &MockServer,
        case: &str,
    ) -> (MediaApiState, Arc<FakeIssuer>, MediaKeyRequest, String) {
        use crate::modules::license::assessment::tests as fixtures;
        use crate::modules::license::envelope_mlkem::MlKemEnvelopeKey;
        use crate::modules::license::key_envelope::{EnvelopeKey, EnvelopeKeys};
        let b64 = base64::engine::general_purpose::STANDARD;
        let key = MlKemEnvelopeKey::generate();
        let manifest = fixtures::rewrapped(&format!("{case}/manifest.json"), &key);
        let parsed: serde_json::Value = serde_json::from_slice(&manifest).unwrap();
        let policy = b64
            .decode(parsed["encryptionInformation"]["policy"].as_str().unwrap())
            .unwrap();
        let policy: serde_json::Value = serde_json::from_slice(&policy).unwrap();
        let uuid = policy["uuid"].as_str().unwrap().to_string();
        let mut request = payload(std::str::from_utf8(&manifest).unwrap());
        request.asset_id = uuid.clone();
        request.component = Some("video".into());
        request.tdf_payload = Some(b64.encode(fixtures::payload("valid-none/0.payload")));
        let issuer = Arc::new(FakeIssuer::new(Some(&format!("{uuid}/video"))));
        let mut st = state(server, issuer.clone());
        let mut license = Arc::into_inner(license_authz(server)).unwrap();
        license.kas_urls.push(fixtures::KAS_URL.into());
        license.envelope_keys = Some(Arc::new(
            EnvelopeKeys::with_keys(EnvelopeKey::MlKem(key), vec![]).unwrap(),
        ));
        license.assessment = Some(fixtures::check_with(&server.uri(), &[]));
        st.license = Some(Arc::new(license));
        (st, issuer, request, uuid)
    }

    #[tokio::test]
    async fn an_assessed_package_plays_and_renews() {
        use crate::modules::license::assessment::tests::mount_device;
        let server = platform("DECISION_PERMIT").await;
        mount_device(&server, 1).await;
        let (st, issuer, request, uuid) = assessed(&server, "valid-none");
        for _ in 0..2 {
            let out = authorize_license(&st, &person(), &request, &uuid, "rid").await;
            assert!(out.is_ok());
            assert!(issuer.seen_key.lock().unwrap().take().is_some());
        }
    }

    #[tokio::test]
    async fn without_a_valid_assessment_nothing_is_issued() {
        let server = platform("DECISION_PERMIT").await;
        for (case, status, expected) in [
            (
                "no-assertion",
                200,
                crate::modules::license::ASSESSMENT_REFUSED,
            ),
            (
                "valid-none",
                404,
                crate::modules::license::ASSESSMENT_REFUSED,
            ),
            (
                "valid-none",
                500,
                LicenseError::Unavailable("device key lookup failed"),
            ),
        ] {
            let lookup = Mock::given(method("GET"))
                .respond_with(
                    ResponseTemplate::new(status).set_body_json(json!({"error": "not_found"})),
                )
                .mount_as_scoped(&server)
                .await;
            let (mut st, issuer, request, uuid) = assessed(&server, case);
            let err = authorize_license(&st, &person(), &request, &uuid, "rid")
                .await
                .err();
            assert_eq!(err, Some(expected), "{case} {status}");
            assert!(issuer.seen_key.lock().unwrap().is_none());
            // The platform wasn't asked, and a takedown is reported first.
            assert!(
                !server
                    .received_requests()
                    .await
                    .unwrap()
                    .iter()
                    .any(|r| r.url.path().ends_with("GetDecision"))
            );
            st.takedowns = Some(taken_down_list(&uuid));
            let err = authorize_license(&st, &person(), &request, &uuid, "rid")
                .await
                .err();
            assert_eq!(err, Some(crate::modules::license::CONTENT_REMOVED));
            drop(lookup);
        }
    }

    #[tokio::test]
    async fn older_forms_stop_when_the_assessment_is_required() {
        let server = platform("DECISION_PERMIT").await;
        let (mut st, issuer, _, _) = assessed(&server, "valid-none");
        let required = Arc::into_inner(st.license.take().unwrap()).unwrap();
        // The RSA envelope key still opens its packages; the check refuses them.
        let rsa = Arc::into_inner(license_authz(&server)).unwrap();
        st.license = Some(Arc::new(LicenseAuthz {
            assessment: required.assessment,
            ..rsa
        }));
        for (form, request) in [
            ("v1", payload(manifest())),
            ("v2", payload_v2(UUID, Some("video"))),
            ("RSA envelope", envelope_request("video")),
        ] {
            let err = authorize_license(&st, &person(), &request, SESSION_ASSET, "rid")
                .await
                .err();
            assert_eq!(
                err,
                Some(crate::modules::license::ASSESSMENT_REFUSED),
                "{form}"
            );
        }
        assert!(issuer.seen_key.lock().unwrap().is_none());
    }

    // ---- Without the RSA keys: ML-KEM envelopes only ----

    /// With `KAS_RSA_KEY_PATH` and the RSA envelope keys unset, only packages
    /// wrapped to the ML-KEM envelope key open.
    #[tokio::test]
    async fn without_rsa_keys_only_mlkem_envelopes_open() {
        let server = platform("DECISION_PERMIT").await;
        let (mut st, issuer, request, uuid) = assessed(&server, "valid-none");
        let mut license = Arc::into_inner(st.license.take().unwrap()).unwrap();
        license.assessment = None;
        st.license = Some(Arc::new(license));
        let with_rsa = Arc::into_inner(st.rewrap_state).unwrap();
        st.rewrap_state = Arc::new(RewrapState {
            kas_rsa_private_key: None,
            ..with_rsa
        });
        for (form, old) in [
            ("v1", payload(manifest())),
            ("v2", payload_v2(UUID, Some("video"))),
            ("RSA envelope", envelope_request("video")),
        ] {
            let err = authorize_license(&st, &person(), &old, SESSION_ASSET, "rid")
                .await
                .err();
            assert_eq!(
                err,
                Some(LicenseError::Forbidden("manifest refused")),
                "{form}"
            );
        }
        assert!(issuer.seen_key.lock().unwrap().is_none());
        // Refused before the platform was asked anything.
        assert!(server.received_requests().await.unwrap().is_empty());

        let out = authorize_license(&st, &person(), &request, &uuid, "rid").await;
        assert!(out.is_ok());
        assert!(issuer.seen_key.lock().unwrap().is_some());
    }

    // ---- Takedowns at key release ----

    fn taken_down_list(uuid: &str) -> Arc<crate::modules::moderation::takedown::TakedownList> {
        use crate::modules::moderation::takedown::{Takedown, TakedownList};
        Arc::new(TakedownList::from_items(&[Takedown::taken_down(
            None, uuid, "m", 1, "r", None,
        )]))
    }

    #[tokio::test]
    async fn a_taken_down_policy_gets_content_removed_until_it_is_lifted() {
        // The platform would permit: only the takedown refuses.
        let server = platform("DECISION_PERMIT").await;
        let fake = Arc::new(FakeIssuer::new(Some(UUID)));
        let mut st = state(&server, fake.clone());
        let list = taken_down_list(UUID);
        st.takedowns = Some(list.clone());
        let err = authorize_license(&st, &person(), &payload(manifest()), SESSION_ASSET, "rid")
            .await
            .err()
            .unwrap();
        assert_eq!(err, crate::modules::license::CONTENT_REMOVED);
        assert!(
            fake.seen_key.lock().unwrap().is_none(),
            "issuer not reached"
        );
        let requests = server.received_requests().await.unwrap();
        assert!(
            requests
                .iter()
                .all(|r| !r.url.path().contains("GetDecision")),
            "platform not asked"
        );
        let body = serde_json::to_value(ErrorResponse::from(err)).unwrap();
        assert_eq!(
            body,
            json!({"error": "forbidden", "message": "content removed", "reason": "content_removed"})
        );

        // Lifted: keys again.
        let lifted = crate::modules::moderation::takedown::Takedown::taken_down(
            None, UUID, "m", 1, "r", None,
        )
        .lifted("m", 2, "x")
        .unwrap();
        list.apply(&lifted);
        let out = authorize_license(&st, &person(), &payload(manifest()), SESSION_ASSET, "rid")
            .await
            .unwrap();
        assert_eq!(out.ckc, b"fake-ckc");
    }

    #[tokio::test]
    async fn a_takedown_refuses_v2_and_envelope_packages_too() {
        let server = platform("DECISION_PERMIT").await;
        let fake = Arc::new(FakeIssuer::new(None));
        let mut st = state(&server, fake.clone());
        st.takedowns = Some(taken_down_list(UUID));
        for request in [payload_v2(UUID, Some("video")), envelope_request("video")] {
            let err = authorize_license(&st, &person(), &request, SESSION_ASSET, "rid")
                .await
                .err()
                .unwrap();
            assert_eq!(err, crate::modules::license::CONTENT_REMOVED);
        }
        assert!(fake.seen_key.lock().unwrap().is_none());
    }

    #[tokio::test]
    async fn another_policy_is_not_affected_by_a_takedown() {
        let server = platform("DECISION_PERMIT").await;
        let fake = Arc::new(FakeIssuer::new(Some(UUID)));
        let mut st = state(&server, fake.clone());
        st.takedowns = Some(taken_down_list("11111111-2222-3333-4444-555555555555"));
        authorize_license(&st, &person(), &payload(manifest()), SESSION_ASSET, "rid")
            .await
            .unwrap();
    }

    /// A `recording` takedown refuses the package whose verified binding it
    /// lists, and no other under the same policy uuid.
    #[tokio::test]
    async fn a_recording_takedown_refuses_only_that_recording() {
        use crate::modules::moderation::takedown::{Origin, Recording, Takedown, TakedownList};
        let server = platform("DECISION_PERMIT").await;
        let binding = |m: &str| {
            let m: serde_json::Value = serde_json::from_str(m).unwrap();
            let kao = &m["encryptionInformation"]["keyAccess"][0];
            let hash = kao["policyBinding"]["hash"].as_str();
            hash.or(kao["policyBinding"].as_str()).unwrap().to_string()
        };
        // The same uuid in upper case: another policy string, so another binding.
        let other = with_policy_uuid(manifest(), &UUID.to_uppercase(), &[&v1_dek()]);
        for (listed, refused) in [(binding(manifest()), true), (binding(&other), false)] {
            let mut st = state(&server, Arc::new(FakeIssuer::new(Some(UUID))));
            st.takedowns = Some(Arc::new(TakedownList::from_items(&[
                Takedown::taken_down_by(
                    None,
                    UUID,
                    "m1",
                    1,
                    "why",
                    &Origin {
                        recording: Some(Recording {
                            payload_hash: "ab".repeat(32),
                            policy_bindings: vec![listed],
                        }),
                        ..Origin::default()
                    },
                ),
            ])));
            let got =
                authorize_license(&st, &person(), &payload(manifest()), SESSION_ASSET, "rid").await;
            assert_eq!(
                got.err(),
                refused.then_some(crate::modules::license::CONTENT_REMOVED)
            );
        }
    }

    // ---- An uppercase policy uuid ----

    /// `manifest` with its policy's `uuid` replaced and every key access
    /// re-bound (keys in key-access order).
    fn with_policy_uuid(manifest: &str, uuid: &str, keys: &[&[u8]]) -> String {
        use hmac::{Hmac, Mac};
        let b64 = base64::engine::general_purpose::STANDARD;
        let mut m: serde_json::Value = serde_json::from_str(manifest).unwrap();
        let policy_b64 = m["encryptionInformation"]["policy"].as_str().unwrap();
        let mut policy: serde_json::Value =
            serde_json::from_slice(&b64.decode(policy_b64).unwrap()).unwrap();
        policy["uuid"] = json!(uuid);
        let policy_b64 = b64.encode(policy.to_string());
        for (kao, key) in m["encryptionInformation"]["keyAccess"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .zip(keys)
        {
            let mut mac = Hmac::<sha2::Sha256>::new_from_slice(key).unwrap();
            mac.update(policy_b64.as_bytes());
            kao["policyBinding"]["hash"] = json!(b64.encode(mac.finalize().into_bytes()));
        }
        m["encryptionInformation"]["policy"] = json!(policy_b64);
        m.to_string()
    }

    fn v1_dek() -> Vec<u8> {
        (0u8..32).collect()
    }

    #[tokio::test]
    async fn an_uppercase_policy_uuid_still_matches_a_lowercase_takedown() {
        let server = platform("DECISION_PERMIT").await;
        let fake = Arc::new(FakeIssuer::new(Some(UUID)));
        let mut st = state(&server, fake.clone());
        st.takedowns = Some(taken_down_list(UUID));
        let upper = with_policy_uuid(manifest(), &UUID.to_uppercase(), &[&v1_dek()]);
        let err = authorize_license(&st, &person(), &payload(&upper), SESSION_ASSET, "rid")
            .await
            .err()
            .unwrap();
        assert_eq!(err, crate::modules::license::CONTENT_REMOVED);
        assert!(fake.seen_key.lock().unwrap().is_none());
    }

    #[tokio::test]
    async fn an_uppercase_policy_uuid_is_issued_under_the_lowercase_uuid() {
        let server = platform("DECISION_PERMIT").await;
        let upper = with_policy_uuid(manifest(), &UUID.to_uppercase(), &[&v1_dek()]);
        // v1: the SDK gets the lowercase uuid; an SPC naming either case is issued.
        for spc in [UUID.to_string(), UUID.to_uppercase()] {
            let fake = Arc::new(FakeIssuer::new(Some(&spc)));
            let st = state(&server, fake.clone());
            let out = authorize_license(&st, &person(), &payload(&upper), SESSION_ASSET, "rid")
                .await
                .unwrap();
            assert_eq!(out.ckc, b"fake-ckc");
            assert_eq!(fake.seen_asset_id.lock().unwrap().as_deref(), Some(UUID));
        }
        // v2: the client copied the uppercase uuid into its session, assetId
        // and SPC; the component part is still exact.
        let upper_v2 = with_policy_uuid(
            manifest_v2(),
            &UUID.to_uppercase(),
            &[&video_key(), &audio_key()],
        );
        let request = |asset: &str| {
            let mut r = payload_v2(asset, Some("video"));
            r.tdf_manifest = Some(base64::engine::general_purpose::STANDARD.encode(&upper_v2));
            r
        };
        let spc = format!("{}/video", UUID.to_uppercase());
        let fake = Arc::new(FakeIssuer::new(Some(&spc)));
        let st = state(&server, fake.clone());
        let out = authorize_license(
            &st,
            &person(),
            &request(&UUID.to_uppercase()),
            &UUID.to_uppercase(),
            "rid",
        )
        .await
        .unwrap();
        assert_eq!(out.ckc, b"fake-ckc");
        assert_eq!(
            fake.seen_asset_id.lock().unwrap().as_deref(),
            Some(format!("{UUID}/video").as_str())
        );
        for wrong in [
            format!("{}/audio", UUID.to_uppercase()),
            format!("{}/VIDEO", UUID),
        ] {
            let fake = Arc::new(FakeIssuer::new(Some(&wrong)));
            let st = state(&server, fake.clone());
            let err = authorize_license(&st, &person(), &request(UUID), UUID, "rid")
                .await
                .err()
                .unwrap();
            assert_eq!(err, LicenseError::Forbidden("manifest refused"), "{wrong}");
        }
    }

    #[test]
    fn the_spc_asset_id_compares_the_uuid_without_case_and_the_rest_exactly() {
        let lower_video = format!("{UUID}/video");
        assert!(spc_asset_id_matches(UUID, UUID));
        assert!(spc_asset_id_matches(&UUID.to_uppercase(), UUID));
        assert!(spc_asset_id_matches(
            &format!("{}/video", UUID.to_uppercase()),
            &lower_video
        ));
        assert!(!spc_asset_id_matches(
            &format!("{UUID}/Video"),
            &lower_video
        ));
        assert!(!spc_asset_id_matches(
            &format!("{UUID}/audio"),
            &lower_video
        ));
        assert!(!spc_asset_id_matches(UUID, &lower_video));
        assert!(!spc_asset_id_matches(&format!("skd://{UUID}"), UUID));
        assert!(!spc_asset_id_matches("", UUID));
        assert!(!spc_asset_id_matches("é", UUID));
    }

    #[test]
    fn other_refusals_carry_no_reason_field() {
        for e in [
            LicenseError::Forbidden("manifest refused"),
            LicenseError::Forbidden("platform refused"),
            LicenseError::BadRequest("spcData is required"),
            LicenseError::Unavailable("session store unavailable"),
            LicenseError::Unauthenticated("token expired"),
        ] {
            let body = serde_json::to_value(ErrorResponse::from(e)).unwrap();
            assert!(body.get("reason").is_none(), "{body}");
            assert_eq!(body.as_object().unwrap().len(), 2, "{body}");
        }
    }
}

#[cfg(test)]
mod session_auth_tests {
    use super::*;
    use crate::modules::authzen::cose_keys::CoseKeyCache;
    use crate::modules::authzen::cwt_verify::test_support::{keypair, mint_map};
    use crate::modules::license::person_token::PersonTokenVerifier;
    use axum::Router;
    use axum::body::Body;
    use axum::http::Request;
    use axum::routing::{delete, post};
    use ciborium::value::Value;
    use serde_json::json;
    use tower::ServiceExt;

    const ISS: &str = "https://identity.test";
    const PLATFORM: &str = "https://platform.arkavo.net";
    const KID: &[u8] = b"kid-1";

    fn token(sub: &str) -> String {
        let (sk, _) = keypair();
        let now = Utc::now().timestamp();
        mint_map(
            &sk,
            KID,
            vec![
                (Value::Integer(1.into()), Value::Text(ISS.into())),
                (Value::Integer(2.into()), Value::Text(sub.into())),
                (
                    Value::Integer(3.into()),
                    Value::Array(vec![
                        Value::Text("arkavo".into()),
                        Value::Text(PLATFORM.into()),
                    ]),
                ),
                (
                    Value::Integer(4.into()),
                    Value::Integer((now + 3600).into()),
                ),
                (Value::Integer(6.into()), Value::Integer(now.into())),
                (
                    Value::Integer(7.into()),
                    Value::Bytes(Uuid::new_v4().as_bytes().to_vec()),
                ),
            ],
        )
    }

    fn redis_url() -> String {
        std::env::var("REDIS_URL").unwrap_or_else(|_| "redis://localhost:6379".into())
    }

    fn app() -> Router {
        router(state_with_redis(&redis_url()))
    }

    fn app_with_redis(redis_url: &str) -> Router {
        router(state_with_redis(redis_url))
    }

    fn state_with_redis(redis_url: &str) -> MediaApiState {
        let (_, vk) = keypair();
        let redis = redis::Client::open(redis_url).unwrap();
        MediaApiState {
            rewrap_state: Arc::new(RewrapState {
                kas_ec_private_key: p256::SecretKey::generate(),
                kas_ec_public_key_pem: String::new(),
                kas_rsa_private_key: None,
                kas_rsa_public_key_pem: None,
                oauth_public_key_pem: None,
                chain_validator: None,
            }),
            session_manager: Arc::new(SessionManager::new(Arc::new(redis), Some(100))),
            media_metrics: Arc::new(MediaMetrics::new(None, "media.metrics".to_string(), false)),
            fairplay_certificate_data: None,
            person_tokens: Arc::new(PersonTokenVerifier::new(
                CoseKeyCache::with_static_keys(vec![(KID.to_vec(), vk)]),
                ISS.into(),
                PLATFORM.into(),
            )),
            license: None,
            issuer: None,
            takedowns: None,
        }
    }

    fn router(st: MediaApiState) -> Router {
        Router::new()
            .route("/start", post(session_start))
            .route("/key", post(media_key_request))
            .route("/s/:session_id/heartbeat", post(session_heartbeat))
            .route("/s/:session_id", delete(session_terminate))
            .with_state(Arc::new(st))
    }

    async fn send(
        app: &Router,
        method: &str,
        uri: &str,
        tok: Option<&str>,
        body: serde_json::Value,
    ) -> (StatusCode, serde_json::Value) {
        let mut b = Request::builder()
            .method(method)
            .uri(uri)
            .header("content-type", "application/json");
        if let Some(t) = tok {
            b = b.header("authorization", format!("Bearer {t}"));
        }
        let req = b.body(Body::from(body.to_string())).unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        let status = res.status();
        let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null),
        )
    }

    fn urlencoding_path(s: &str) -> String {
        s.replace(':', "%3A")
    }

    async fn start_fairplay_session(app: &Router, sub: &str) -> String {
        let body = json!({"userId": "ignored", "assetId": "a", "protocol": "fairplay"});
        let (st, v) = send(app, "POST", "/start", Some(&token(sub)), body).await;
        assert_eq!(st, StatusCode::OK);
        v["sessionId"].as_str().unwrap().to_string()
    }

    /// The token is checked from the headers before the body is read: an
    /// unauthenticated client cannot make the server buffer or parse a body.
    #[tokio::test]
    async fn key_request_refuses_a_missing_token_before_reading_the_body() {
        let app = router(state_with_redis(&redis_url()))
            .layer(axum::extract::DefaultBodyLimit::max(MAX_KEY_REQUEST_BODY));
        for body in [
            Body::from("not json"),
            Body::from(vec![b'{'; MAX_KEY_REQUEST_BODY + 1]),
        ] {
            let req = Request::builder()
                .method("POST")
                .uri("/key")
                .header("content-type", "application/json")
                .body(body)
                .unwrap();
            let res = app.clone().oneshot(req).await.unwrap();
            assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
        }
    }

    /// What a playback session keeps about its viewer: no address, region or user
    /// agent, whatever the app sends.
    #[tokio::test]
    async fn a_session_record_holds_no_address_region_or_user_agent() {
        let sub = Uuid::new_v4().to_string();
        let body = json!({"assetId": "a", "protocol": "fairplay", "userAgent": "Arkavo/112", "geoRegion": "US"});
        let (st, v) = send(&app(), "POST", "/start", Some(&token(&sub)), body).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        let key = format!("session:{}", v["sessionId"].as_str().unwrap());
        let mut conn = redis::Client::open(redis_url())
            .unwrap()
            .get_multiplexed_async_connection()
            .await
            .unwrap();
        let raw: String = redis::cmd("GET")
            .arg(&key)
            .query_async(&mut conn)
            .await
            .unwrap();
        let record: serde_json::Value = serde_json::from_str(&raw).unwrap();
        let mut names: Vec<_> = record.as_object().unwrap().keys().collect();
        names.sort();
        assert_eq!(
            names,
            [
                "asset_id",
                "c2pa_metadata",
                "first_play_timestamp",
                "last_heartbeat_timestamp",
                "protocol",
                "segment_index",
                "session_id",
                "start_timestamp",
                "state",
                "user_id",
            ]
        );
    }

    #[tokio::test]
    async fn start_requires_token_and_binds_sub() {
        let app = app();
        let body = json!({"userId": "someone-else", "assetId": "a", "protocol": "fairplay"});
        assert_eq!(
            send(&app, "POST", "/start", None, body.clone()).await.0,
            StatusCode::UNAUTHORIZED
        );
        let sub = Uuid::new_v4().to_string();
        let (st, v) = send(&app, "POST", "/start", Some(&token(&sub)), body).await;
        assert_eq!(st, StatusCode::OK);
        let sid = v["sessionId"].as_str().unwrap().to_string();
        assert!(
            sid.starts_with(&sub),
            "session is keyed by the verified sub"
        );

        // Owner may heartbeat; another person may not.
        let hb = format!("/s/{}/heartbeat", urlencoding_path(&sid));
        assert_eq!(
            send(&app, "POST", &hb, Some(&token(&sub)), json!({}))
                .await
                .0,
            StatusCode::OK
        );
        assert_eq!(
            send(&app, "POST", &hb, None, json!({})).await.0,
            StatusCode::UNAUTHORIZED
        );
        let other = Uuid::new_v4().to_string();
        assert_eq!(
            send(&app, "POST", &hb, Some(&token(&other)), json!({}))
                .await
                .0,
            StatusCode::FORBIDDEN
        );
        let del = format!("/s/{}", urlencoding_path(&sid));
        assert_eq!(
            send(&app, "DELETE", &del, Some(&token(&other)), json!(null))
                .await
                .0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            send(&app, "DELETE", &del, Some(&token(&sub)), json!(null))
                .await
                .0,
            StatusCode::NO_CONTENT
        );
    }

    #[tokio::test]
    async fn key_request_requires_token() {
        let app = app();
        let body =
            json!({"sessionId": "s", "assetId": "a", "spcData": "AQID", "tdfManifest": "e30="});
        assert_eq!(
            send(&app, "POST", "/key", None, body).await.0,
            StatusCode::UNAUTHORIZED
        );
    }

    #[tokio::test]
    async fn key_request_refuses_tdf3_shape() {
        let app = app();
        let body = json!({
            "sessionId": "s", "assetId": "a",
            "nanotdfHeader": "AAAA", "clientPublicKey": "pem",
        });
        let tok = token(&Uuid::new_v4().to_string());
        assert_eq!(
            send(&app, "POST", "/key", Some(&tok), body).await.0,
            StatusCode::FORBIDDEN
        );
    }

    #[tokio::test]
    async fn key_request_for_another_subjects_session_is_403() {
        let app = app();
        let owner = Uuid::new_v4().to_string();
        let sid = start_fairplay_session(&app, &owner).await;
        let body = json!({
            "sessionId": sid, "assetId": "a", "spcData": "AQID", "tdfManifest": "e30=",
        });
        let other = token(&Uuid::new_v4().to_string());
        assert_eq!(
            send(&app, "POST", "/key", Some(&other), body).await.0,
            StatusCode::FORBIDDEN
        );
    }

    /// A store outage is a 503 with a static reason: no Redis error text.
    #[tokio::test]
    async fn session_store_outage_is_503_without_detail() {
        let app = app_with_redis("redis://127.0.0.1:1");
        let tok = token(&Uuid::new_v4().to_string());
        let body = json!({"assetId": "a", "protocol": "fairplay"});
        let (st, v) = send(&app, "POST", "/start", Some(&tok), body).await;
        assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(v["message"], "session store unavailable");
        for (m, uri) in [("POST", "/s/x/heartbeat"), ("DELETE", "/s/x")] {
            let (st, v) = send(&app, m, uri, Some(&tok), json!({})).await;
            assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE, "{m} {uri}");
            assert_eq!(v["message"], "session store unavailable");
        }
    }

    /// End to end through the router: a person starts a FairPlay session,
    /// then gets a CKC for the fixture manifest on a platform permit.
    #[tokio::test]
    async fn owned_fairplay_session_gets_a_license() {
        use super::license_pipeline_tests::{
            license_authz, manifest, platform, rewrap_state_with_rsa,
        };
        use crate::modules::license::issuer::test_support::FakeIssuer;
        let server = platform("DECISION_PERMIT").await;
        let mut st = state_with_redis(&redis_url());
        st.rewrap_state = rewrap_state_with_rsa();
        st.license = Some(license_authz(&server));
        st.issuer = Some(Arc::new(FakeIssuer::new(Some(
            "3f1c9e2a-7b4d-4e8f-9a21-5c6d7e8f9a0b",
        ))));
        let app = router(st);

        let sub = Uuid::new_v4().to_string();
        let sid = start_fairplay_session(&app, &sub).await;
        let b64 = base64::engine::general_purpose::STANDARD;
        let body = json!({
            "sessionId": sid, "assetId": "a",
            "spcData": b64.encode([1u8, 2, 3]),
            "tdfManifest": b64.encode(manifest()),
        });
        let (status, v) = send(&app, "POST", "/key", Some(&token(&sub)), body).await;
        assert_eq!(status, StatusCode::OK, "key request was not 200 OK");
        assert_eq!(v["wrappedKey"], b64.encode(b"fake-ckc"));
        assert_eq!(v["metadata"]["protocol"], "fairplay");
        assert_eq!(v["status"], "success");
    }

    #[tokio::test]
    async fn session_start_for_a_taken_down_uuid_is_refused_as_a_hint() {
        use crate::modules::moderation::takedown::{Takedown, TakedownList};
        const POLICY: &str = "3f1c9e2a-7b4d-4e8f-9a21-5c6d7e8f9a0b";
        let mut st = state_with_redis(&redis_url());
        st.takedowns = Some(Arc::new(TakedownList::from_items(&[Takedown::taken_down(
            None, POLICY, "m", 1, "r", None,
        )])));
        let app = router(st);
        let sub = Uuid::new_v4().to_string();
        let body = json!({"assetId": POLICY, "protocol": "fairplay"});
        let (status, v) = send(&app, "POST", "/start", Some(&token(&sub)), body.clone()).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(
            v,
            json!({"error": "forbidden", "message": "content removed", "reason": "content_removed"})
        );
        // Either case, as at key release.
        let upper = json!({"assetId": POLICY.to_uppercase(), "protocol": "fairplay"});
        let (status, v) = send(&app, "POST", "/start", Some(&token(&sub)), upper).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(v["reason"], "content_removed");
        // The token is still checked first.
        assert_eq!(
            send(&app, "POST", "/start", None, body).await.0,
            StatusCode::UNAUTHORIZED
        );
    }
}
