# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

This is a Rust implementation of a Key Access Service (KAS) from the [OpenTDF specification](https://github.com/opentdf/spec). It provides secure key management, NanoTDF rewrap operations, and policy enforcement over WebSocket connections with NATS messaging and Redis caching.

**Binary name**: `arks` (ARKavo Server - KAS/DRM/C2PA real-time server)
**Library name**: `nanotdf`

## Development Commands

### Build
```bash
# Debug build
cargo build

# Release build (optimized for native CPU)
export RUSTFLAGS="-C target-cpu=native"
cargo build --release --bin arks

# Release build, staged with everything it needs to start (FairPlay, C2PA, HTTP/3 by default)
scripts/stage-arks.sh --output production      # stages into production/ (live)
scripts/stage-arks.sh --output /path/staging  # stages elsewhere; production/ untouched
scripts/stage-arks.sh --output /path/staging --no-fairplay

# Release build with HTTP/3 (QUIC) support
cargo build --release --bin arks --features http3
```

**Staging script:** `scripts/stage-arks.sh` is the only place the post-build steps live (rpaths, the AWS-LC FIPS library beside the binary on macOS, a static load check). `target/release/arks` alone does not start on macOS. Validate, hash and deploy the staged file, never `target/release/arks`, and never validate with `DYLD_LIBRARY_PATH` set. Options: `--output DIR` (required), `--no-fairplay`, `--no-c2pa`, `--no-http3`, `--skip-build`. Deploy steps: `docs/deploy.md`.

### Testing
```bash
# Run all tests
cargo test --verbose

# Run a specific test
cargo test [test_name]
```

### Linting and Formatting
```bash
# Lint with clippy (same as CI)
cargo clippy --lib --bin arks --all-features -- -D warnings

# Check formatting (exclude vendor/fpssdk - Apple copyrighted code)
cargo fmt --check --package arkavo-rs --package fairplay-wrapper

# Apply formatting
cargo fmt --package arkavo-rs --package fairplay-wrapper
```

### Benchmarking
```bash
# Run benchmarks
cargo bench --bench benchmarks
```

### Running the Server
```bash
# Start dependencies
nats-server
redis-server

# Run the server
cargo run --bin arks
```

## Prerequisites

Install required dependencies:
```bash
brew install nats-server redis flatbuffers
```

### Key Generation (First Time Setup)

#### EC Key (Required - for NanoTDF)

Generate KAS EC private key:
```bash
openssl ecparam -genkey -name prime256v1 -noout -out recipient_private_key.pem
```

Validate the key:
```bash
openssl ec -in recipient_private_key.pem -text -noout
```

#### RSA Key (Optional - for Standard TDF / OpenTDFKit compatibility)

Generate KAS RSA-2048 private key:
```bash
openssl genrsa -out kas_rsa_private.pem 2048
```

Convert to PKCS#8 format (required for arks):
```bash
openssl pkcs8 -topk8 -inform PEM -outform PEM -in kas_rsa_private.pem -out kas_rsa_private_pkcs8.pem -nocrypt
```

Validate the key:
```bash
openssl rsa -in kas_rsa_private_pkcs8.pem -text -noout
```

Extract public key:
```bash
openssl rsa -in kas_rsa_private_pkcs8.pem -pubout -out kas_rsa_public.pem
```

#### TLS Certificates

Generate self-signed TLS certificates (for development):
```bash
openssl req -x509 -newkey rsa:4096 -keyout privkey.pem -out fullchain.pem -days 365 -nodes -subj "/CN=localhost"
```

### C2PA Signing Key Generation (Optional)

**Quick Setup (Recommended):**
```bash
./generate-c2pa-certs.sh
```

This generates:
- EC private key (P-256 curve, ES256 algorithm)
- Self-signed X.509 certificate valid for 1 year
- Proper file permissions (600 for private key)
- Location: Columbia, Maryland, US

**Manual Setup:**
```bash
# Generate EC private key (P-256 curve)
openssl ecparam -genkey -name prime256v1 -noout -out c2pa_private_key.pem

# Generate self-signed certificate (development only)
openssl req -new -x509 -key c2pa_private_key.pem -out c2pa_cert.pem -days 365 \
  -subj "/CN=Arkavo C2PA Signer/O=Arkavo/C=US/ST=Maryland/L=Columbia"
```

**Production:** Obtain certificates from a recognized CA or use the C2PA certificate infrastructure.

### FairPlay SDK Installation (Optional)

**Note:** FairPlay binaries are NOT included in this repository. See `docs/fairplay.md` for installation instructions.

Quick setup: Download SDK from Apple Developer Portal and copy `libfpscrypto` to `/usr/local/lib/`

## Architecture

### Core Components

**Binary** (`src/bin/main.rs`):
- Unified Axum server on single port (HTTP REST + WebSocket upgrade)
- Multi-threaded with optional TLS via rustls
- NATS integration for pub/sub messaging
- Redis integration for caching encrypted content
- Policy enforcement through pluggable contracts
- Handles ECDH key agreement, NanoTDF rewrap operations, and event routing

**Library** (`src/lib.rs`):
- NanoTDF binary parser implementing OpenTDF specification
- Supports Remote and Embedded policy types
- ECDSA signature verification with multiple curves (secp256r1, secp384r1, secp521r1, secp256k1)
- AES-GCM symmetric encryption modes

### Message Protocol

Binary messages use a type-byte prefix:
- `0x01`: PublicKey - ECDH key exchange
- `0x02`: KasPublicKey - KAS public key response
- `0x03`: Rewrap - NanoTDF rewrap request
- `0x04`: RewrappedKey - Rewrapped key response
- `0x05`: Nats - NATS message passthrough
- `0x06`: Event - FlatBuffers event handling

### Policy Contracts

Pluggable access control contracts in `src/bin/contracts/`:
- **Geofence** (`geo_fence_contract.rs`): 3D location-based access (lat/lon/altitude)
- **Content Rating** (`content_rating.rs`): Age-gated content filtering with rating categories (violent, sexual, profane, substance, hate, harm, mature, bully)
- **Media Policy** (`media_policy_contract.rs`): Streaming media DRM policy enforcement (subscriptions, rentals, geo-restrictions, concurrency, HDCP, device security)

Contracts are identified by unique SharedResource identifiers and enforce policy during rewrap operations.

### Event System

FlatBuffers-based event handling (schemas in `src/bin/schemas/`):
- **UserEvent**: Source-to-target user interactions with Redis retrieval. Events are stored under `event:<target_id>`.
- **CacheEvent**: Store encrypted content in Redis with optional TTL and one-time access
- **RouteEvent**: Route events to specific user profiles via NATS subject `profile.<publicID>`

### Connection State

Each WebSocket connection maintains:
- Ephemeral ECDH shared secret with random salt
- JWT claims (subject/publicID and age verification)
- Bidirectional message channel for NATS subscription forwarding

### Cryptography

- **Key Agreement**: ECDH using P-256 (secp256r1) with custom x-coordinate extraction
- **Session Keys**: HKDF-SHA256 key derivation from shared secret
- **Symmetric Encryption**: AES-256-GCM for rewrapping data encryption keys (DEK)
- **TLS**: Inbound TLS 1.3 only (`TLS_ALLOW_TLS12=true` re-admits 1.2 as a rollback; HTTP/3 is always 1.3), configurable certificate paths. Outbound `reqwest` clients (identity, platform) require TLS 1.3 via `modules::http_client::builder()`; see `docs/tls.md`

## Configuration

Environment variables:
```bash
export PORT=8443                                   # Unified server port (HTTP + WebSocket)
export TLS_CERT_PATH=/path/to/fullchain.pem        # Optional, disables TLS if not set
export TLS_KEY_PATH=/path/to/privkey.pem
export TLS_ALLOW_TLS12=false                       # Listener is TLS 1.3 only; true re-admits TLS 1.2 (ops rollback); true/false, 1/0, yes/no, anything else stops startup
export TLS_MTC_CERT_PATH=/path/to/mtc.pem           # Optional additional Merkle Tree Certificate (both or neither, needs TLS); sent only to a client that offers its key's ML-DSA scheme and names its issuer in certificate_authorities; re-read every 30 s; see docs/tls.md
export TLS_MTC_KEY_PATH=/path/to/mtc_key.pem        # Its PKCS#8 ML-DSA key; a key that is not the certificate's stops startup and --preflight
export TLS_MTC_KEY_TYPES=ml-dsa-87                  # Optional; comma list of ml-dsa-44, ml-dsa-65, ml-dsa-87 the MTC key may have (default shown); Let's Encrypt issues for ml-dsa-44 only; an unknown name stops startup
export KAS_KEY_PATH=/path/to/recipient_private_key.pem  # EC key for NanoTDF (required)
export KAS_RSA_KEY_PATH=/path/to/kas_rsa_private_pkcs8.pem  # RSA key for Standard TDF (optional); unset -> FairPlay profiles v1 and v2 are refused (403), ML-KEM key envelopes still open (docs/fairplay-key-envelope.md "ML-KEM only"); set but unreadable stops startup
export NATS_URL=nats://localhost:4222
export NATS_SUBJECT=nanotdf.messages
export REDIS_URL=redis://localhost:6379
export ENABLE_TIMING_LOGS=true                     # Performance logging
export RUST_LOG=info                               # Logging level

# Media DRM Configuration
export MAX_CONCURRENT_STREAMS=5                    # Max simultaneous streams per user
export ENABLE_MEDIA_ANALYTICS=true                 # Publish metrics to NATS
export MEDIA_METRICS_SUBJECT=media.metrics         # NATS subject for analytics events
export OAUTH_PUBLIC_KEY_PATH=/path/to/oauth_public.pem  # Optional; JWT signature validation for the local POST /kas/v2/rewrap only (unset -> that route skips validation). Not used by /ws or /media/v1
export ARKS_MEDIA_CLIENT_ID=arks-media                 # authnz-rs service client used for GetDecision (default shown)
export ARKS_MEDIA_CLIENT_SECRET=...                    # No default; start.sh env only. Unset -> FairPlay key requests 503
export OIDC_ISSUER=https://identity.arkavo.net         # Token endpoint {OIDC_ISSUER}/oauth/token; COSE keys {OIDC_ISSUER}/.well-known/cose-keys; every identity address must be https or startup stops (a debug build also takes http on loopback)
export MEDIA_PLATFORM_AUDIENCE=https://platform.arkavo.net  # Viewer CWT must carry this AND "arkavo" in aud
export MEDIA_KAS_URLS=https://platform.arkavo.net      # Accepted TDF key-access URLs (comma list, normalised)
export MEDIA_FPS_LEASE_SECONDS=3600                    # CKC lease; must be > 0; streaming licences only
export MEDIA_ENVELOPE_KMS_KEY_ID=arn:aws:kms:...      # Optional; KSM-only ML-KEM-1024 key in AWS KMS becomes the current envelope key (mlkem-wrapped, alg ML-KEM-1024); RSA envelope keys then only open older packages; must not be the platform KAS's ML-KEM key (checked at startup)
export MEDIA_ENVELOPE_RSA_KEY_PATH=/path/to/ksm_envelope_pkcs8.pem  # KSM-only RSA key (current unless MEDIA_ENVELOPE_KMS_KEY_ID is set) for the key-envelope profile; unset -> envelope manifests 403; must differ from KAS_RSA_KEY_PATH (docs/fairplay-key-envelope.md)
export MEDIA_ENVELOPE_RSA_RETIRED_KEY_PATHS=/path/old1.pem,/path/old2.pem  # Optional; retired envelope keys still accepted by KAO kid (first 32 hex of the SHA-256 of the SPKI DER); see "Key rotation" in docs/fairplay-key-envelope.md
export MEDIA_REQUIRE_ASSESSMENT=off                    # off (default) | on; on -> FairPlay keys only for key-envelope packages with a valid signed assessment; needs MEDIA_ENVELOPE_KMS_KEY_ID (docs/fairplay-key-envelope.md "Required assessment")
export MEDIA_ASSESSMENT_APP_ID=M8GS7ZT95Y.com.arkavo.ArkavoCreator  # Required when on; <TeamID>.<bundle id> whose App Attest signature is accepted
export MEDIA_ASSESSMENT_BUILD_CATEGORIES=2,4           # Accepted App Attest build categories (default shown: TestFlight, App Store)
export MEDIA_ASSESSMENT_WITHDRAWN_DIGESTS=             # Optional; comma list of configDigest values whose packages are refused
# FairPlay licensing also requires OPENTDF_PLATFORM_URL (see above)
# With KAS_RSA_KEY_PATH loaded, licensing also requires KAS_PROXY_MODE=rest|both (startup refuses otherwise)

# C2PA Content Authenticity Configuration (optional)
export C2PA_SIGNER=kms                                 # Required: kms (production; key in AWS KMS) or file (development only)
export C2PA_KMS_KEY_ID=arn:aws:kms:...                 # With C2PA_SIGNER=kms; must match the signer cert (checked at startup)
export C2PA_SIGNING_KEY_PATH=/path/to/c2pa_private_key.pem  # With C2PA_SIGNER=file
export C2PA_SIGNING_CERT_PATH=/path/to/c2pa_cert_chain.pem   # signer certificate, then the CA
export C2PA_REQUIRE_VALIDATION=true                # Enforce C2PA manifest validation
export C2PA_ALLOWED_CREATORS=arkavo:<uuid-1>,arkavo:<uuid-2>  # Optional; allowlist of passkey token subjects (sub), not emails
export C2PA_REQUIRE_ENTITLEMENT=true                  # Optional; signing needs the creator publish entitlement in arkavo_entitlements (403 otherwise); default false
export C2PA_REQUIRE_DEVICE=true                       # Optional (#133); signing also needs X-Entity-Token, an attested DeviceCheck CWT of the same account (iss + arkavo_account_id) whose arkavo_npe.app_id_hash (App Attest rpIdHash) matches C2PA_DEVICE_APP_IDS; 403 required=device_attestation otherwise; default false
export C2PA_DEVICE_APP_IDS=M8GS7ZT95Y.com.arkavo.ArkavoCreator  # Required with C2PA_REQUIRE_DEVICE; comma list of <TeamID>.<bundle id> (SHA-256d at startup) or 64-hex rpIdHashes
export C2PA_TRUST_ANCHORS_PATH=/path/to/c2pa_trust_anchors.pem  # Optional; PEM bundle /c2pa/v1/validate trusts (default: the CA certs in C2PA_SIGNING_CERT_PATH)
export C2PA_SIGN_LIMIT_PER_HOUR=120                     # /c2pa/v1/sign per token subject (needs a passkey CWT; one uuid exclusion = manifest box)
export C2PA_TSA_URL=https://ts-c2pa.ssl.com           # Optional RFC 3161 TSA, on the C2PA TSA trust list; when set, a TSA failure fails the sign request (15 s bound)
export C2PA_TSA_TRUST_ANCHORS_PATH=/path/to/C2PA-TSA-TRUST-LIST.pem  # Optional; TSA roots /c2pa/v1/validate trusts for timestamps only (docs/c2pa_video_drm.md "Timestamps")

# FairPlay Streaming Configuration (optional, requires --features fairplay)
export FAIRPLAY_CREDENTIALS_PATH=/path/to/fps/credentials  # when set, loaded at startup: a missing or unreadable file (or one the SDK refuses) stops startup and --preflight; see docs/fairplay.md
# See "FairPlay SDK Installation" section above for library setup

# Chain Validation Configuration (optional - blockchain-based session validation)
export CHAIN_RPC_URL=ws://chain.arkavo.net          # Optional, disables chain validation if not set

# OpenTDF Platform Reverse Proxy Configuration (optional)
export OPENTDF_PLATFORM_URL=https://platform.svc:8443  # Upstream platform base URL
export KAS_PROXY_MODE=connect                          # off | connect | rest | both
export AUTHZ_PROXY=on                                  # Forward /authorization.v2.* to platform (independent of KAS_PROXY_MODE)
export AUTHZ_PROXY_SERVICE_CLIENT_IDS=catalog-node     # Service clients allowed GetDecisionMultiResource (entity chain); persons get GetDecision about themselves only (read or publish); empty = none (docs/platform-proxy.md)

# NanoTDF /ws token audience
export NTDF_EXPECTED_AUDIENCE=https://platform.arkavo.net  # Exact-match `aud` on /ws CWTs; default shown

# HTTP/3 (requires --features http3)
export H3_BIND_HOST=0.0.0.0                            # QUIC bind address; pin to the public interface on a multi-homed host
export RTMP_BIND_HOST=0.0.0.0                          # RTMP bind address (IP literal; bad value or failed bind stops startup)
export APPLE_APP_SITE_ASSOCIATION_PATH=/path/to/apple-app-site-association.json  # default: ./apple-app-site-association.json

# Supervised start (docs/deploy.md "Supervised start"): LISTEN_FDS=2 serves on inherited fds 3 (TCP) and 4 (UDP, HTTP/3);
# `arks --preflight` checks and loads, then exits without binding; SIGTERM drains open connections up to 10 s.
# `arks-probe <bind-ip> <https-url>` (http3 feature) is the HTTP/3 health check: exit 0 only on 200 within 8 s.

# Moderation intake (arkavo-rs#77) — see docs/moderation.md for the rest
export MODERATION_INTAKE=on                            # off (default) | on
export MODERATION_REPORTS_TABLE=prod-moderation-reports  # DynamoDB table (reports and suspensions), required when on
export MODERATION_SUSPENSION_READER_IDS=opentdf-platform  # service clients that may GET suspensions (platform publishing_status); their token aud must also contain MEDIA_PLATFORM_AUDIENCE
export MODERATION_RECORDING_TAKEDOWNS=off             # off (default) | on: a report's takedown may name one recording by policy binding; only once the platform's KAS reads the takedown table's scope
export MODERATION_DYNAMODB_ENDPOINT=http://127.0.0.1:8000  # development only: DynamoDB Local; production uses AWS DynamoDB via arks-prod (docs/moderation.md)
export MODERATION_ALERTS=on                            # off (default) | on (arkavo-rs#191): APNs push to moderators' phones on a new report and after 12 and 20 h unanswered; phones read from identity GET /moderators/push (0.59.0); needs APNS_* (below) and OWNER_KAS_RELAY_CLIENT_SECRET, not OWNER_KAS=on
export MODERATION_PUBLISHING_APPROVALS=on             # off (default) | on: moderators approve accounts to publish (docs/moderation.md); requires ARKS_MODERATION_CLIENT_SECRET (client ARKS_MODERATION_CLIENT_ID, default arkavo-moderation) and MODERATION_ACCOUNTS_TABLE
export MODERATION_ACCOUNTS_TABLE=...                   # identity's credentials table; approval records about deleted accounts are removed at startup and daily
export MODERATION_TAKEDOWNS_TABLE=prod-moderation-takedowns  # with MODERATION_INTAKE=on: takedowns by TDF policy uuid, refused at FairPlay key release; unset -> off (no check). First load must succeed or arks does not start
export MODERATION_TAKEDOWN_READER_IDS=catalog-node      # service clients that may GET the active takedown list (same token rules as suspension readers, aud must contain MEDIA_PLATFORM_AUDIENCE); empty -> none
export TAKEDOWN_REFRESH_SECS=30                        # full-table scan interval (>= 1); a failure keeps the last list
export TAKEDOWN_STALE_ALARM_SECS=300                   # failed refreshes past this age log ERROR "takedown list stale" (the alarm)
export TAKEDOWN_SAVED_LIST_PATH=/var/db/arks/takedowns.saved  # optional; last good list, written after each scan; arks starts from it when the first scan fails (unset -> does not start)
export TAKEDOWN_SAVED_LIST_MAX_AGE_SECS=86400          # oldest saved copy arks starts from (default 24 h)

# Owner KAS address (arkavo-rs#163) — see docs/owner-kas.md
export OWNER_KAS=on                                    # off (default) | on; off -> /owner-kas/* 503
export OWNER_KAS_RELAY_CLIENT_SECRET=...               # required when on: the owner-kas-relay client at identity (not arks-media); reads route owner + push token, deletes unregistered tokens
# Route records and APNs tokens live at identity (authnz-rs 0.31.0); arks keeps only the Redis queue (deadline + 10 min)
export APNS_KEY_PATH=/path/to/AuthKey_W3CY524V6Y.p8    # with APNS_KEY_ID and APNS_TEAM_ID, all or none; production-only key, alerts go to api.push.apple.com only
export APNS_KEY_ID=W3CY524V6Y
export APNS_TEAM_ID=M8GS7ZT95Y
```

**Note:** For RSA key support (Standard TDF / OpenTDFKit compatibility):
- RSA support is optional - server works with EC keys only if `KAS_RSA_KEY_PATH` is not set
- When configured, the server supports both EC (NanoTDF) and RSA (Standard TDF) rewrap operations
- Public key endpoint supports algorithm parameter: `/kas/v2/kas_public_key?algorithm=rsa`
- RSA keys must be in PKCS#8 PEM format (use `openssl pkcs8` command to convert)
- Compatible with OpenTDFKit iOS SDK and other Standard TDF clients

**Note:** For C2PA video content authenticity:
- C2PA signing is optional and disabled if environment variables are not set
- Generate signing keys as described in the "C2PA Signing Key Generation" section above
- See `docs/c2pa_video_drm.md` for detailed C2PA integration documentation
- C2PA works with the existing TDF3 media DRM system for authenticated, encrypted video delivery

**Note:** For FairPlay Streaming integration (Apple DRM):
- Install libfpscrypto library as described in the "FairPlay SDK Installation" section above
- Set FAIRPLAY_CREDENTIALS_PATH to your FairPlay credentials directory
- Build with `cargo build --features fairplay`

**Note:** For Chain Validation (blockchain-based session validation):
- Chain validation is optional and disabled if `CHAIN_RPC_URL` is not set
- When enabled, rewrap requests require a `chain_session_id` in the JWT payload
- The KAS queries the arkavo-node blockchain to validate session grants
- Session data is cached with a 6-second TTL for performance

**Note:** For OpenTDF Platform reverse-proxy:
- Proxying is optional and disabled when `KAS_PROXY_MODE` is `off` or unset.
- `connect` forwards `/kas.AccessService/*` ConnectRPC routes.
- `rest` forwards `/kas/v2/rewrap`, replacing the local OpenTDF-compat shim. `/kas/v2/kas_public_key` is translated to the platform's ConnectRPC `PublicKey`, so key and `kid` come from the platform keyring.
- `both` forwards all of the above.
- `/ws` (NanoTDF) always stays local. See `docs/platform-proxy.md`.

**Note:** For the NanoTDF `/ws` token audience:
- `NTDF_EXPECTED_AUDIENCE` is compared with an exact string match against the token's `aud`.
- The token must name the same account as the session token in `X-Auth-Token`; otherwise 401.
- Default is `https://platform.arkavo.net`. A client still presenting a token minted for a
  retired hostname gets `401 Invalid NTDF token` with no fallback — pin this variable to the
  old audience to bridge a rollout. See `docs/hostname-policy.md`.

**Note:** For HTTP/3 (QUIC) support:
- Optional and disabled unless built with `--features http3`.
- Only spawned when TLS is enabled; binds UDP on the same `$PORT` as the TCP listener.
- Serves the HTTP request/response surface (rewrap, kas_public_key, media, `.well-known`); `/ws` stays on TCP/HTTP-1.1 (classic WebSockets can't ride HTTP/3).
- TCP responses advertise `Alt-Svc: h3=":$PORT"`. **Open UDP ingress** on `$PORT` (firewall/LB/security-groups).
- 0-RTT is disabled (replay safety for non-idempotent rewrap/key-request). See `docs/http3.md`.

## FlatBuffers Schema Compilation

If modifying schemas (typically not needed):
```bash
flatc --binary --rust idl/event.fbs
flatc --binary --rust idl/entity.fbs
flatc --binary --rust idl/metadata.fbs
```

Generated files are in `src/bin/schemas/`.

## Code Organization

- `src/lib.rs` - NanoTDF parser library
- `src/bin/main.rs` - WebSocket and HTTP server binary
- `src/bin/contracts/` - Policy enforcement modules
  - `c2pa_policy_contract.rs` - C2PA content authenticity validation
  - `media_policy_contract.rs` - Media DRM policy enforcement (includes C2PA integration)
  - `content_rating.rs` - Age-gated content filtering
  - `geo_fence_contract.rs` - Location-based access control
- `src/bin/schemas/` - FlatBuffers generated code
- `src/session_manager.rs` - Media playback session tracking (includes C2PA metadata)
- `src/media_metrics.rs` - Analytics and performance monitoring (includes C2PA events)
- `src/modules/c2pa_signing.rs` - C2PA signing server for video content authenticity
- `src/modules/http_rewrap.rs` - OpenTDF-compatible RESTful rewrap endpoint
- `src/modules/media_api.rs` - Media DRM-specific API endpoints
- `src/modules/fairplay.rs` - FairPlay Streaming integration (optional feature)
- `src/modules/crypto.rs` - Cryptographic primitives
- `src/modules/tls_profile.rs` - TLS policy for every listener (crypto-profile, AWS-LC FIPS); see `docs/tls.md`
- `src/modules/tls_ml_dsa.rs` - ML-DSA-44/65 handshake keys for that certificate, and `TLS_MTC_KEY_TYPES`
- `src/modules/tls_mtc.rs` - Optional additional Merkle Tree Certificate: selection rule, reload; see `docs/tls.md`
- `src/modules/moderation/` - Report intake, moderator queue and actions (DynamoDB + NATS); see `docs/moderation.md`
- `src/modules/owner_kas/` - Owner KAS relay: Rewrap queue (Redis), route owner and push token read from identity, APNs hint; see `docs/owner-kas.md`
- `vendor/fpssdk/` - Apple FairPlay SDK Rust module (optional)
- `crates/fairplay-wrapper/` - Safe Rust wrapper for FairPlay SDK (optional)
- `docs/c2pa_video_drm.md` - C2PA + TDF3 integration documentation
- `tests/` - Integration tests (includes `c2pa_video_tests.rs`)
- `benches/` - Performance benchmarks

## Media DRM Architecture

### Overview

The server implements a TDF3-based DRM system for HLS/DASH streaming media. Each media segment is individually protected as a TDF3 object, enabling policy-driven, secure media delivery.

### API Endpoints

**OpenTDF Compatibility:**
- `GET /kas/v2/kas_public_key` - Retrieve KAS public key
- `POST /kas/v2/rewrap` - OpenTDF rewrap endpoint (JWT-signed requests)

**C2PA Content Authenticity Endpoints:**
- `POST /c2pa/v1/sign` - Sign C2PA manifest with pre-computed hash
- `POST /c2pa/v1/validate` - Validate C2PA manifest (content or collection hash; optional request anchors and crJSON; reports signer, parent ingredient, timestamp trust; `validation_time` is refused)
(See `docs/c2pa_video_drm.md` for detailed API documentation)

**Moderation Endpoints** (`MODERATION_INTAKE=on`, see `docs/moderation.md`):
- `POST /moderation/v1/reports` - Signed-in viewer files a report (session CWT bearer)
- `GET /moderation/v1/reports` / `GET|PATCH /moderation/v1/reports/:id` - Moderator queue and response (session CWT with `moderator` in `arkavo_roles`, granted at identity; `MODERATION_MODERATORS` was removed and stops startup if set)
- `GET /moderation/v1/suspensions/:subject` - Platform reads an account's publishing suspension (service CWT; 200 `suspended` true/false, never 404; 503 when the intake is off)
- `GET /moderation/v1/review-access` - Platform reads the attribute values reports in `reviewing` name (same service clients as suspensions)
- `DELETE /moderation/v1/suspensions/:subject` - Moderator lifts a suspension (`{"reason"}` required; recorded, never deleted; never their own account)
- `POST /moderation/v1/publishing-approvals/lookup` / `POST …/actions` / `GET /moderation/v1/publishing-approvals` - Moderator looks an account up by full handle, approves or revokes publishing (passkey-signed action), and lists who did what (`MODERATION_PUBLISHING_APPROVALS=on`, else 503 `approvals_off`)
- `PUT|DELETE /moderation/v1/takedowns/:policyUuid` - Moderator takes a TDF policy uuid down (`{reason, reportId?}`) or lifts it (`{reason}`); lowercase canonical uuid; one item per uuid, `scope` `all` or (from a report) `recording`, never deleted, history appended (`MODERATION_TAKEDOWNS_TABLE` set)
- `GET /moderation/v1/takedowns?state=active|lifted` - Moderator lists takedowns (full items). A listed takedown reader (service CWT, `MODERATION_TAKEDOWN_READER_IDS`) may list `active` only and gets `{"complete":true,"takedowns":[{policyId, decidedAt, reportId?, payloadHash?, reportReasons?}]}` sorted by `policyId` (each at most once), from a fresh scan (503 rather than a partial list, and 503 over 20,000 items or 4 MiB; lifts are inferred from absence); PUT/DELETE/`lifted` are 403 for it
- Reports take an optional `policyId` (lowercase uuid; may be the only target); actioning one with `takedown` needs a `verifiedTarget` (the recording the moderator opened) or a uuid already taken down, else 409. A report is a TDF-JSON document signed with the reporter's passkey, nothing else (422); see `docs/moderation.md` "Report format". `fromCreator` (unverified: reporter's `sub` equals `creator`) is stored and filterable with `GET /moderation/v1/reports?fromCreator=true`; it triggers nothing

**Owner KAS Endpoints** (`OWNER_KAS=on`, see `docs/owner-kas.md`): a relay, never an access decision
- `POST /owner-kas/v1/routes/:route_id/kas.AccessService/Rewrap` - Receiver's OpenTDF Rewrap (owner-KAS token + signed request under its `cnf`); 202 + `Location`
- `GET /owner-kas/v1/requests/:request_id` - Receiver polls: 202 pending, 200 the owner's answer, 410 expired
- `GET /owner-kas/v1/routes/:route_id/requests`, `PUT /owner-kas/v1/requests/:request_id/response` - Owner (session CWT); route records and push tokens are registered at identity

**Media DRM Endpoints:**
- `POST /media/v1/session/start` - Initialize playback session
- `POST /media/v1/key-request` - Request wrapped DEK for media segment (optimized fast path)
- `POST /media/v1/session/:session_id/heartbeat` - Update session activity
- `DELETE /media/v1/session/:session_id` - Terminate playback session
- `GET /media/v1/certificate` - FairPlay certificate (unauthenticated)
- `GET /media/v1/envelope-key` - Current key-envelope wrapping key `{kid, alg, publicKey}` for producers (unauthenticated; 503 when the profile is off)

**`/media/v1` request contract:**
- All `/media/v1/*` routes except `GET /media/v1/certificate` and `GET /media/v1/envelope-key` require `Authorization: Bearer <passkey CWT>`. The token `aud` must contain both `arkavo` and `MEDIA_PLATFORM_AUDIENCE`; `sub` must be person-shaped and the token must carry no agent markers.
- Sessions are keyed by the token `sub`; the body `userId` is ignored. Heartbeat and delete require the same `sub`.
- FairPlay key requests need `spcData` and the full base64 `tdfManifest`; `tdfWrappedKey` is gone. Two package profiles, told apart by the policy (arkavo-ios ADR-0055); full contract in `docs/fairplay.md`. **Profile v1** (no `arkavo:components`): exactly one wrapped key-access object for a KAS in `MEDIA_KAS_URLS`; clients MUST use `skd://<policy uuid>` as the SPC asset id, the server passes the bare policy uuid to the SDK and a mismatch with the SPC's asset id is only logged as a warning; the CKC carries the first 16 bytes of the DEK as `uhd`; `component` is ignored. **Profile v2** (policy with `arkavo:components`): one wrapped 16-byte key per component (`video`, then optionally `audio`), each with its own policy binding and a `keyBinding` over the component id, no shared keys; the request needs `component` and `assetId` = the policy uuid; the SPC asset id MUST be `<policy uuid>/<id>` (a mismatch drops the CKC); `video` is issued as `uhd`, `audio` as `audio`, both with HDCP Type 1; every refusal is the generic 403 "manifest refused". Both: policy with a uuid and at least one `dataAttributes` entry; the policy uuid must be a hyphenated UUID, either case (36 bytes, hyphens at 8/13/18/23, hex elsewhere; else the generic 403), lowercased at once, and the uuid part of the `assetId` and SPC asset id comparisons ignores case; `encryptionInformation.method.iv` is the 16-byte content IV in base64, carried in the CKC. The binding is `base64(HMAC-SHA256(key, <base64 policy string>))` (hex form refused); the key is wrapped with RSA-OAEP SHA-1. The platform `GetDecision` must permit; the CKC carries a `MEDIA_FPS_LEASE_SECONDS` lease and is streaming-only.
- Session start must send `protocol: "fairplay"`; it defaults to tdf3, and a key request on such a session returns 400.
- TDF3 media key requests are disabled (403).
- Takedowns (`docs/moderation.md` "Takedowns"): after the manifest verifies and before the platform decision, a policy uuid in the in-memory active takedown list gets 403 `{"error":"forbidden","message":"content removed","reason":"content_removed"}`; the only other `reason` is `assessment_refused`, for a package that fails the required assessment (`MEDIA_REQUIRE_ASSESSMENT=on`). Session start with an `assetId` in the list gets the same 403 as a hint only (caller text); key release enforces.
- Key-envelope profile (policy with `arkavo:fpsProfile`, see `docs/fairplay-key-envelope.md`): also needs base64 `tdfPayload`; refused unless `MEDIA_ENVELOPE_KMS_KEY_ID` or `MEDIA_ENVELOPE_RSA_KEY_PATH` is set; `mlkem-wrapped` key access objects must carry the KMS key's `kid`; the session `assetId` must be the policy uuid; producers wrap to `GET /media/v1/envelope-key` and write its `kid`. The body is read only after the token verifies (6 MiB limit).
- Errors: 401 missing, invalid or expired token, or no platform audience (sign in again); 400 `invalid_request` (missing `tdfManifest` or `spcData`, missing `tdfPayload` for an envelope manifest, bad base64, oversized `spcData`, manifest not JSON, missing or malformed `method.iv`, or session protocol not fairplay); 403 not a person, session not owned, a parseable manifest that fails the checks, or a profile v2 request with a missing or unknown `component`, an `assetId` other than the policy uuid, or an SPC asset id other than `<policy uuid>/<id>` (all the generic "manifest refused"), a package that fails the required assessment ("assessment refused", `reason` `assessment_refused`), or a platform deny or refusal (generic "platform refused"); 429 `concurrency_limit` on session start; 404 `session_not_found` on heartbeat for a session that no longer exists; 503 platform, identity or credential unavailable.

### Session Management

**Session Lifecycle:**
1. Client calls `/media/v1/session/start` with user/asset identifiers
2. Server validates concurrency limits and creates session in Redis
3. Client requests segment keys via `/media/v1/key-request`
4. Client sends periodic heartbeats to keep session alive (5-minute timeout)
5. Client terminates session when playback ends

**Session State:**
- `Starting` - Session created, not yet playing
- `Playing` - Active playback
- `Paused` - Playback paused
- `Stopped` - Playback finished

Sessions automatically expire after 5 minutes without heartbeat.

### Policy Enforcement

The **Media Policy Contract** (`src/bin/contracts/media_policy_contract.rs`) validates:

**Subscription Requirements:**
- Active subscription status
- Subscription tier (free, basic, premium)
- Content access level (e.g., UHD requires premium)

**Rental Windows:**
- Time-limited access from purchase (e.g., 7 days)
- Playback window from first play (e.g., 48 hours)
- First-play tracking stored in Redis

**Concurrency Limits:**
- Maximum simultaneous streams per user (configurable)
- Real-time session counting via Redis

**Geo-restrictions:**
- IP-based country filtering
- Content regional availability

**Device Security:**
- HDCP Type 0/1 requirements (HD/UHD content)
- Security level validation (baseline/main)
- Virtual machine detection and blocking

### Performance Metrics

**Key Delivery:**
- Target: < 50ms P95 latency
- Measured via in-memory sliding window (last 1000 requests)
- Exposed via `/metrics` endpoint (planned)

**Analytics Events:**
Published to NATS topics under `media.metrics.*`:
- `key_request` - Key delivery success/failure with latency
- `session_start` - Playback session initiated
- `session_end` - Playback session terminated
- `policy_denial` - Access denied with reason
- `concurrency_limit` - Concurrent stream limit hit
- `rental_window` - Rental first-play or expiry events

### TDF3 Media Workflow (key delivery disabled)

**Note:** TDF3 media key requests currently return 403; only FairPlay key delivery is active. The workflow below is historical.

**Content Preparation:**
1. Encrypt each HLS/DASH segment with unique DEK
2. Wrap segment as TDF3 object with embedded KAS URL
3. Generate HLS manifest referencing TDF3 segments

**Playback Flow:**
1. Client starts session → receives `session_id`
2. Client fetches HLS manifest
3. For each segment:
   - Client extracts NanoTDF header
   - Client requests key via `/media/v1/key-request` (sends header + session_id)
   - Server validates session, rewraps DEK, returns wrapped key
   - Client decrypts segment and plays
4. Client sends heartbeats during playback
5. Client terminates session on finish/error

### Rental Window Implementation

**Purchase Flow:**
- User purchases rental → server stores `purchase_timestamp`
- Rental duration: 7 days from purchase (configurable)

**First Play:**
- First key request sets `first_play_timestamp` in Redis
- Playback duration: 48 hours from first play (configurable)

**Validation:**
- Each key request checks both windows
- Access denied if either window expired

### Example Configuration

```bash
# Start dependencies
nats-server
redis-server

# Configure unified server (single port for HTTP + WebSocket)
export PORT=8443
export MAX_CONCURRENT_STREAMS=2
export ENABLE_MEDIA_ANALYTICS=true
export MEDIA_METRICS_SUBJECT=media.metrics

# Run server
./run-arks.sh
```

**Server Endpoints:**
- WebSocket: `ws://localhost:8443/ws`
- HTTP API: `http://localhost:8443/`
- KAS Public Key: `http://localhost:8443/kas/v2/kas_public_key`
- Media Key Request: `http://localhost:8443/media/v1/key-request`

## Versioning

- **Every PR bumps `version` in `Cargo.toml`** (and the matching `arkavo-rs` entry in `Cargo.lock`, via `cargo update -p arkavo-rs --offline` or any build), so the version in the build log names what is running.
- Semver while pre-1.0: a new feature, route or configuration variable, or a change to an external contract → minor (`0.9.5` → `0.10.0`); a fix, refactor, dependency, docs or CI change → patch (`0.10.0` → `0.10.1`).
- Say the new version in the PR title, e.g. `feat(x): … (0.10.0)`. If `main` moves past your version before merging, re-bump above it.
- Tag the merge commit with the bare version when it is deployed, e.g. `0.11.0`; no `v` prefix (`v0.10.0` and older are legacy).

## Important: Vendor Directory

- `vendor/fpssdk/` contains Apple copyrighted FairPlay SDK code — **NEVER modify these files**
- Do not run `cargo fmt --all` as it will reformat vendor code; use `cargo fmt --package arkavo-rs --package fairplay-wrapper` instead
- CI uses `cargo fmt --check --package arkavo-rs --package fairplay-wrapper` to avoid formatting vendor files

## Security Notes

- Private keys (KAS, TLS) must never be committed to version control
- `OAUTH_PUBLIC_KEY_PATH` only controls signature validation on the local `POST /kas/v2/rewrap` (mounted when `KAS_PROXY_MODE` is off or connect); when unset, that route skips signature validation. Set it in production.
- `/ws` requires an identity session CWT in `X-Auth-Token` on the upgrade (both audiences, person subject; no passkey session needed); a missing, invalid, expired or wrong-audience token (registration, device or purpose) is 401; a verified token that is not a person's (service or agent) is 403. The connection is closed (1008 `session expired`) when that token expires.
- `/ws` ignores text messages; the legacy JWT text message and its `JWT_VALIDATION_DISABLED` and `JWT_PUBLIC_KEY_PATH` settings were removed.
- `/media/v1` is always verified: passkey CWTs are checked against the COSE keys at `{OIDC_ISSUER}/.well-known/cose-keys`.
- Self-signed certificates are for development only
- Session IDs should be treated as secrets (contain user_id + asset_id)
- Apple App Site Association file (`apple-app-site-association.json`) is served at `/.well-known/apple-app-site-association`
- put documentation under /docs .  for short-term (status-like) docs don't commit.