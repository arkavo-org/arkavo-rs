# FairPlay Streaming Integration

Apple FairPlay Streaming support for DRM-protected media delivery to Apple devices (iOS, tvOS, macOS, Safari).

**SDK Version:** 26
**Feature Flag:** `fairplay` (disabled by default)
**Status:** ✅ **Production Ready** - Implementation complete and all compilation issues resolved

## Overview

This integration provides dual-protocol DRM support:

- **TDF3** (NanoTDF): OpenTDF-based DRM for all platforms
- **FairPlay**: Apple-specific DRM for iOS/tvOS/macOS/Safari

Both protocols share unified session management and policy enforcement.

## Prerequisites

### 1. Apple FairPlay Streaming Agreement

Production deployment requires a valid Apple FairPlay Streaming agreement. Contact Apple Developer Relations.

### 2. FairPlay SDK

**SDK Rust Module:**
The SDK Rust module is included in `vendor/fpssdk/` (committed to repository).

**Cryptographic Library (libfpscrypto):**
The prebuilt binaries are **NOT** included in the repository for license compliance and security reasons. You must install them separately:

1. **Download FairPlay Streaming Server SDK 26** from [Apple Developer Portal](https://developer.apple.com/streaming/fps/)
2. **Extract to** `vendor/FairPlay_Streaming_Server_SDK_26/` (gitignored)
3. **Install libfpscrypto library**:

   **Option A: System-wide installation (recommended)**
   ```bash
   # macOS
   sudo cp vendor/FairPlay_Streaming_Server_SDK_26/Development/lib/macos/libfpscrypto.dylib /usr/local/lib/

   # Linux x86_64
   sudo cp vendor/FairPlay_Streaming_Server_SDK_26/Development/lib/linux/x86_64/libfpscrypto.so /usr/local/lib/

   # Linux ARM64
   sudo cp vendor/FairPlay_Streaming_Server_SDK_26/Development/lib/linux/aarch64/libfpscrypto.so /usr/local/lib/
   ```

   **Option B: Custom location**
   ```bash
   export FPSSDK_LIB_PATH=/path/to/fairplay/lib
   ```

   **Option C: Temporary build**
   ```bash
   LIBRARY_PATH=/path/to/fairplay/lib cargo build --features fairplay
   ```

4. **Credentials** are in `Development/Key_Server_Module/credentials/`

### 3. Credentials

- **Development credentials**: For testing (included with SDK)
- **Production credentials**: Obtain from Apple Developer Portal

⚠️ **Never commit credentials to version control**

## Building

**Prerequisites:** Install libfpscrypto as described above.

```bash
# Build WITHOUT FairPlay (default)
cargo build

# Build WITH FairPlay
cargo build --features fairplay

# If library not in system path, use LIBRARY_PATH
LIBRARY_PATH=/usr/local/lib cargo build --features fairplay

# Run with FairPlay
export FAIRPLAY_CREDENTIALS_PATH=./vendor/FairPlay_Streaming_Server_SDK_26/Development/Key_Server_Module/credentials
# macOS runtime (if library not in system path)
export DYLD_LIBRARY_PATH=/usr/local/lib
cargo run --features fairplay

# Test with FairPlay (when tests are updated)
cargo test --features fairplay
```

**Build Output:**
You should see one of:
- `Using FairPlay SDK from system path: /usr/local/lib`
- `Using FairPlay SDK from FPSSDK_LIB_PATH: /custom/path`
- `Using FairPlay SDK from prebuilt directory: ...` (legacy, if binaries still present)

## Configuration

### Environment Variables

```bash
# Required: Path to FairPlay credentials directory
export FAIRPLAY_CREDENTIALS_PATH=/path/to/credentials
```

**Default path (if not set):**
```
./vendor/FairPlay_Streaming_Server_SDK_26/Development/Key_Server_Module/credentials
```

**Loaded at startup.** With `FAIRPLAY_CREDENTIALS_PATH` set, arks loads the
credentials before anything else, as the first licence request would, and
refuses to start (and `arks --preflight` exits non-zero) when they don't load:

- no `certificates.json` or `test_certificates.json` in the directory;
- the JSON doesn't parse or lists no certificates;
- a file it names (`certificate`, `1024-private-key`, `2048-private-key`,
  `provisioning-data`) is missing, not a file, or unreadable by the account
  arks runs as;
- the SDK refuses the files (a key that doesn't parse, a certificate of the
  wrong version);
- the first entry's `certificate`, served at `GET /media/v1/certificate`,
  can't be read.

The error names the file and the reason, never its contents. Without
`FAIRPLAY_CREDENTIALS_PATH` (development) arks starts as before and falls back
to the SDK sample credentials; a failure then only disables FairPlay.

### Credentials Directory Structure

The credentials directory must contain:
- `certificates.json` or `test_certificates.json`
- FPS certificate files (`*.bin`)

The SDK itself reads only `FPS_CERT_PATH` (the path of the certificates JSON
file). When it is unset, arks points it at `certificates.json` in this
directory, or at `test_certificates.json` if there is no `certificates.json`.

## Architecture

### Crate Structure

```
arkavo-rs/
├── vendor/fpssdk/              # Apple's SDK Rust module (committed)
│   ├── src/lib.rs             # FFI bindings (66+ files)
│   ├── build.rs               # Links libfpscrypto.dylib
│   ├── prebuilt/macos/libfpscrypto.dylib
│   └── Cargo.toml
├── crates/fairplay-wrapper/    # Safe Rust wrapper
│   ├── src/lib.rs             # FairPlayKeyServer, SpcRequest, CkcResponse
│   └── Cargo.toml
├── src/modules/fairplay.rs     # FairPlayHandler (integration layer)
└── src/modules/media_api.rs    # Protocol detection & routing
```

### Protocol Auto-Detection

The `/media/v1/key-request` endpoint automatically detects protocol from request payload:

| Protocol | Required Fields |
|----------|----------------|
| **TDF3** | `nanotdf_header` + `client_public_key` |
| **FairPlay** | `spc_data` |

### Unified Session Management

Both protocols use the same `PlaybackSession` structure:

```rust
pub struct PlaybackSession {
    pub session_id: String,
    pub user_id: String,
    pub asset_id: String,
    pub protocol: MediaProtocol,  // TDF3 or FairPlay
    pub segment_index: Option<u32>,
    pub state: SessionState,
    // ... other fields
}
```

## API Endpoints

### Start Playback Session

```http
POST /media/v1/session/start
Authorization: Bearer <passkey CWT>
Content-Type: application/json

{
  "assetId": "asset_456",
  "protocol": "fairplay"  // required for FairPlay; defaults to "tdf3", and key requests on a tdf3 session return 400
}
```

**Response:**
```json
{
  "sessionId": "<sub>:asset_456:<uuid>",
  "status": "started"
}
```

### Request Key (Auto-detects Protocol)

#### FairPlay Request

```http
POST /media/v1/key-request
Authorization: Bearer <passkey CWT>
Content-Type: application/json

{
  "sessionId": "session_id",
  "assetId": "3f1c9e2a-7b4d-4e8f-9a21-5c6d7e8f9a0b",
  "segmentIndex": 0,
  "spcData": "base64_encoded_spc_from_client",
  "tdfManifest": "base64_encoded_full_tdf_manifest",
  "component": "video"
}
```

**Response:**
```json
{
  "sessionPublicKey": "",
  "wrappedKey": "base64_encoded_ckc",
  "status": "success",
  "metadata": {
    "protocol": "fairplay",
    "lease_seconds": 3600
  }
}
```

The service supports two package profiles, told apart by the policy (arkavo-ios ADR-0055).

**Profile v1** (a policy without `arkavo:components`; kept while any viewer build reads it):
Clients MUST use `skd://<policy uuid>` as the asset id in the SPC. The server passes the bare
policy uuid to the FairPlay SDK; a mismatch with the SPC's asset id is only logged as a warning.
The manifest must have exactly one wrapped key-access object for an accepted KAS
(`MEDIA_KAS_URLS`). The CKC carries the first 16 bytes of the DEK as `uhd` content. `component`
is ignored.

**Profile v2** (a policy with an `arkavo:components` member):
- The policy lists the package's components: `{"id":"video","kind":"video","keyBinding":…}`,
  then optionally `{"id":"audio","kind":"audio","keyBinding":…}`, each with exactly those keys.
  `keyBinding` is `base64(HMAC-SHA256(key, "arkavo:fps:component:v1:" + id))`.
- `keyAccess` holds one wrapped key per component, in the list's order. Each must name an
  accepted KAS, unwrap to exactly 16 bytes, and carry its own policy binding, computed with its
  own key. No two components may share a key.
- The request must carry `"component":"<id>"` naming one of the components, and `assetId` must
  be the policy uuid. The client's SPC asset id MUST be `<policy uuid>/<id>`, which is
  `skd://<policy uuid>/<id>` without the scheme.
- The CKC carries the component's key: `video` as `uhd` content, `audio` as `audio` content.
  The SDK `asset-id` is `<policy uuid>/<id>`.
- Every refusal is the same 403 `forbidden` ("manifest refused"), and the specific reason is only
  logged. A refusal happens before the platform decision when the manifest or policy repeats a
  JSON key, the list has any other shape, the key-access count differs from the component count,
  a key fails any of the checks above, `component` is missing or unknown, or `assetId` is not the
  policy uuid. The SDK reads the SPC's asset id in the same call that computes the CKC, so a
  mismatch there drops the CKC; it is never returned.
- Each component's acquisition and each component's renewal is its own license request, with its
  own session (start, key request, end).

Both profiles: the policy needs a uuid and at least one `dataAttributes` entry, and neither the
manifest nor the decoded policy may repeat a JSON key (refused before the profile is chosen).

**The policy uuid** (every profile, including the key envelope) must be a hyphenated UUID in
either case: exactly 36 bytes, hyphens at offsets 8, 13, 18 and 23, ASCII hex everywhere else.
A 32-hex, braced or `urn:uuid:` uuid, whitespace or an empty value is refused with the generic
403 (logged reason "policy uuid is not a uuid"). The service lowercases it at once, so the
takedown lookup, the SDK `asset-id`, the PDP `ephemeralId`, logs and NATS all see the lowercase
form. The uuid part of the comparisons with what the client sent ignores case: the session and
request `assetId` (key envelope and v2), and the SPC asset id (`<policy uuid>` or
`<policy uuid>/<id>`). A client that copies an uppercase uuid from its manifest still matches,
and the `/<id>` part is still compared exactly. Producers should write lowercase.
`encryptionInformation.method.iv` must be the recording's 16-byte content IV in base64. In
profile v1 a missing or malformed IV is a broken package and gets 400 `invalid_request`, not 403;
in profile v2 it is the generic 403 "manifest refused". The CKC carries it.
Every license, v1 and v2, is issued with `cbcs` encryption and requires HDCP Type 1; where the
content type is `uhd` (all of v1, and v2 `video`) it also requires security level Main.
The policy binding is `base64(HMAC-SHA256(key, <base64 policy string>))`; the hex form is refused.
The platform `GetDecision` must permit. The CKC carries a lease of `MEDIA_FPS_LEASE_SECONDS` and
is streaming-only. `tdfWrappedKey` is no longer accepted.

#### TDF3 Request (disabled)

TDF3 media key requests return 403. The shape below is historical.

```http
POST /media/v1/key-request
Authorization: Bearer <passkey CWT>
Content-Type: application/json

{
  "sessionId": "session_id",
  "assetId": "asset_456",
  "segmentIndex": 0,
  "nanotdfHeader": "base64_encoded_header",
  "clientPublicKey": "-----BEGIN PUBLIC KEY-----\n..."
}
```

### Session Heartbeat

```http
POST /media/v1/session/:sessionId/heartbeat
Authorization: Bearer <passkey CWT>
Content-Type: application/json

{
  "state": "playing",
  "segmentIndex": 5
}
```

### End Session

```http
DELETE /media/v1/session/:sessionId
Authorization: Bearer <passkey CWT>
```

## Client Workflow

### FairPlay Playback Flow

1. **Initialize Session**
   ```
   Client → POST /media/v1/session/start → Server
   Client ← session_id ← Server
   ```

2. **Generate SPC** (client-side using native FairPlay APIs)
   ```swift
   // iOS/tvOS/macOS example
   let contentKeyRequest = AVContentKeyRequest(...)
   let spcData = try await contentKeyRequest.makeStreamingContentKeyRequestData(...)
   ```

3. **Request CKC**
   ```
   Client → POST /media/v1/key-request {spcData: base64(spc)} → Server
   Server validates session, enforces policy
   Server → FairPlay SDK → processes SPC → generates CKC
   Client ← {wrappedKey: base64(ckc)} ← Server
   ```

4. **Process CKC** (client-side)
   ```swift
   let ckcData = Data(base64Encoded: response.wrappedKey)
   contentKeyRequest.processContentKeyResponse(AVContentKeyResponse(fairPlayStreamingKeyResponseData: ckcData))
   ```

5. **Play Content** + Send periodic heartbeats

6. **End Session** when playback completes

## Policy Enforcement

The Media Policy Contract (`src/bin/contracts/media_policy_contract.rs`) validates all requests:

### Subscription Requirements
- Active subscription status
- Subscription tier (free, basic, premium)
- Content access level (e.g., UHD requires premium)

### Rental Windows
- **Purchase window**: 7 days from purchase timestamp
- **Playback window**: 48 hours from first play
- First-play tracking stored in Redis

### Concurrency Limits
- Maximum simultaneous streams per user (configurable via `MAX_CONCURRENT_STREAMS`)
- Real-time session counting via Redis

### Geo-restrictions
- IP-based country filtering
- Content regional availability

### Device Security
- **HDCP requirements**: Type 0 (HD), Type 1 (UHD)
- **Security level**: Baseline, Main
- **VM detection**: Block virtual machines for premium content

## Performance

### Target Metrics
- **Key delivery latency**: < 50ms P95
- **Session creation**: < 100ms
- **SDK processing**: < 20ms (SPC → CKC)

### Monitoring

Analytics events published to NATS (`media.metrics.*`):

- `key_request` - Success/failure with latency
- `session_start` - Playback initiated
- `session_end` - Playback terminated
- `policy_denial` - Access denied with reason
- `concurrency_limit` - Stream limit hit
- `rental_window` - First play or expiry events

## Security Considerations

### Credentials Management
- Store credentials in secure, access-controlled directories
- Use different credentials for development vs. production
- Rotate production credentials periodically
- Never log credential contents

### Key Management
- Content keys (DEKs) should be randomly generated per asset/segment
- DEKs never transmitted in plaintext
- FairPlay CKC contains encrypted DEK
- Key rotation recommended for long-lived content

### Network Security
- Use TLS for all API endpoints
- All `/media/v1/*` routes except `GET /media/v1/certificate` require a passkey CWT (`aud` containing `arkavo` and `MEDIA_PLATFORM_AUDIENCE`, person-shaped `sub`, no agent markers). Sessions are keyed by `sub`; body `userId` is ignored.
- Errors: 401 missing, invalid or expired token, or no platform audience (sign in again); 400 `invalid_request` (missing `tdfManifest` or `spcData`, bad base64, oversized `spcData`, manifest not JSON, session protocol not fairplay, or an SPC the FairPlay SDK refuses as malformed); 403 not a person, a session that is missing or not owned by the caller (key request, heartbeat and terminate), a parseable manifest that fails the checks (generic "manifest refused"), or a platform deny or refusal (generic "platform refused"); 429 `concurrency_limit` on session start; 404 `session_not_found` on heartbeat only if the session expires between the ownership check and the update; 503 platform, identity or credential unavailable, a FairPlay SDK or credential fault, or the session store (Redis) unavailable on start, heartbeat, terminate or key request. An unset `ARKS_MEDIA_CLIENT_SECRET` gives 503 on FairPlay key requests.
- With licensing configured and `KAS_RSA_KEY_PATH` loaded, arks refuses to start unless `KAS_PROXY_MODE` is `rest` or `both`: the local `/kas/v2/rewrap` shim would release the same RSA-wrapped keys without a policy decision.
- Implement rate limiting on key request endpoints
- Monitor for anomalous request patterns

## Troubleshooting

### SDK Initialization Fails

**Symptom:** arks exits at startup with `FairPlay credentials: …` (with
`FAIRPLAY_CREDENTIALS_PATH` set), or logs `Failed to initialize FairPlay
handler` (without it)

**Causes:**
- Credentials path incorrect or inaccessible
- Missing `certificates.json` or certificate files
- Invalid certificate format

**Solution:**
```bash
# Check credentials directory
ls -la $FAIRPLAY_CREDENTIALS_PATH

# Verify files exist
test -f $FAIRPLAY_CREDENTIALS_PATH/test_certificates.json && echo "Found"
```

### Key Request Returns Error

**Symptom:** `errorDomain: FairPlayStreaming, errorCode: -42XXX`

**Common Errors:**
- `-42652`: Certificate invalid or expired
- `-42650`: SPC format invalid
- `-42660`: Content ID mismatch

**Solution:**
- Verify SPC is base64-encoded correctly
- Check certificate validity period
- Ensure content_id matches asset_id

### Session Not Found

**Symptom:** `Session not found or expired`

**Causes:**
- Session expired (5-minute timeout without heartbeat)
- Session ID incorrect
- Redis connection lost

**Solution:**
- Implement heartbeat every 60-120 seconds during playback
- Check Redis connectivity
- Verify session_id matches what was returned from `/session/start`

## Known Issues

### ~~Compilation Issues~~ (RESOLVED)

~~**Issue #24** - Previously documented compilation failures have been resolved.~~

**Root Causes Identified:**
1. Missing `Arc` import in `src/modules/fairplay.rs`
2. Missing `Engine` trait import for base64 in `src/modules/media_api.rs`
3. `!Send` error from `Box<dyn Error>` held across `.await` points

**Resolution Applied:**
- Added `use std::sync::Arc;` to fairplay module
- Added `use base64::Engine;` for proper trait access
- Refactored error handling to convert `Box<dyn Error>` to `String` before any async operations
- Used `Pin<Box<dyn Future<...> + Send>>` return type for feature-gated handler

**Status:** ✅ **FIXED**
- Compiles successfully WITHOUT `fairplay` feature
- Compiles successfully WITH `--features fairplay`
- All tests pass with both configurations

### Test Suite Status

**Status:** ✅ **All tests passing**

The `PlaybackSession` struct includes the `protocol: MediaProtocol` field for dual-protocol support (TDF3/FairPlay).

## License & Compliance

See `THIRD-PARTY-LICENSES.md` for complete Apple FairPlay SDK licensing terms.

### Key Requirements

1. **Valid FairPlay Streaming Agreement** with Apple
2. **Production credentials** from Apple Developer Portal
3. **Test certificates** must not be used in production
4. **Compliance** with all Apple terms and conditions
5. **Confidentiality** of FairPlay credentials and keys

### Resources

- [Apple FairPlay Streaming](https://developer.apple.com/streaming/fps/)
- [FairPlay Streaming Programming Guide](https://developer.apple.com/documentation/avfoundation/content_playback_and_fairplay_streaming)
- [WWDC Sessions on FairPlay](https://developer.apple.com/videos/)

---

**Questions or Issues?** See GitHub issues or contact the arkavo team.
