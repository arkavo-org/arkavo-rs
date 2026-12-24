# Legacy TDF-shaped FairPlay Integration

This document describes the legacy Arkavo wrapping format; its CBC manifest is not an interoperable OpenTDF payload. New standard payload integration is specified in [FairPlay key-envelope profile](fairplay-key-envelope.md).

## Overview

This integration enables **policy-driven DRM** for Apple devices by combining:
- **OpenTDF Standard TDF**: Open-standard key wrapping with manifest.json
- **FairPlay Streaming**: Apple's native DRM for iOS/tvOS/macOS

Content keys are wrapped using RSA-2048 in OpenTDF format, then delivered via FairPlay's CKC (Content Key Context) to Apple clients.

## Architecture

```
┌─────────────────────────────────────────────────────────────────────────┐
│                   Standard TDF + FairPlay Architecture                   │
├─────────────────────────────────────────────────────────────────────────┤
│                                                                          │
│   Content Provider                     Arkavo Server (KAS + FairPlay)   │
│   ┌─────────────────┐                  ┌─────────────────────────────┐  │
│   │ 1. Generate DEK │                  │ POST /media/v1/key-request  │  │
│   │    (16 bytes)   │                  │                             │  │
│   │ 2. Encrypt HLS  │                  │ ┌─────────────────────────┐ │  │
│   │    segments     │                  │ │ Parse manifest.json     │ │  │
│   │ 3. RSA-OAEP     │                  │ │ Extract wrappedKey      │ │  │
│   │    wrap DEK     │                  │ └───────────┬─────────────┘ │  │
│   │ 4. Create TDF   │                  │             │               │  │
│   │    manifest.json│                  │             ▼               │  │
│   └─────────────────┘                  │ ┌─────────────────────────┐ │  │
│                                        │ │ RSA-OAEP Decrypt        │ │  │
│   Apple Client                         │ │ (KAS RSA private key)   │ │  │
│   ┌─────────────────┐                  │ └───────────┬─────────────┘ │  │
│   │ AVPlayer        │                  │             │               │  │
│   │ generates SPC   │───spc_data──────►│             │ DEK (16 bytes)│  │
│   │                 │                  │             ▼               │  │
│   │ App provides    │                  │ ┌─────────────────────────┐ │  │
│   │ TDF manifest    │──tdf_manifest───►│ │ FairPlay SDK            │ │  │
│   └────────┬────────┘                  │ │ (wrap DEK → CKC)        │ │  │
│            │                           │ └───────────┬─────────────┘ │  │
│            │                           │             │               │  │
│            │◄───────────ckc_data───────┤◄────────────┘               │  │
│            ▼                           └─────────────────────────────┘  │
│   ┌─────────────────┐                                                   │
│   │ Decrypt & play  │                                                   │
│   │ HLS segments    │                                                   │
│   └─────────────────┘                                                   │
│                                                                          │
└─────────────────────────────────────────────────────────────────────────┘
```

## Standard TDF Structure

### ZIP Archive Format

```
movie.tdf (ZIP archive)
├── manifest.json          ← Policy + RSA-wrapped DEK
└── 0.payload              ← Encrypted HLS segments (AES-128-CBC)
```

### manifest.json Format

```json
{
  "encryptionInformation": {
    "type": "split",
    "keyAccess": [
      {
        "type": "wrapped",
        "url": "https://platform.arkavo.net",
        "protocol": "kas",
        "wrappedKey": "BASE64_RSA_OAEP_ENCRYPTED_DEK",
        "policyBinding": {
          "alg": "HS256",
          "hash": "BASE64_HMAC_OF_POLICY"
        }
      }
    ],
    "method": {
      "algorithm": "AES-128-CBC",
      "iv": "BASE64_INITIALIZATION_VECTOR"
    },
    "policy": "BASE64_ENCODED_POLICY_JSON"
  },
  "payload": {
    "type": "reference",
    "url": "0.payload",
    "mimeType": "video/mp2t"
  }
}
```

### Policy Object (decoded from base64)

```json
{
  "uuid": "unique-policy-id",
  "body": {
    "dataAttributes": [],
    "dissem": ["user@example.com"]
  }
}
```

## Content Packaging Workflow

### 1. Generate Content Key (DEK)

```bash
# Generate random 16-byte AES-128 key
openssl rand -hex 16 > content_key.txt
# Example: a1b2c3d4e5f6789012345678abcdef00
```

### 2. Get KAS RSA Public Key

```bash
curl -s "https://platform.arkavo.net/kas/v2/kas_public_key?algorithm=rsa" \
  | jq -r '.public_key' > kas_rsa_public.pem
```

### 3. Wrap DEK with RSA-OAEP

```bash
# Convert hex key to binary
echo "a1b2c3d4e5f6789012345678abcdef00" | xxd -r -p > content_key.bin

# Encrypt with RSA-OAEP (SHA-1 padding per OpenTDF spec)
openssl pkeyutl -encrypt -pubin -inkey kas_rsa_public.pem \
  -pkeyopt rsa_padding_mode:oaep -pkeyopt rsa_oaep_md:sha1 \
  -in content_key.bin -out wrapped_key.bin

# Base64 encode for manifest
# -A / -w0: GNU base64 wraps at 76 cols, which corrupts the manifest field
openssl base64 -A < wrapped_key.bin > wrapped_key.b64
```

### 4. Encrypt HLS Segments

```bash
# Encrypt each segment with AES-128-CBC
openssl enc -aes-128-cbc -in segment.ts -out segment.ts.enc \
  -K $(cat content_key.txt) -iv 00000000000000000000000000000000
```

### 5. Create manifest.json

```python
import json
import base64

manifest = {
    "encryptionInformation": {
        "type": "split",
        "keyAccess": [{
            "type": "wrapped",
            "url": "https://platform.arkavo.net",
            "protocol": "kas",
            "wrappedKey": open("wrapped_key.b64").read().strip()
        }],
        "method": {
            "algorithm": "AES-128-CBC",
            "iv": base64.b64encode(bytes(16)).decode()
        }
    },
    "payload": {
        "type": "reference",
        "url": "0.payload",
        "mimeType": "video/mp2t"
    }
}

with open("manifest.json", "w") as f:
    json.dump(manifest, f)
```

## Playback Key Delivery Flow

### 1. Start Playback Session

> **Authentication required.** Every `/media/v1/*` route except
> `GET /media/v1/certificate` needs `Authorization: Bearer <passkey CWT>`. The
> token's `aud` must contain both `arkavo` and the platform audience
> (`MEDIA_PLATFORM_AUDIENCE`), `sub` must be person-shaped, and agent tokens are
> refused. Sessions are keyed by the token `sub`; a body `userId` is ignored.
> Errors: 401 missing, invalid or expired token, or no platform audience (sign in again); 400 `invalid_request` (missing `tdfManifest` or `spcData`, bad base64, oversized `spcData`, manifest not JSON, session protocol not fairplay, or an SPC the FairPlay SDK refuses as malformed); 403 not a person, a session that is missing or not owned by the caller (key request, heartbeat and terminate), a parseable manifest that fails the checks (generic "manifest refused"), or a platform deny or refusal (generic "platform refused"); 429 `concurrency_limit` on session start; 404 `session_not_found` on heartbeat only if the session expires between the ownership check and the update; 503 platform, identity or credential unavailable, a FairPlay SDK or credential fault, or the session store (Redis) unavailable on start, heartbeat, terminate or key request.

```bash
curl -X POST https://platform.arkavo.net/media/v1/session/start \
  -H "Authorization: Bearer $PASSKEY_CWT" \
  -H "Content-Type: application/json" \
  -d '{
    "assetId": "movie456",
    "protocol": "fairplay"
  }'
```

`protocol` must be `"fairplay"`: it defaults to tdf3, and a key request on a tdf3 session returns 400. The session id has the form `<sub>:<assetId>:<uuid>`.

Response:
```json
{
  "sessionId": "<sub>:movie456:<uuid>",
  "status": "started"
}
```

### 2. Request Content Key (with TDF manifest)

Profile v1 example (a policy without `arkavo:components`); a profile v2 request also
carries `"component":"video"` or `"audio"`, and its `assetId` is the policy uuid.

```bash
# Base64 encode manifest.json
MANIFEST_B64=$(base64 < manifest.json)

curl -X POST https://platform.arkavo.net/media/v1/key-request \
  -H "Authorization: Bearer $PASSKEY_CWT" \
  -H "Content-Type: application/json" \
  -d '{
    "sessionId": "<sub>:movie456:<uuid>",
    "assetId": "movie456",
    "spcData": "BASE64_SPC_FROM_AVPLAYER",
    "tdfManifest": "'$MANIFEST_B64'"
  }'
```

The full manifest is required; there is no wrapped-key-only alternative
(`tdfWrappedKey` has been removed). The manifest must contain one wrapped
key-access object (profile v1) or one per component (profile v2), each for a KAS
in `MEDIA_KAS_URLS`, and its policy must have a uuid
and at least one `dataAttributes` entry. Neither the manifest nor the decoded
policy may repeat a JSON key (403). `encryptionInformation.method.iv` must
be the recording's 16-byte content IV in base64 (profile v1: 400
`invalid_request` otherwise; profile v2: the generic 403 "manifest refused");
the CKC carries it.

Two package profiles exist, told apart by the policy (arkavo-ios ADR-0055); the full
contract is in `docs/fairplay.md`. For **profile v1** (no `arkavo:components`), clients MUST
use `skd://<policy uuid>` as the asset id in the SPC; the server passes the bare policy uuid to
the FairPlay SDK, and a mismatch with the SPC's asset id is only logged as a warning. For
**profile v2** (a policy with `arkavo:components`), the manifest holds one wrapped 16-byte key
per component (`video`, then optionally `audio`), the request names the `component` and its
`assetId` is the policy uuid, and the SPC asset id MUST be `<policy uuid>/<id>`; a mismatch
drops the CKC and the client gets the generic 403 "manifest refused". The platform
`GetDecision` must permit.

**Policy binding.** `policyBinding.hash` is
`base64(HMAC-SHA256(key, <base64 policy string>))`, computed with each key access's
own content key (one per component in profile v2, so each component's key access
carries its own binding), where the HMAC input is the base64 policy string exactly
as it appears in the manifest. The hex binding form is refused. Each content key is
wrapped with RSA-OAEP (SHA-1). The CKC carries a lease of
`MEDIA_FPS_LEASE_SECONDS` (default 3600) and is streaming-only. Every license
(v1 and v2) requires HDCP Type 1 and `cbcs`, and, where the content type is `uhd`,
security level Main.

TDF3 (non-FairPlay) media key requests are disabled and return 403.

### Response

```json
{
  "sessionPublicKey": "",
  "wrappedKey": "BASE64_FAIRPLAY_CKC",
  "status": "success",
  "metadata": { "protocol": "fairplay", "lease_seconds": 3600 }
}
```

The `wrappedKey` contains the FairPlay CKC to pass back to AVPlayer.

## iOS/tvOS Client Integration

### AVContentKeySession Setup

```swift
import AVFoundation

class FairPlayHandler: NSObject, AVContentKeySessionDelegate {
    let session: AVContentKeySession
    let tdfManifest: String  // Base64-encoded manifest.json

    func contentKeySession(_ session: AVContentKeySession,
                          didProvide keyRequest: AVContentKeyRequest) {

        // Get SPC from AVPlayer
        keyRequest.makeStreamingContentKeyRequestData(
            forApp: certificateData,
            contentIdentifier: contentId
        ) { spcData, error in
            guard let spc = spcData else { return }

            // Request CKC from Arkavo server with TDF manifest
            self.requestCKC(spc: spc, manifest: self.tdfManifest) { ckc in
                let keyResponse = AVContentKeyResponse(fairPlayStreamingKeyResponseData: ckc)
                keyRequest.processContentKeyResponse(keyResponse)
            }
        }
    }

    func requestCKC(spc: Data, manifest: String, completion: @escaping (Data) -> Void) {
        // Add "Authorization: Bearer <passkey CWT>" to the URLRequest.
        let request: [String: Any] = [
            "sessionId": sessionId,
            "assetId": assetId,
            "spcData": spc.base64EncodedString(),
            "tdfManifest": manifest
        ]

        // POST to /media/v1/key-request
        // Parse response.wrappedKey as CKC
    }
}
```

## Server Configuration

### Required Environment Variables

```bash
# RSA key for Standard TDF (required for this integration)
export KAS_RSA_KEY_PATH=/path/to/kas_rsa_private_pkcs8.pem

# FairPlay credentials (required)
export FAIRPLAY_CREDENTIALS_PATH=/path/to/fps/credentials

# Optional
export PORT=8443
export REDIS_URL=redis://localhost:6379
```

### Generate RSA Key Pair

```bash
# Generate RSA-2048 private key
openssl genrsa -out kas_rsa_private.pem 2048

# Convert to PKCS#8 format (required)
openssl pkcs8 -topk8 -inform PEM -outform PEM \
  -in kas_rsa_private.pem -out kas_rsa_private_pkcs8.pem -nocrypt

# Extract public key (for content packaging)
openssl rsa -in kas_rsa_private_pkcs8.pem -pubout -out kas_rsa_public.pem
```

## Security Model

### Key Protection

1. **RSA-2048**: Content keys wrapped with 2048-bit RSA-OAEP
2. **SHA-1 Padding**: OpenTDF spec requires SHA-1 for OAEP (legacy compatibility)
3. **Per-Asset Keys**: Each asset has unique DEK
4. **Policy Binding**: HMAC prevents manifest tampering

### Access Control

The server enforces policies via `media_policy_contract.rs`:
- Subscription validation
- Rental window enforcement
- Geo-restriction checks
- Concurrent stream limits
- HDCP requirements

### Production Requirements

- `KAS_RSA_KEY_PATH` must be set to license the RSA-wrapped profiles v1 and v2. Unset, they are refused with 403 "manifest refused", and only ML-KEM key envelopes open ([ML-KEM only](fairplay-key-envelope.md#ml-kem-only)). Set but unreadable, arks does not start
- A missing `tdfManifest` or `spcData`, bad base64, oversized `spcData`, a manifest that is not JSON, or a non-fairplay session returns 400 `invalid_request`
- A parseable manifest that fails the checks returns 403 "manifest refused"; a platform deny or refusal returns 403 "platform refused"
- An SPC the FairPlay SDK refuses as malformed returns 400 `invalid_request`; an SDK or credential fault returns 503
- With licensing configured and `KAS_RSA_KEY_PATH` loaded, `KAS_PROXY_MODE` must be `rest` or `both`: arks refuses to start otherwise, because the local `/kas/v2/rewrap` shim would release the same RSA-wrapped keys without a policy decision
- `ARKS_MEDIA_CLIENT_SECRET` and `OPENTDF_PLATFORM_URL` must be set for licensing; without the secret FairPlay key requests return 503

## API Reference

### GET /kas/v2/kas_public_key

Get KAS public key for content packaging.

```
GET /kas/v2/kas_public_key?algorithm=rsa
```

Response:
```json
{
  "public_key": "-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----",
  "kid": "r1"
}
```

### POST /media/v1/session/start

Initialize playback session. Requires `Authorization: Bearer <passkey CWT>`;
the session is keyed by the token `sub` and any `userId` in the body is ignored.

```json
{
  "assetId": "string",
  "protocol": "fairplay"
}
```

### POST /media/v1/key-request

Request content key with TDF manifest. Requires
`Authorization: Bearer <passkey CWT>`.

```json
{
  "sessionId": "string",
  "assetId": "string",
  "spcData": "base64-fairplay-spc",
  "tdfManifest": "base64-manifest-json"
}
```

## Comparison: Standard TDF vs NanoTDF

| Feature | Standard TDF | NanoTDF |
|---------|-------------|---------|
| Format | ZIP + manifest.json | Binary header |
| Key Wrapping | RSA-2048 OAEP | ECDH + HKDF |
| Use Case | Video assets, REST API | Streaming, WebSocket |
| Policy | JSON in manifest | Embedded binary |
| Size Overhead | ~1KB manifest | ~100 bytes header |

This integration uses **Standard TDF** because:
1. Compatible with OpenTDFKit iOS SDK
2. RSA key wrapping is simpler for video packaging
3. JSON manifest is human-readable for debugging
4. Matches existing rewrap endpoint infrastructure

## Troubleshooting

### "manifest refused" for every RSA-wrapped package

Without `KAS_RSA_KEY_PATH`, arks refuses RSA-wrapped packages and logs at startup "FairPlay profiles v1 and v2 are refused". To license them, set:
```bash
export KAS_RSA_KEY_PATH=/path/to/kas_rsa_private_pkcs8.pem
```

### "Invalid RSA-wrapped key size"

Wrapped key must be 256 bytes (RSA-2048). Verify:
```bash
base64 -d < wrapped_key.b64 | wc -c
# Should output: 256
```

### "Missing wrappedKey in manifest"

Manifest must have `encryptionInformation.keyAccess[0].wrappedKey`:
```bash
cat manifest.json | jq '.encryptionInformation.keyAccess[0].wrappedKey'
```

### Debug Mode Fallback

In debug builds, requests without TDF manifest use a zero-filled placeholder key (INSECURE). This is logged as a warning:
```
⚠️  No TDF manifest/wrapped key for asset X - using INSECURE fallback (dev only)!
```

Production builds reject such requests with HTTP 400.
