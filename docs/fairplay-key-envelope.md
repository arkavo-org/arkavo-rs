# FairPlay key-envelope profile

The profile `urn:arkavo:fairplay:key-envelope:1` separates standard OpenTDF encryption from FairPlay media encryption. The archive carries an AES-256-GCM payload entry (usually `0.payload`) containing the per-track AES-128 keys and IVs; the extra HLS entries remain `cbcs` encrypted. The license endpoint consumes the envelope inside the KSM and returns only a FairPlay CKC.

## Request and authorization

`POST /media/v1/key-request` retains the person token, owned playback session, `assetId` (the policy UUID), `component` (`video` or `audio`), base64 `spcData`, and base64 `tdfManifest`. It additionally requires base64 `tdfPayload`, the exact encrypted bytes of the payload entry; an envelope manifest without it is a 400 `tdfPayload is required`. The request does not carry plaintext track keys. The endpoint allows a bounded 6 MiB JSON body so both base64 fields fit, and reads it only after the person token verifies; decoded manifests are limited to 2 MiB and encrypted payloads to 2,097,180 bytes. Legacy manifests omit `tdfPayload` and continue through their existing v1/v2 validation.

The playback session must be started (`POST /media/v1/session/start`) with `assetId` equal to the policy UUID, which the envelope authenticates as its `contentKeyId`. A key request on a session for any other asset is refused. The envelope's own `assetId` is an authenticated label only; viewers never decrypt the payload, so they cannot send it (arkavo-rs#89).

The KSM verifies the manifest and policy, unwraps a single 32-byte DEK with its dedicated envelope key, verifies its policy HMAC, validates segment and root integrity, decrypts the bounded envelope, and checks its track keys, IVs and inventory against the bound policy. It then obtains the platform decision for the viewer. A permit issues the requested track's key and IV through the existing leased CKC path. The SPC asset identifier must equal `<policy uuid>/<component>`.

Malformed envelopes, unknown components, a request `assetId` other than the policy UUID, a session started for another asset, and a denied policy are all refused before the issuer is called. The SPC's asset identifier is different: the FairPlay SDK reads it in the same call that produces the CKC, so a mismatch is detected only after the issuer has run. That CKC is discarded and never returned, and the request gets the generic 403.

## Wire profile

Only Arkavo producers (the ArkavoMediaKit packager) write this profile. It is a strict subset of OpenTDF 4.3.0, and archives from other OpenTDF SDKs are not expected to pass it.

- `schemaVersion` is `4.3.0`, the root field every OpenTDF SDK writes; the spec's `tdf_spec_version` is not used.
- `payload` is an encrypted ZIP `reference`, MIME `application/json`. `payload.url` names its root-level entry; `0.payload` is the usual name. Any name is accepted that is non-empty, at most 255 bytes, not `.` or `..`, has no `/` or `\`, and is neither `manifest.json` nor an HLS media name. arks never opens the archive; it receives the entry's bytes as `tdfPayload`.
- `encryptionInformation.type` is `split`, with exactly one wrapped 32-byte key and a raw HS256 policy binding. New packages use an `mlkem-wrapped` KAO (ML-KEM-1024, see [Getting the wrapping key](#getting-the-wrapping-key)); packages made before the ML-KEM cutover use a `wrapped` KAO (RSA-OAEP SHA-1). The binding: `hash` is base64 of the raw HMAC-SHA256, as the OpenTDF spec defines it. The reference Go SDK's base64-of-hex form is refused. The KAO uses protocol `kas`; no `encryptedMetadata` is emitted or accepted by this profile. The KAO `kid` names the envelope key the DEK is wrapped to (see [Key rotation](#key-rotation)); it should always be written.
- `method` is AES-256-GCM, streamable, with empty `iv`; the nonce is the first 12 payload bytes.
- Exactly one segment is accepted, with plaintext no larger than 2,097,152 bytes and ciphertext size plaintext + 28. Default segment sizes are 2,097,152 and 2,097,180. The GMAC segment hash is base64 of its trailing 16-byte GCM tag. The HS256 root signature is base64 of raw HMAC-SHA256(DEK, decoded tag).
- Bound policy `arkavo:fpsProfile` contains the profile URI. Existing `arkavo:components` retains each component's ID, kind and keyBinding. `arkavo:mediaIVs` maps the component IDs to base64 16-byte IVs. `arkavo:media` lists `{name,sha256}` for the encrypted HLS files with canonical base64 SHA-256 digests.
- Decrypted JSON is `{profile,assetId,contentKeyId,tracks:[{id,key,iv}],files:[{name,sha256}]}`. `contentKeyId` equals the policy UUID, which must be in canonical lowercase hyphenated form. `assetId` is a nonempty recording identifier of at most 1,024 bytes. The track order is video then optional audio, with distinct 16-byte keys. Track IVs and the exact ordered file list must match the bound policy.
- The decrypted JSON may also have `deviceSignature: {"keyId","assertion"}`, the producing app's App Attest signature. `keyId` is the 32-byte key id and `assertion` the CBOR object `generateAssertion` returns, both in canonical padded base64 (not base64url). It has exactly these two members, and the two strings together are at most 4,096 characters. A malformed one, `null` included, is refused with the generic 403. arks always checks this shape. It verifies the signature, and refuses a package without one, only when the [assessment is required](#required-assessment). It belongs only in the encrypted payload, never in `manifest.json`: a public signature would link the packages made on one device. arks versions before 0.25.0 refuse an envelope that has it.
- Inventories have at most 8,191 unique entries, include `master.m3u8`, and use only the agreed root-level HLS filenames: `video/audio.m3u8`, `video/audio-init.mp4`, `video/audio-segmentN.m4s` (canonical decimal N from 0 through 4092). The viewer verifies every actual HLS entry against this inventory before serving it. The server receives no HLS media bytes and cannot itself perform that file hashing.

Duplicate JSON members, unsupported profiles, mixed legacy/payload requests, malformed encodings, mismatched tags, sizes, keys, IVs or inventories fail closed. Public inventory fields become authenticated only after the policy binding succeeds at the KSM; the viewer's local consistency check alone is not authentication.

## Required assessment

With `MEDIA_REQUIRE_ASSESSMENT=on`, arks releases a FairPlay key only for a key-envelope package that carries a signed content assessment. It is off by default, and then nothing in this section is checked.

The check runs on every key request, renewals included, after the manifest checks and the takedown list and before the platform decision:

1. The package is a key envelope wrapped to the ML-KEM envelope key. Profiles v1 and v2 and packages under an RSA envelope key are refused.
2. `assertions` has exactly one assertion whose statement schema starts with `urn:arkavo:creator:assessment-record:`, and the schema is `urn:arkavo:creator:assessment-record:2`. A schema that matches the prefix only when case is ignored is refused. The assertion has id `assessment`, type `other`, scope `tdo`, appliesToState `unencrypted`, statement format `string`, a `jws` binding, and no other members. Other assertions are ignored, but no two assertions may share an id.
3. Its binding is a compact JWS under the DEK. The header is `{"alg":"HS256"}`, with or without `"typ":"JWT"`, and nothing else, so an embedded key is refused. The claims are exactly `assertionHash`, the lowercase hex SHA-256 of the assertion's RFC 8785 JSON without `binding`, and `assertionSig`, the base64 of the payload segment's 16-byte tag followed by the 32 bytes of that hash.
4. The statement value is the record: canonical JSON (sorted keys, no whitespace, at most 1,024 bytes) with exactly `categories` (sorted, out of `nudity` and `violence`), `configDigest` (a SHA-256 in unpadded base64url), `coverage` (`complete`) and `schema`.
5. The categories equal the policy's `https://arkavo.net/attr/content-category` values. An empty list matches exactly the one value `none`. The attribute is found ignoring ASCII case and accepted only in its exact lowercase form.
6. `configDigest` isn't in `MEDIA_ASSESSMENT_WITHDRAWN_DIGESTS`.
7. `deviceSignature.assertion` is an App Attest assertion that verifies with the key identity holds for `keyId`:

   ```
   clientDataHash = SHA-256("arkavo-assessment-record-v2\n" ‖ SHA-256(record) ‖ SHA-256(decoded policy))
   nonce          = SHA-256(authenticatorData ‖ clientDataHash)
   signature      = DER ECDSA P-256 with SHA-256, over the message nonce
   ```

   `authenticatorData` starts with the SHA-256 of `MEDIA_ASSESSMENT_APP_ID`, and its extensions hold `apple_validation_category_01` as a 4-byte little-endian byte string whose value is in `MEDIA_ASSESSMENT_BUILD_CATEGORIES`. The counter and the flags are ignored.

arks reads the key from `GET {OIDC_ISSUER}/device-keys/<keyId as unpadded base64url>` with its `arks-media` service token. The answer must name the same app, `appEnv` `production` and `keyPolicyVerified` `true`, and the key must hash to `keyId`. A key that passes is kept in memory for one hour, although the route answers `no-store`; that is agreed with identity. A refusal is never kept.

A package that fails gets the same 403 whichever check failed, `{"error":"forbidden","message":"assessment refused","reason":"assessment_refused"}`, with the cause in arks's log only. So does a key identity doesn't know (404 with `"error": "not_found"`). Any other answer, another 404 included, or none, is a 503.

Settings, read at startup; a malformed one stops startup:

- `MEDIA_REQUIRE_ASSESSMENT`: `off` (default) or `on`. `on` needs `MEDIA_ENVELOPE_KMS_KEY_ID`.
- `MEDIA_ASSESSMENT_APP_ID`: `<TeamID>.<bundle id>` of the producing app; required when on.
- `MEDIA_ASSESSMENT_BUILD_CATEGORIES`: accepted build categories, default `2,4` (TestFlight and App Store). Only a test system should accept others.
- `MEDIA_ASSESSMENT_WITHDRAWN_DIGESTS`: comma list of refused `configDigest` values, empty by default. Adding one stops the packages made with that check at their next key request, until they are protected again.

`src/modules/license/assessment_fixtures/` holds ArkavoMediaKit's test packages, copied unchanged from its commit `c8efd036a8864487d15d96dbcb4d7313d50d8b78`.

## Deployment boundary

A DEK that the platform KAS can unwrap is one any entitled viewer can obtain through generic OpenTDF rewrap, and with it the raw track keys, outside FairPlay. The profile therefore uses a dedicated KSM wrapping key that the platform KAS never holds:

- `MEDIA_ENVELOPE_KMS_KEY_ID` names the current key: an AWS KMS `ML_KEM_1024` `ENCAPSULATE_DECAPSULATE` key (key id, ARN, alias or alias ARN; an ARN sets the region), tagged `service=ksm`, whose policy lets only the arks AWS user `Decapsulate`, `GetPublicKey` and `DescribeKey`. The platform KAS's ML-KEM key is a different key: at startup arks fetches the platform's `mlkem:1024` public key from `OPENTDF_PLATFORM_URL` and refuses to start if it is the same key (if the platform can't be reached, it logs a warning and starts). arks reads its public key once at startup (`GetPublicKey`, which also checks the key's spec and usage) and fails to start if it can't.
- `MEDIA_ENVELOPE_RSA_KEY_PATH` names a PKCS#8 RSA private key held only by arks. With `MEDIA_ENVELOPE_KMS_KEY_ID` set it is retired: it only opens `wrapped` packages made before the cutover, and may be unset to refuse them ([ML-KEM only](#ml-kem-only)). Without it, it is the current key, as before the cutover.
- Unset, the profile is off: every envelope manifest is refused with the generic 403 `manifest refused`. Legacy v1/v2 manifests are unaffected.
- Startup fails if an RSA envelope key, current or retired, is the same as `KAS_RSA_KEY_PATH`.
- Never import this key into the platform keyring. The KAO `url` still has to be in `MEDIA_KAS_URLS`, but it only routes; the key is the boundary.

The existing `check_rewrap_exposure` startup guard separately keeps the local `/kas/v2/rewrap` shim from releasing KAS-key DEKs.

## Getting the wrapping key

Producers fetch the current envelope key from arks:

```http
GET /media/v1/envelope-key

{"kid":"<32 hex>","alg":"ML-KEM-1024","publicKey":"-----BEGIN PUBLIC KEY-----\nMIIGMjAL..."}
```

The route is unauthenticated, like `/media/v1/certificate`: the key only lets a producer wrap a DEK that arks alone can unwrap. `alg` is `ML-KEM-1024` once `MEDIA_ENVELOPE_KMS_KEY_ID` is set (`RSA-OAEP` before). For ML-KEM, wrap the 32-byte DEK as OpenTDFKit's `TDFCrypto.wrapSymmetricKeyWithMLKEM1024` and the OpenTDF platform do: `wrappedKey` is the DER `SEQUENCE { [0] IMPLICIT OCTET STRING ciphertext(1,568), [1] IMPLICIT OCTET STRING nonce(12)‖AES-256-GCM(DEK)(32)‖tag(16) }`, 1,638 bytes, with the ML-KEM shared secret as the AES-256-GCM key and empty AAD. Set the KAO `type` to `mlkem-wrapped` and always write `kid`.

arks checks that exact DER shape and length before it calls KMS `Decapsulate`, so a malformed key access never costs a KMS call. `Decapsulate` runs after the person token, session and key-access checks, before the policy binding, payload and platform decision. A key request for a package arks has opened in the last 10 minutes reuses the cached shared secret (at most 4,096 entries), so lease renewals don't call KMS again; otherwise it makes one `Decapsulate` call (5 s timeout), with at most 16 in flight. KMS allows 1,000 ML-KEM requests per second by default, shared with every ML-KEM key in the account, including the platform KAS key. A KMS failure is a 503, not a refusal; a forged ciphertext gets a pseudorandom secret from KMS (ML-KEM implicit rejection) and fails the GCM open with the generic 403. It returns 503 when the profile is not configured, and it is cacheable for 5 minutes, so producers pick up a rotation quickly.

## Key rotation

The envelope key works like a KAS key that only ever answers with a CKC, so it must exist as long as packages wrapped to it must play. Rotation is by `kid`:

- A key's `kid` is the first 32 lowercase hex characters (128 bits) of the SHA-256 of its public key's SubjectPublicKeyInfo DER. That fits the platform KAS registry's 36-character `key_id`, should the key ever be registered there as public-key-only. The packager can compute it from the public PEM alone:

  ```sh
  openssl pkey -pubin -in ksm_envelope_public.pem -outform DER | openssl dgst -sha256 -r | cut -c1-32
  ```

  arks logs the current `kid` at startup and publishes it at `GET /media/v1/envelope-key`.
- The current key is the KMS ML-KEM key when `MEDIA_ENVELOPE_KMS_KEY_ID` is set, otherwise `MEDIA_ENVELOPE_RSA_KEY_PATH`. `MEDIA_ENVELOPE_RSA_RETIRED_KEY_PATHS` (comma list) holds older RSA keys that still unwrap existing packages. A key may appear only once.
- A KAO's `type` picks the kind of key (`mlkem-wrapped`: ML-KEM, `wrapped`: RSA), and its `kid` must name a loaded key of that kind; an unknown, non-string or wrong-kind `kid` is refused with the generic 403. `mlkem-wrapped` KAOs must carry a `kid`. A `wrapped` KAO without one (packages made before `kid` support) unwraps with the first RSA key: `MEDIA_ENVELOPE_RSA_KEY_PATH`, current or retired. Re-wrapping such a package adds its `kid`.

To rotate:

1. The RSA to ML-KEM cutover: create the KMS key, then set `MEDIA_ENVELOPE_KMS_KEY_ID` and keep `MEDIA_ENVELOPE_RSA_KEY_PATH` as it is (it becomes retired). Restart arks. Rotating to another ML-KEM key, or retiring the KMS key itself, is not supported yet: only one ML-KEM key can be loaded.
2. Before the cutover, an RSA rotation was: generate a new PKCS#8 RSA key, set `MEDIA_ENVELOPE_RSA_KEY_PATH` to it and move the old path to `MEDIA_ENVELOPE_RSA_RETIRED_KEY_PATHS`. Restart arks.
3. Producers pick up the new public key and `kid` from `GET /media/v1/envelope-key` (cached up to 5 minutes).
4. To drop a retired key, first re-wrap every package that names it: unwrap the DEK with the old key, wrap it to the new public key (RSA-OAEP SHA-1), and replace the KAO `wrappedKey` and `kid` in `manifest.json`. The policy binding, segment tags and payload entry depend on the DEK, not the wrapping key, so nothing else changes. Then remove the key from `MEDIA_ENVELOPE_RSA_RETIRED_KEY_PATHS` and restart. A re-wrap tool is not yet provided; until one exists, keep retired keys loaded.

No production deployment or Apple device playback is implied by parser and fake-issuer tests. Release acceptance additionally requires a producer-generated archive, strict OpenTDF SDK validation/decryption under an authorized test identity, denied consumer rewrap, and real video/audio CKCs on a supported Apple device.

### ML-KEM only

To stop opening anything wrapped to an RSA or EC key, unset the keys; there is no separate switch:

1. In arks, unset `KAS_RSA_KEY_PATH`, `MEDIA_ENVELOPE_RSA_KEY_PATH` and `MEDIA_ENVELOPE_RSA_RETIRED_KEY_PATHS`, and keep `MEDIA_ENVELOPE_KMS_KEY_ID`. Profiles v1 and v2 and packages under an RSA envelope key are then refused with the generic 403 `manifest refused`. arks logs at startup that v1 and v2 are refused. Unset the variables rather than pointing them at a missing file: a named key that does not load stops startup.
2. In the platform config, remove the `rsa:2048` and `ec:secp256r1` entries from both `services.kas.keyring` and `server.cryptoProvider.standard.keys`, and keep `mlkem:1024`. `GET /kas/v2/kas_public_key` then answers an error unless the request names `algorithm=mlkem:1024`, so health checks must name it.
3. Restart both.

`/ws` (NanoTDF) still uses the EC key in `KAS_KEY_PATH`, which stays required. To go back, restore the keys and restart. Nothing is re-wrapped, so old packages stay closed while the keys are gone.

## Producer interoperability test

The ignored Rust interoperability test consumes the ArkavoMediaKit fixture exporter directory (including its generated test-only RSA key). It covers RSA-wrapped archives only: ArkavoMediaKit's ML-KEM exporter writes a seed-only PKCS#8 ML-KEM key, which this test can't load yet. The ML-KEM reader is covered by unit tests that wrap the way OpenTDFKit does. The fixture policy needs at least one valid data attribute, as required by the license PDP path. Run it explicitly:

```sh
ARKAVO_ENVELOPE_FIXTURE_DIR=/path/to/export cargo test --bin arks --no-default-features producer_generated_archive -- --ignored
```

This verifies the Swift writer's actual manifest, ciphertext, RSA wrapping, policy binding, integrity data, track key and IV against the Rust reader. The separate normal unit and API tests exercise corruption, binding mismatches, policy denials, and track selection without the Apple SDK.
