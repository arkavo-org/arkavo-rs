# Assessment-record intake (arkavo-rs#94)

Creator (the macOS app) assesses a recording on the creator's Mac and produces an
**assessment record**: the categories the recording was found or declared to contain,
bound to the recording's TDF policy. arks stores these records so that a later change
can refuse FairPlay keys for a recording without an active matching record.

This document covers the intake only. Two parts are not settled:

- **The attestation token is pending the owner's decision.** The token check sits
  behind a trait (`RecordAttestation` in `src/modules/assessment/attestation.rs`). The one
  implementation is the current proposal, an identity-minted CWT, described below.
- **Key release does not check records yet.** A later PR adds the check to the FairPlay
  key path, behind `MEDIA_REQUIRE_ASSESSMENT`. Until then a stored record has no effect
  on playback.

The intake is off by default. With `ASSESSMENT_INTAKE` unset or `off`, the route
answers 503.

arks does not see the recording, rescore it, or judge the assessment. What a record
establishes is limited: a signed-in person who is allowed to publish to the audience
submitted bytes that identity attested came from the production Creator app. Signatures and App
Attest do not prove that the on-device inference was truthful.

## Route

`POST /moderation/v1/assessment-records`

- `Authorization: Bearer <session CWT>`: the same passkey token `/media/v1` takes.
  Its `aud` must contain `arkavo` and `MEDIA_PLATFORM_AUDIENCE`, its `sub` must be a
  person's, and it must carry no agent marker.
- `Content-Type: application/json`. The body is at most 64 KiB, or the server answers 413.

```json
{
  "record": "<base64url, no padding, of the record's exact canonical bytes>",
  "token":  "<record attestation token>"
}
```

The body must contain exactly these two keys.

## The record: `arkavo.creator.assessment-record/1`

A JSON object with exactly these 13 keys:

| Key | Type |
|---|---|
| `assessmentId` | lowercase hyphenated UUID |
| `categories` | array of `{"basis", "name"}`, sorted by `name`. `name` is `nudity` or `violence`; `basis` is `machine`, `declared`, `both` or `uncertain-confirmed`. An empty array means a clean recording. |
| `configDigest` | base64url (no padding) SHA-256 of the pinned assessment configuration |
| `coverage` | the string `complete` (an incomplete assessment produces no record) |
| `createdAt` | integer, UTC seconds |
| `creatorPolicy` | array of 1 to 32 distinct attribute value FQNs the recording is published under, i.e. its audience: `https://arkavo.net/attr/creator/value/<uuid>`, `…/purchase/value/<uuid>`, `…/official/value/<uuid>`, `https://patreon.arkavo.com/attr/campaign/value/<id>` |
| `declinedUncertain` | sorted array of distinct category names: uncertain categories the creator answered No, so none of them is in `categories` |
| `keyId` | the App Attest key id (non-empty, at most 256 bytes) |
| `policyDigest` | base64url (no padding) SHA-256 of the exact decoded policy bytes in the TDF manifest |
| `policyUuid` | lowercase hyphenated UUID, the TDF policy's `uuid` |
| `schema` | `arkavo.creator.assessment-record/1` |
| `sub` | the creator's account subject (non-empty, at most 256 bytes) |
| `supersedes` | `null`, or the `assessmentId` of an earlier record of the same `policyUuid` |

**Canonical bytes.** The record must arrive in Creator's canonical form: `JSONSerialization`
output with `.sortedKeys` and `.withoutEscapingSlashes`. That means:

- keys in sorted order at every level, with no whitespace;
- `/` not escaped;
- integers only, no floats or exponents;
- no string contains a control character, `"` or `\`, so no string needs escaping.

arks parses the bytes, checks every field, re-serializes them with keys sorted explicitly (not by serde_json's map order, which `preserve_order` changes in production builds) and compares byte for
byte. Any difference is refused. So a record has exactly one encoding and one digest.

**Record digest.** The attestation token binds the record by
`SHA-256("arkavo.assessment-record.v1" || 0x00 || canonical bytes)`, which is Creator's
`clientDataHash`.

### Source and differences from Creator

The field types and the canonical form follow Creator's `AssessmentRecord.swift` and
`specs/moderation.spec.yaml` (arkavo-org/Creator `ea28ae39`, CRE-404). Two points
differ from Creator `main` at that commit. Creator must change before its records are
accepted:

1. **No `nonce`.** Creator writes 14 keys, including a server-issued `nonce` for its App
   Attest challenge. The intake proposal replaces that challenge with an identity-minted
   token, so a record that has `nonce` fails the key-set check and is refused as
   `invalid_request`.
2. **`creatorPolicy` is the audience.** In Creator, `creatorPolicy` is an integer (the
   configuration's creator-policy version). Here it is the array of audience FQNs. The
   publish decision needs the audience, and this field is the only place the audience
   is covered by the record digest. Only `Record::audience_fqns` reads it, so if the
   owner settles this differently only that function changes.

Creator's submit body is `{record: base64(canonical), assertion: base64(CBOR)}`. The intake
takes `{record: base64url(canonical), token}`.

## Checks, in order

1. The bearer verifies as a person's session token (401 / 403 / 503).
2. The body is `{"record", "token"}` and `record` is base64url (400).
3. The record parses as one JSON object with no repeated key. Then `schema` is checked
   (`schema_unsupported`), then the key set, then each field (`categories_invalid` for
   an unknown or repeated category or basis, `invalid_request` otherwise), then the
   canonical form (400).
4. The record's `sub` is the bearer's `sub`. The comparison drops any `arkavo:` prefix
   and ignores case in a hyphenated UUID (403).
5. `configDigest` is `accepted` in `ASSESSMENT_CONFIGS_PATH` (422).
6. The attestation token verifies and attests this record. Its `sub` is the record's,
   its `key_id` is the record's `keyId`, and its `app_env` is `production` (401).
7. The platform permits `publish`. arks calls `GetDecision` with the bearer token as
   the entity, action `publish`, and one resource: `ephemeralId` is the `policyUuid`
   and the attribute values are the `creatorPolicy` FQNs. Only `DECISION_PERMIT`
   passes (403 / 503).
8. The store write (201 / 200 / 409 / 400 / 503).

### Errors

Every error body is `{"error": "<code>", "message": "<text>"}`.

| Status | `error` | When |
|---|---|---|
| 400 | `invalid_request` | Body not `{record, token}`, record not base64url, not JSON, wrong key set, a field of the wrong type or shape, bytes not canonical, a record that supersedes itself, or `supersedes` naming no record of this policy |
| 400 | `schema_unsupported` | `schema` is not `arkavo.creator.assessment-record/1`; Creator keeps the record queued for an app update |
| 400 | `categories_invalid` | An unknown or repeated category, an unknown basis, or a declined category that is also in `categories` |
| 401 | `authentication_failed` | Missing, invalid or expired bearer, or no platform audience |
| 401 | `invalid_token` | The attestation token does not verify, is for other bytes, another account or another App Attest key, or is not from a production app |
| 403 | `forbidden` | The bearer is not a person, or the record's `sub` is another account |
| 403 | `not_publisher` | The platform did not permit `publish` for this audience (a deny or a refused request) |
| 409 | `conflict` | A different record is already stored under this `(policyUuid, assessmentId)` |
| 413 | | Body over 64 KiB |
| 422 | `config_retired` | `configDigest` is unknown or retired. This is deliberately one code, so Creator reassesses. |
| 503 | `service_unavailable` | Intake off, identity keys, the platform decision, or the store unavailable |

### Responses

- **201** `{"policyUuid", "assessmentId", "state": "active"}`: stored.
- **200**: the same record (identical canonical bytes) was already stored. The body is
  the stored receipt with the record's current `state`. Creator retries after a crash
  between acceptance and local cleanup, and the retry gets 200.

## Attestation token (proposal)

Identity mints the token after it has checked Creator's App Attest assertion over the
record digest. It is a CWT:

- COSE_Sign1 ES256, tag 61, with a protected `kid` for a key at
  `{OIDC_ISSUER}/.well-known/cose-keys`.
- The **protected** header carries COSE `typ` (label 16) `arkavo:assessment-record`. The
  shared CWT verifier refuses any token with a `typ` unless the caller asked for that
  type, as it already does for a content type. So a record token never passes as a
  session token, and a session token never passes as a record token.
- `iss` is `OIDC_ISSUER`. `aud` contains `ASSESSMENT_TOKEN_AUDIENCE` (default `arks`).
  `exp - iat` is at most 300 s. `cti` is non-empty.
- Claims:
  - `record_digest`: bytes, or base64url text, equal to the record digest
  - `sub`
  - `arkavo_account_id`
  - `key_id`: the App Attest key id
  - `app_id_hash`: 32 bytes, the App Attest `rpIdHash`, as bytes or base64url
  - `app_env`: must be `production`

## Storage and states

DynamoDB table `ASSESSMENT_RECORDS_TABLE`: partition key `policyUuid` (S), sort key
`assessmentId` (S). Each item stores:

- `recordDigest`: base64url SHA-256 of the canonical bytes, used to tell a replay from a
  conflict
- `policyDigest`, `sub`, `configDigest`, `keyId`, `coverage`
- `categories`: JSON text
- `supersedes`: absent when null
- `createdAt`, `acceptedAt` (N)
- `declinedUncertain`, `creatorPolicy` (L of S)
- `state`

Records are inserted with a conditional put and never replaced.

States only move forward: `active` → `superseded` → `retired`. A new record starts
`active`. When `supersedes` names an `active` record of the same `policyUuid`, that
record becomes `superseded` in the same transaction as the insert. If it is already
`superseded` or `retired`, it stays as it is and the new record is still stored.
`supersedes` is looked up only under the same `policyUuid`. A record of another policy,
or none at all, is refused with 400. Nothing in this PR retires a record.

Create the table, on demand:

```bash
aws dynamodb create-table --table-name prod-assessment-records \
  --attribute-definitions AttributeName=policyUuid,AttributeType=S AttributeName=assessmentId,AttributeType=S \
  --key-schema AttributeName=policyUuid,KeyType=HASH AttributeName=assessmentId,KeyType=RANGE \
  --billing-mode PAY_PER_REQUEST
```

The `arks-prod` user needs `dynamodb:GetItem`, `PutItem` and `UpdateItem` on the
table. The superseding write is a `TransactWriteItems`, which IAM authorizes as the
`PutItem` and `UpdateItem` of its items.

## Configuration

| Variable | |
|---|---|
| `ASSESSMENT_INTAKE` | `off` (default) or `on`; anything else stops startup |
| `ASSESSMENT_RECORDS_TABLE` | DynamoDB table; required when on |
| `ASSESSMENT_CONFIGS_PATH` | Accepted assessment configurations; required when on. Read once at startup. A missing or malformed file stops startup. |
| `ASSESSMENT_TOKEN_AUDIENCE` | Required in the attestation token's `aud`; default `arks` |
| `ASSESSMENT_DYNAMODB_ENDPOINT` | Development only: DynamoDB Local, with placeholder credentials |
| `OPENTDF_PLATFORM_URL`, `ARKS_MEDIA_CLIENT_SECRET` | Required when on: the publish decision uses the `arks-media` client (`ARKS_MEDIA_CLIENT_ID`, default `arks-media`). Startup fails rather than skip the check. |
| `OIDC_ISSUER`, `MEDIA_PLATFORM_AUDIENCE` | As for `/media/v1` |

The configurations file has one entry per line, `<configDigest> accepted|retired`,
separated by whitespace. Blank lines and lines starting with `#` are ignored. A repeated
digest, any other line, or a file with no entries is an error.

```text
# Pinned Creator assessment configurations
t5YG-zr-pb0WCe1AtiIULxyYElq8_omnamYbDo40ORA accepted
47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU retired
```

To retire a configuration, change its line to `retired` and restart arks. Creator then
gets `config_retired` and reassesses.

## Logging

The intake logs outcomes only: a record was accepted, the publish decision was
unavailable (with a request id), or the store was unavailable. It never logs account
subjects, tokens, or record contents or identifiers.
