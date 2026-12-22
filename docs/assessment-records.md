# Assessment-record intake (arkavo-rs#94)

Creator (the macOS app) assesses a recording on the creator's Mac and produces an
**assessment record**: the categories the recording was found or declared to contain,
bound to the recording's TDF policy. arks stores these records so that a later change
can refuse FairPlay keys for a recording without an active matching record.

This document covers the intake only. Two points to know:

- **The attestation token follows identity's contract** (authnz-rs #195, in identity
  since 0.57.0). The owner decided that identity verifies Creator's App Attest assertion
  and issues a one-time token. The check sits behind a trait (`RecordAttestation` in
  `src/modules/assessment/attestation.rs`), and its one implementation verifies that
  token, described below.
- **Key release does not check records yet.** A later PR adds the check to the FairPlay
  key path, behind `MEDIA_REQUIRE_ASSESSMENT`. Until then a stored record has no effect
  on playback.

The intake is off by default. With `ASSESSMENT_INTAKE` unset or `off`, the route
answers 503.

arks does not see the recording, rescore it, or judge the assessment. What a record
establishes is limited: a signed-in person who holds the paid creator gate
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
| `createdAt` | integer, UTC seconds; at most 300 s after the server's clock (older dates are accepted) |
| `creatorPolicy` | non-negative integer: the assessment configuration's creator-policy version (CRE-404), stored as is |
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

**Record digest.** The attestation token binds the record by the plain SHA-256 of
its canonical bytes, with no domain prefix. Identity calls this `recordDigest`. Identity
adds its own domain separation inside the App Attest `clientDataHash`
(`SHA-256("arkavo-assessment-record-v1\n" || challenge || recordDigest)`, where `challenge`
is the 32 raw bytes identity issued for this assertion); arks never sees that value.

### Source and differences from Creator

The field types and the canonical form follow Creator's `AssessmentRecord.swift` and
`specs/moderation.spec.yaml` (arkavo-org/Creator `ea28ae39`, CRE-404). One point
differs from Creator `main` at that commit (Creator's newest branch has also dropped it):

- **No `nonce`.** Creator writes 14 keys, including a server-issued `nonce` for its App
   Attest challenge. The challenge is now identity's own and stays outside the record
   (see [Attestation token](#attestation-token)), so a record that has `nonce` fails the key-set check and is
   refused as `invalid_request`.

Creator's submit body is `{record: base64(canonical), assertion: base64(CBOR)}`. The intake
takes `{record: base64url(canonical), token}`.

## Checks, in order

1. The body is at most 64 KiB (413). The router enforces this, and so does the handler
   before it parses anything.
2. The bearer verifies as a person's session token (401 / 403 / 503).
3. The body is `{"record", "token"}` and `record` is base64url (400).
4. The record parses as one JSON object with no repeated key. Then `schema` is checked
   (`schema_unsupported`), then the key set, then each field (`categories_invalid` for
   an unknown or repeated category or basis, `invalid_request` otherwise), then the
   canonical form, then `createdAt` is at most 300 s ahead of the clock (400).
5. The record's `sub` is the bearer's `sub`. The comparison drops any `arkavo:` prefix
   and ignores case in a hyphenated UUID (403).
6. If this exact record (the same canonical bytes) is already stored, the answer is its
   receipt (200) and nothing below is checked: it passed those checks when it was stored.
   So a retry after a lost reply succeeds even if the configuration was retired, the
   attestation token expired or the account stopped publishing in between. The store
   being unavailable is 503.
7. `configDigest` is `accepted` in `ASSESSMENT_CONFIGS_PATH` (422).
8. The attestation token verifies and names this record. Its `sub` is the record's
   and its `arkavo_device.app_env` is `production` (401). The record's `keyId` is not
   compared: the token carries no key id claim.
9. The account holds the paid creator gate. arks calls `GetDecision` with the bearer
   token as the entity, action `publish`, and one resource: `ephemeralId` is the
   `policyUuid` and the only attribute value is
   `https://patreon.arkavo.com/attr/arkavo-creator/value/publish`. Only
   `DECISION_PERMIT` passes (403 / 503). Which audiences a recording may reach is not
   checked here; that stays with the node's own publish decision.
10. The store write. An identical record stored meanwhile is a replay (200) and a different
   one under the same key a conflict (409). Otherwise the policy uuid's owner is checked
   (403), then `supersedes` (400 if it names no record of this policy, 403 if the record it
   names is another account's), then the insert, which records or checks the owner in
   the same transaction (201 / 503).

`keyId` and `policyDigest` are stored as the creator states them. The intake checks
their form only; they are checked against the key and the package at key release, in a
later change.

### Errors

Every error body is `{"error": "<code>", "message": "<text>"}`.

| Status | `error` | When |
|---|---|---|
| 400 | `invalid_request` | Body not `{record, token}`, record not base64url, not JSON, wrong key set, a field of the wrong type or shape, bytes not canonical, `createdAt` more than 300 s in the future, a record that supersedes itself, or `supersedes` naming no record of this policy |
| 400 | `schema_unsupported` | `schema` is not `arkavo.creator.assessment-record/1`; Creator keeps the record queued for an app update |
| 400 | `categories_invalid` | An unknown or repeated category, an unknown basis, or a declined category that is also in `categories` |
| 401 | `authentication_failed` | Missing, invalid or expired bearer, or no platform audience |
| 401 | `invalid_token` | The attestation token does not verify, has the wrong content type or claims, is for other bytes or another account, or is not from a production app |
| 403 | `forbidden` | The bearer is not a person, the record's `sub` is another account, or the policy uuid's records belong to another account (`"policy belongs to another account"`, also for a `supersedes` naming another account's record) |
| 403 | `not_publisher` | The platform did not permit `publish` on the paid creator gate (a deny or a refused request) |
| 409 | `conflict` | A different record is already stored under this `(policyUuid, assessmentId)` |
| 413 | `payload_too_large` from the handler; the router's own limit answers 413 with axum's plain-text body | Body over 64 KiB |
| 422 | `config_retired` | `configDigest` is unknown or retired. This is deliberately one code, so Creator reassesses. |
| 503 | `service_unavailable` | Intake off, identity keys, the platform decision, or the store unavailable |

### Responses

- **201** `{"policyUuid", "assessmentId", "state": "active"}`: stored.
- **200**: the same record (identical canonical bytes) was already stored. The body is
  the stored receipt with the record's current `state`. Creator retries after a crash
  between acceptance and local cleanup, and the retry gets 200.

## Attestation token

The contract is identity's: authnz-rs #195 (`docs/assessment-record-token.md` there), in
identity since 0.57.0. Creator gets a one-use challenge
(`POST /device-check/assessment-challenge`), then sends identity the challenge, the
record digest and an App Attest assertion over both (`POST /device-check/assessment-token`). Identity checks the
assertion against the key bound to the account, advances the key's counter, and
returns this token. Identity stores no records, and arks stores no tokens.

- A CBOR tag 61 around a COSE_Sign1, ES256, with a protected `kid` for a key at
  `{OIDC_ISSUER}/.well-known/cose-keys`.
- The **protected** header carries the content type (COSE label 3) as the text
  `application/arkavo-assessment+cwt`. The shared CWT verifier refuses any content type
  for session tokens. The record verifier is the only path that accepts one, and it
  accepts only this one. So a record token never passes as a session token, and an
  untyped session token never passes as a record token. A content type in the
  unprotected header is refused. Any COSE `typ` (label 16) is refused on every path.

The payload has exactly these claims; any other claim (`nbf`, `cnf`, entitlements and so
on) is refused:

| Claim | Value |
|---|---|
| `iss` | `OIDC_ISSUER` |
| `sub` | the account id, a bare UUID |
| `aud` | one CBOR text value (an array, even of one element, is refused), equal to `ASSESSMENT_TOKEN_AUDIENCE` (default `arks:assessment-records`) |
| `iat`, `exp` | `exp - iat` is more than 0 and at most 300 s; checked against the clock with ±60 s skew |
| `cti` | 16 bytes |
| `arkavo_record` | bstr, 32 bytes, equal to the record digest |
| `arkavo_device` | a map of exactly `device_id` (text, the App Attest key id), `app_id_hash` (exactly 64 lowercase hex characters: the App Attest `rpIdHash`, SHA-256 of `TeamID.BundleID`; uppercase is refused) and `app_env` (`production` or `development`) |

arks requires `app_env` to be `production`. It checks the types of `device_id` and
`app_id_hash` but does not compare them with anything yet.

## Storage and states

DynamoDB table `ASSESSMENT_RECORDS_TABLE`: partition key `policyUuid` (S), sort key
`assessmentId` (S). Each item stores:

- `recordDigest`: base64url SHA-256 of the canonical bytes, used to tell a replay from a
  conflict
- `policyDigest`, `sub`, `configDigest`, `keyId`, `coverage`
- `categories`: JSON text
- `supersedes`: absent when null
- `createdAt`, `acceptedAt` (N)
- `creatorPolicy` (N)
- `declinedUncertain` (L of S)
- `state`

Records are inserted with a conditional put, in a transaction, and never replaced.

**One account per policy uuid.** A policy uuid's records belong to the account that
filed the first one. The owner is recorded in an **owner item** beside the records:

- Key: the same partition key `policyUuid`, with sort key `owner#`. Every record's
  `assessmentId` is a lowercase hyphenated UUID, which never contains `#`, so no record
  can take this key.
- Attributes: `sub` only, in the form the first record stated it.

Every insert transaction includes one operation on the owner item:

- For a policy's first record, the owner item is put with
  `attribute_not_exists(policyUuid)`.
- For later records, a ConditionCheck requires the owner item's `sub` to equal the
  stored owner the intake just read.

Before inserting, the intake reads the owner item (GetItem). A record from any other
account gets 403 `forbidden`, "policy belongs to another account". The subjects are
compared as the bearer check compares them. If the owner item's condition fails because
another filing recorded an owner first, the intake reads the owner again. It refuses the
record with the same 403 unless that owner is the caller; a concurrent filing by the same
account then goes through. So when two first filings race, exactly one account becomes
the owner.

Reading a record never returns the owner item: a lookup of the reserved key answers
"not found", and replays and `supersedes` look records up only by a validated
`assessmentId`. Nothing lists a policy's records yet. A future listing must skip
`owner#`.

Existing tables need no backfill: the intake has never been enabled in production, so
no table holds records without an owner item.

States only move forward: `active` → `superseded` → `retired`. A new record starts
`active`. When `supersedes` names an `active` record of the same `policyUuid`, that
record becomes `superseded` in the same transaction as the insert. The intake first
checks that the named record is the caller's own (403 otherwise). The update is
conditioned on both `state = active` and the record's stored `sub` being the one just
checked, so a concurrent change leaves it untouched. If it is already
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

The `arks-prod` user needs `dynamodb:GetItem`, `PutItem`, `UpdateItem` and
`ConditionCheckItem` on the table. Every insert is a `TransactWriteItems`, which IAM
authorizes as the `PutItem`, `UpdateItem` and `ConditionCheckItem` of its items.

## Configuration

| Variable | |
|---|---|
| `ASSESSMENT_INTAKE` | `off` (default) or `on`; anything else stops startup |
| `ASSESSMENT_RECORDS_TABLE` | DynamoDB table; required when on |
| `ASSESSMENT_CONFIGS_PATH` | Accepted assessment configurations; required when on. Read once at startup. A missing or malformed file stops startup. |
| `ASSESSMENT_TOKEN_AUDIENCE` | The attestation token's single `aud`; default `arks:assessment-records`. 1 to 128 printable ASCII characters with no space or comma, or startup fails. Must match identity's setting. |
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
gets `config_retired` and reassesses. Records already stored under it still replay.

## Turning it on in production

The intake is independent of key release: turning it on or off never changes playback.
Steps 1 and 2 need an AWS administrator of the Arkavo account (976193232136);
`arks-prod` can do neither.

1. Create the table with the command under [Storage and states](#storage-and-states),
   adding `--region us-east-1 --deletion-protection-enabled`.
2. Attach an inline policy, `arks-assessment-records`, to the `arks-prod` user:

   ```json
   {
     "Version": "2012-10-17",
     "Statement": [{
       "Effect": "Allow",
       "Action": ["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:UpdateItem", "dynamodb:ConditionCheckItem"],
       "Resource": "arn:aws:dynamodb:us-east-1:976193232136:table/prod-assessment-records"
     }]
   }
   ```

3. Check both as `arks-prod`. This prints nothing and exits 0; `AccessDeniedException`
   means the policy is missing, `ResourceNotFoundException` the table:

   ```bash
   AWS_PROFILE=arks-prod aws dynamodb get-item --region us-east-1 \
     --table-name prod-assessment-records \
     --key '{"policyUuid":{"S":"check"},"assessmentId":{"S":"check"}}'
   ```

   arks does not read the table at startup, so a missing table or policy shows only as
   503 on submissions.
4. Write `production/assessment-configs`:

   ```text
   # Pinned Creator assessment configurations
   wC_rXPYsrNDJfQ97QKJ6sI9a8VcUrresdpSZgNGOfaY accepted
   ```

5. Back up `production/start.sh`, then add to it:

   ```bash
   # Assessment-record intake (arkavo-rs#94). Rollback: ASSESSMENT_INTAKE=off
   export ASSESSMENT_INTAKE=on
   export ASSESSMENT_RECORDS_TABLE=prod-assessment-records
   export ASSESSMENT_CONFIGS_PATH="$SCRIPT_DIR/assessment-configs"
   ```

   Leave `ASSESSMENT_DYNAMODB_ENDPOINT` unset. `ASSESSMENT_TOKEN_AUDIENCE` keeps its
   default, which must be identity's value too.
6. Restart arks. A POST without a bearer to the route now answers 401 instead of 503.
7. Submit one record from a real Creator build signed in as a paid creator: 201, and 200
   when the same record is submitted again. This is the first check of identity's token,
   the platform's `publish` decision and the table together.

**Rollback:** set `ASSESSMENT_INTAKE=off` and restart. The route answers 503 and Creator
keeps its records queued. Keep the table: its records and owner items stay valid when the
intake is turned on again.

## Logging

The intake logs outcomes only: a record was accepted, the publish decision was
unavailable (with a request id), or the store was unavailable. It never logs account
subjects, tokens, or record contents or identifiers.
