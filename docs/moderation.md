# Moderation intake

Signed-in viewers report a creator or a recording. Each report is stored once,
moderators are notified, and a moderator's response and any action are
recorded with the response time. This is
[arkavo-rs#77](https://github.com/arkavo-org/arkavo-rs/issues/77), for App Store
Review Guideline 1.2: "a mechanism to report offensive content and timely
responses to concerns". The viewer side is arkavo-ios ADR-0040 and ADR-0043
(`specs/moderation.spec.yaml`, ARK-280..ARK-294).

The intake is off unless `MODERATION_INTAKE=on`. When it is off, every route
below returns 404, except the suspension read route, which returns 503 (see
[Suspensions](#suspensions)).

## Decisions

| Question in #77 | Decision |
|---|---|
| Transport | HTTPS, `POST https://platform.arkavo.net/moderation/v1/reports`. Not `/ws`: a report is one request with a JSON reply, and `/ws` has no per-request status code. |
| Signed-out reporters | Refused (401). The product owner decided on 2026-10-02 that reporting requires sign-in (ADR-0043). |
| Credential | `Authorization: Bearer <session CWT>`, the `identity.arkavo.net` passkey auth token that the app already sends to the KAS. Its `aud` must name both `arkavo` and `MEDIA_PLATFORM_AUDIENCE`, as every session token's does. Service-account, `client:` and OIDC access tokens (those with `scope`) are refused; a passkey token renewed through identity's `POST /session/refresh` (it carries `auth_time`) is accepted, and so is any token with an agent marker (`arkavo_npe`, `arkavo_swarm`, `arkavo_state_version` or the `agent` role). |
| Reporter identity | Taken only from the token's `sub` and stored with the report. The signed record names the same account, and any other is refused. |
| One record per report | Keyed by the report ID with a conditional put. A second report about the same recording is a new record. A resubmission of the same ID by the same account with the same content returns 200 with the original receipt, before any rate limit is applied. Any other reuse of an ID returns 409. |
| Abuse limits | 10 reports per account per hour and 50 per day, counted in Redis. Over a limit returns 429 with `Retry-After`. Only new reports are counted: a retry of a stored report, or a request that fails because the store is down, uses no quota. If Redis is unreachable, the report is accepted, because losing a report is worse than accepting one more. The body is capped at 64 KiB, which holds any note the viewer accepts. |
| Retention | 365 days after the report is resolved (`MODERATION_RETENTION_DAYS`), enforced by DynamoDB TTL on `expires_at`. An open report never expires. |
| Notification | NATS `moderation.reports.received`. The event names the report and its target and carries neither the note nor the reporter. With `MODERATION_ALERTS=on`, also a push to moderators' phones: see [Report alerts](#report-alerts) (arkavo-rs#191). |
| Suspensions | `suspend` also records a per-account suspension, read by the OpenTDF platform's `constraints.publishing_status` (opentdf-platform#59) and lifted by a moderator. See [Suspensions](#suspensions) (arkavo-rs#93). |
| Actions | Takedown and suspend are published to NATS as `moderation.actions.takedown` and `moderation.actions.suspend` for the enforcing services (tdf-iroh-s3#17, authnz-rs#91). They are sent before the report is stored as actioned; if they cannot be delivered, the PATCH returns 503 and the report is unchanged. |

## Report format

The viewer app sends a report as a TDF-JSON document signed with the
reporter's passkey, the way Creator signs a catalog. Nothing else is accepted.
At most 64 KiB.

**The document.** `tdf` is `json`.

- `payload`: `inline`, `base64`, encrypted, `mimeType`
  `application/vnd.arkavo.report-note+json`. It seals `{"note": "…" or null}`.
  arks can't read it.
- `encryptionInformation.keyAccess`: exactly one, `mlkem-wrapped`, with a
  `kid`, for a KAS in `MEDIA_KAS_URLS`.
- The policy: `uuid` is the report's `id` (any case), the one data attribute is
  `https://arkavo.net/attr/moderation/value/report`, and `dissem` is empty. The
  platform grants that attribute to the moderator role.
- `assertions`: exactly one. `id` `report`, `type` `other`, `scope` `tdo`,
  `appliesToState` `unencrypted`, `statement` `{format: string, schema:
  urn:arkavo:viewer:report:1, value: <the record's JSON text>}`, `binding`
  `{method: arkavo-passkey, signature}`.

**The record.** Strict JSON: no repeated or unknown key, and an absent value is
left out, never `null`.

| Key | Rule |
|---|---|
| `schema` | `arkavo.moderation-report/1` |
| `id` | Lowercase UUID |
| `reporter` | The session token's `sub` |
| `timestamp` | RFC 3339, whole seconds; when the viewer built the report. The server's receive time is the authoritative one |
| `kind` | `creator`, `recording` or `imported` (a file no catalog names) |
| `reasons` | Non-empty, no duplicates, each one of `spam`, `harassment`, `hateSpeech`, `violence`, `adultContent`, `copyright`, `privacy`, `misinformation`, `other` |
| `blockUser` | Whether the creator is blocked on the reporter's device |
| `appVersion` | Optional, up to 128 characters |
| `creator`, `contentId` | Optional, 1–256 bytes, no whitespace or control characters. `contentId` is never parsed as a uuid |
| `payloadHash` | Optional: the BLAKE3 of the recording's TDF, 64 lowercase hex |
| `payloadSize` | Optional, only with `payloadHash` |
| `policyId` | Optional, lowercase UUID; only when read from the recording's own manifest. It may be the only target. On its own it takes nothing down (see [Takedowns](#takedowns)) |
| `sealed` | `{ciphertextHash, policyHash}`: lowercase hex SHA-256 of the decoded `payload.value` and of the decoded policy, so the signature covers the note |

**The signature.** Unpadded base64url of `{"assertion": {credentialId,
authenticatorData, clientDataJSON, signature}, "credential"}`, each value
unpadded base64url. The WebAuthn challenge is the SHA-256 of the record's bytes.
`credential` is identity's attestation that the passkey belongs to the account
(authnz-rs `docs/passkey-credential-attestation.md`). arks checks, in order:

1. the document and the record, and that `reporter` is the session's account;
2. the attestation: COSE_Sign1 (never tagged 61), signed by identity (ES256 or
   ML-DSA-87, `docs/platform-proxy.md` "Identity's signing keys"), at most
   16 KiB, its content type, no `crit`, a key in identity's `cose-keys`, exactly its seven members, `iss` and
   `rpId`, `iat` not over 60 s ahead;
3. the assertion: the attested passkey, `webauthn.get`, the challenge, the
   origin `https://identity.arkavo.net`, not cross-origin, the RP ID hash, user
   present and verified, a DER ES256 signature;
4. the passkey's account is the reporter, and identity's
   `GET /passkeys/credentials/{id}/status` says it is held and not revoked.

| Response | Meaning |
|---|---|
| `201 {"id","status":"received","receivedAt"}` | Stored, and moderators notified |
| `200` (same body) | A retry: the same `id` with the same record bytes. Answered without asking identity |
| `401` | No valid person's session |
| `403` | Signed by another account, or the passkey was revoked |
| `409` | The report ID is already used by a different report |
| `413` | Body over 64 KiB |
| `422` | Not a signed report, a malformed one, or a signature that doesn't verify |
| `429` + `Retry-After` | Over the account's limit |
| `503` | The store or identity can't be reached. Not stored |

Nothing is stored, and no rate limit is used, unless every check passes. The
document is kept exactly as received. Moderators get it as `document`, without
`manifest.assertions`, and the report without `reporterSubject`, because both
name the reporter.

A note opens only while the platform's KAS still holds the ML-KEM key it was
sealed with. Keep each retired key for as long as reports sealed with it are
kept.

arks adds `fromCreator` to the stored report: true when the reporter's token
`sub` equals the record's `creator`, comparing with any `arkavo:` prefix removed
on both sides, and a UUID compared in any case. It is **unverified**, since the
reporter writes `creator`. It is used only for sorting and filtering and
triggers nothing.

## Moderators

A moderator is a person whose session CWT carries the role `moderator` in
`arkavo_roles` (exact match). identity grants and removes the role, and it is
never delegated to agents (authnz-rs#182). arks keeps no list of its own
(arkavo-rs#180), so the apps can read the same claim to decide whether to show
moderator screens. A token with the role is still refused (401) unless it is a
person's session: an agent marker, the `agent` or `service-account` role,
`scope` (an OIDC access token) or a `client:` subject each rule it out.
Without the role, a person gets
`403 {"error":"not a moderator","code":"not_moderator"}`.

Removing the role takes effect when the moderator's current token expires,
since arks reads it from the token and doesn't ask identity on each request:
at most 1 hour plus 60 seconds of clock skew. Session renewal re-reads the
account, so a renewed token drops the role at once.

The production moderator is the official `arkavo` account.

A moderator never acts for themselves (403): they can't respond in any way to
a report they filed or one about their own account, and can't lift their own
suspension.

These refusals carry a `code`, which is the contract; the `error` text is for
people and may change:

| `code` | Meaning |
|---|---|
| `not_moderator` | The caller isn't a moderator: a person without the role, or on the takedown routes a service client that isn't a listed reader |
| `own_report` | The moderator filed this report, whoever it is about |
| `own_account` | The report, or the suspension to lift, is about the moderator's own account |

- `GET /moderation/v1/reports?status=received&limit=50&cursor=…` lists a status
  queue, oldest first. `limit` is at most 100. Pass `nextCursor` as `cursor` to
  get the next page. `fromCreator=true|false` keeps only reports whose
  (unverified) `fromCreator` matches. The filter applies after `limit`, so a
  filtered page can be short or empty and still have a `nextCursor`.
- `GET /moderation/v1/reports/{id}` returns the report with its `document`,
  whose note the moderator's app opens. It doesn't name the reporter.
- `PATCH /moderation/v1/reports/{id}` with `{"status": "...", "actions": [...], "note": "..."}`,
  and optionally `reviewAttributes` or `verifiedTarget` (below).

Status moves `received → reviewing → actioned | dismissed`. A report can also go
from `received` straight to `actioned` or `dismissed`. `actioned` and
`dismissed` are final (409).

- `reviewing` may carry `reviewAttributes`: at most 16 attribute values the
  moderator's app read from the content's manifest. While the report is in
  `reviewing`, the platform lets moderators open what they protect (see
  [Review access](#review-access)). Accepted are Patreon `campaign` and
  `campaign-tier` values, and the `creator` and `purchase` values of the
  reported creator; anything else is a 400, so a report that names no creator
  takes no `creator` or `purchase` value. Sending `reviewing` again with
  `reviewAttributes` adds to the list. No value is ever changed or removed, also
  after the report is closed, so the report shows what was opened for as long as
  it is kept.
  **Known limit:** arks can't tell whose a campaign is, so a moderator can name
  any campaign on any report. That it is the reported content's is their word.
- `actioned` needs at least one action. `takedown` needs a reported recording
  and usually a `verifiedTarget` (see [Takedowns](#takedowns)),
  and `suspend` needs a reported creator and a `note` in the same request, of
  at most 1,024 characters, which becomes the suspension's reason (identity's
  publishing-suspension API takes no longer reason). A note left by an earlier
  response doesn't count. Other statuses take no actions.
- The first change out of `received` records `firstResponseAt` and
  `responseSeconds`. This is the response-time measure for the committed
  response time ("Arkavo reviews reports within 24 hours").
- A final status records `resolvedAt`, `moderatorSubject` and the optional
  `resolutionNote`.
- A concurrent change returns 409. Read the report again and retry.
- `actioned` publishes its action events first and stores the status only if
  every event reached NATS. Otherwise the PATCH returns 503 and the report is
  unchanged, so the moderator can retry. A retry after a partial failure
  sends an action again, so the enforcing services must treat actions as
  idempotent (keyed by `reportId` and `action`).

```sh
curl -s -H "Authorization: Bearer $CWT" \
  https://platform.arkavo.net/moderation/v1/reports?status=received
curl -s -X PATCH -H "Authorization: Bearer $CWT" -H 'content-type: application/json' \
  -d '{"status":"actioned","actions":["takedown"],"note":"violates content standard"}' \
  https://platform.arkavo.net/moderation/v1/reports/<id>
```

### Review access

`GET /moderation/v1/review-access` tells the OpenTDF platform what moderators
are reviewing, for its `moderator-review` source. It takes the same service
token as the [suspension read](#read-get-moderationv1suspensionssubject), from a
client in `MODERATION_SUSPENSION_READER_IDS`. 200
`{"attributes": [{"fqn", "reportId"}]}` lists every value that a report in
`reviewing` names, lowercased, each once with one such report; none is an empty
list. Over 4,096 values, or a store failure, is a 503, never a partial list.
Closing the report removes its values, and the platform follows within about 7
seconds: it reuses an answer for at most 5, and a grant lasts 2 more.

## Report alerts

With `MODERATION_ALERTS=on` (off by default; arkavo-rs#191), arks sends an APNs
push to the Arkavo app on moderators' phones:

| When | Text |
|---|---|
| A report arrives | A new report is waiting for review. |
| Still `received` after 12 hours | A report has been waiting over 12 hours for review. |
| Still `received` after 20 hours | A report has been waiting over 20 hours. Please respond within 24 hours. |

The texts are fixed. They pass through Apple, so they name no reporter,
creator, recording or reason. The payload is
`{"aps":{"alert":{"body":"<text>"},"sound":"default"},"kind":"report"}`; the
app opens the queue on a tap. An owner-KAS alert has another `kind`
([owner-kas.md](owner-kas.md)), and an app ignores a `kind` it doesn't know.

- **Which phones:** identity holds them (authnz-rs `docs/moderator-push.md`,
  identity 0.59.0). For each alert, arks reads `GET {OIDC_ISSUER}/moderators/push`
  as the `owner-kas-relay` client: the phones of the accounts that hold the
  moderator role at that moment. arks keeps no list. A token that APNs answers
  with 410 or `BadDeviceToken` is deleted there. A wrong topic or provider
  token is arks's own fault and deletes nothing.
- **Timing:** a push goes out about 3 seconds after the report is stored, and
  never delays or fails the reporter's request. Reports arriving within a
  minute of it share the next one. Waiting reports are checked every 5 minutes;
  one alert, with the most urgent text, covers all that are due.
- **Recorded on the report** as `alertedHours` (0, 12 or 20) once an alert went
  out, so a restart neither loses nor repeats one. A report without it is
  alerted at the next check, including reports that were waiting when alerts
  were turned on. If APNs or identity can't be reached, nothing is
  recorded and the next check tries again. A crash between the push and the
  record can repeat one alert.
- **An alert that reaches no phone** logs an ERROR that starts with
  `moderation alert reached nobody`, followed by the cause: no phone is
  registered, identity is unavailable, identity refuses the client (401 or 403:
  check `MODERATOR_PUSH_CLIENT_IDS` there; trying again won't help), or every
  push failed. Nothing watches the log yet. With no phone registered the alert
  counts as done, so that line comes at most three times per report.

## Suspensions

`PATCH … {"status":"actioned","actions":["suspend"],"note":"…"}` publishes the
action events, then stores the actioned report and the suspension (with the
note as its reason) in one atomic DynamoDB transaction. So an account is never
suspended by a report that wasn't actioned:
- **Events not delivered:** 503, and nothing is stored.
- **Report changed meanwhile** (another moderator responded): 409, and neither
  is stored.
- **Store unavailable:** 503, and neither is stored.

A retry sends the events again, so enforcers treat them as idempotent. A creator
subject that is only the `arkavo:` prefix names no account, and gets 400. An
account already suspended keeps its first record, so `since` and `reportId` name
the original action.

Nothing is deleted. A lift is recorded on the suspension (who, when, why), and
a later suspension of the same account keeps the lifted ones as its history
(the last 20).

The key is the account's token `sub` with any `arkavo:` prefix removed, and a
hyphenated UUID lowercased, so `arkavo:<UUID>` and `<uuid>` name the same
account. Other UUID spellings (braced, `urn:uuid:`, no hyphens) are kept as
they are and name no account a token carries. A report's creator is the catalog subject, which is that same
`sub`. The action events carry this key as `account` (see [NATS events](#nats-events)).

The stored suspension is authoritative: the platform reads it directly. The
NATS action events are notifications, not enforcement, and under concurrent
moderators they can lead or lag the store. Enforcement outside arks is #93
phase 2: synchronous calls to identity and the node, with each outcome
recorded on the report. One suspension record covers an account however many
reports suspended it, and a lift clears it.

### Read: `GET /moderation/v1/suspensions/{subject}`

For the platform's `constraints.publishing_status`, which drops the
`arkavo-creator` grants of a suspended account. `{subject}` is the token `sub`,
percent-encoded as one path segment.

- **Credential:** `Authorization: Bearer <service CWT>` from identity's
  `client_credentials`. `iss` must be `OIDC_ISSUER`, `sub` `client:<id>`,
  `arkavo_roles` must include `service-account`, `aud` must contain `<id>` and
  this server (`MEDIA_PLATFORM_AUDIENCE`, the media routes' platform audience,
  default `https://platform.arkavo.net`), and `<id>` must be in
  `MODERATION_SUSPENSION_READER_IDS`. These are the AuthZEN facade's PEP rules,
  from the same helper.

| Response | Meaning |
|---|---|
| `200 {"subject","suspended":true,"since","reportId"}` | Suspended. `since` is RFC 3339. |
| `200 {"subject","suspended":false}` | Not suspended. |
| `400` | Malformed subject: empty, over 256 bytes, or holding whitespace or control characters. |
| `401` | Missing or invalid service CWT, one not minted for this server, or a person's token. |
| `403` | The client isn't in `MODERATION_SUSPENSION_READER_IDS`. |
| `503` | The suspension store or key set is unavailable, or the intake is off. |

The reader must fail closed: anything other than a 200 with a boolean
`suspended` counts as suspended, including 404, a timeout and a TLS error. "Not
suspended" is never a 404, so a missing route can't fail open.

- **Same host:** the platform runs on the same host and calls
  `https://platform.arkavo.net` with its connection pinned to 127.0.0.1:443. arks
  has no plaintext loopback listener.
- **Public route:** it is reachable from outside, so the service CWT is the
  only gate.

### Lift: `DELETE /moderation/v1/suspensions/{subject}`

A moderator, with their own session CWT, lifts the suspension. The body,
`{"reason": "…"}`, is required: up to 1,024 characters, normalised like a note,
and no other keys (400 otherwise). The lift is recorded on the suspension, not
deleted. The response is `200 {"subject","suspended":false,"lifted"}`, where
`lifted` is false if nothing was suspended. It is idempotent; a concurrent
change returns 409. The `moderation.actions.lift` event is published before the
lift is stored: if it can't be delivered, the response is 503 and the
suspension is unchanged, so a retry sends it again. It is published even when
no suspension is stored, so an enforcer that acted on a suspend event whose
store write then failed can still be told to lift. The stored lift applies only
to the suspension version read before the event went out; if another moderator
changed it in between, the response is 409 and a retry announces again.

```sh
curl -s -X DELETE -H "Authorization: Bearer $CWT" -H 'content-type: application/json' \
  -d '{"reason":"appeal upheld"}' \
  https://platform.arkavo.net/moderation/v1/suspensions/<subject>
```

## Takedowns

A takedown stops new FairPlay keys for a recording. It is keyed on the
recording's TDF policy uuid, which arks reads from the policy that the key
access binds at key release. Takedowns are on when `MODERATION_INTAKE=on` and
`MODERATION_TAKEDOWNS_TABLE` is set. With the intake on and the table unset,
takedowns are off: there are no takedown routes and key release does not check.
arks logs which state it is in at startup. Added in arks 0.19.0.

### Record

There is one DynamoDB item per policy uuid in its own table, separate from the
reports table, because each refresh scans the whole table.

| Field | Meaning |
|---|---|
| `policyUuid` | Partition key. Lowercase canonical UUID. |
| `state` | `active` or `lifted`. |
| `scope` | `all`: every package bound to the uuid is refused. `recording`: only the packages in `recordings`. Any other value counts as `all`. |
| `recordings` | With `recording`: a list of `{payloadHash, policyBindings}`. A policy binding is an HMAC of the policy under the recording's own key, so another package that names the same uuid never matches. |
| `since` | When the current (or last) takedown began, in Unix seconds. |
| `reason` | The latest takedown's reason. |
| `reportId` | Optional. The report that led to the latest takedown. |
| `payloadHash` | Optional. The `payloadHash` of that report, when a report action made the latest takedown and the report had one. |
| `reportReasons` | Optional. That report's reason codes, as the report stores them (`["copyright", "spam"]`), when a report action made the latest takedown. |
| `history` | Append-only list of `{action: takedown\|lift, by, at, reason, reportId?, scope, payloadHash?}`. |

Rules:

- **Never deleted.** A lift sets `state=lifted` and appends to `history`.
- **Repeat takedowns.** Taking down an active uuid again is idempotent. The
  item stays active from its first `since`, `reason`, `reportId`,
  `payloadHash` and `reportReasons` take the new takedown's values (latest
  wins, so a direct PUT clears `payloadHash` and `reportReasons`), and the
  history grows. A takedown after a lift starts a new
  `since`.
- **Scopes.** Recordings under one uuid add up. A takedown of the whole uuid
  replaces them, and one of a recording never narrows it. A lift ends all of it.
- **Concurrent writes.** Every write is a read-modify-write guarded by the
  item's `version` (a conditional put). A concurrent change is re-read and
  retried up to 3 times, so no writer loses another's history entry.
- **Size.** History is unbounded. A DynamoDB item holds at most 400 KB, which
  is roughly 300 entries with 1,024-character reasons.

### Routes

These routes use the moderator session CWT, exactly as the report queue does
(401 without a person's session, 403 without the `moderator` role).
`:policyUuid` must be a lowercase canonical UUID; anything else is a 400.
Reasons are normalised like notes, are required, and are at most 1,024
characters.

- `PUT /moderation/v1/takedowns/{policyUuid}` with `{"reason": "…", "reportId": "…"?}`.
  The body accepts no other keys. Returns 200 with the item. The takedown
  applies to this instance at once, and to other instances at their next
  refresh. Direct takedowns and lifts publish no NATS
  event.
- `DELETE /moderation/v1/takedowns/{policyUuid}` with `{"reason": "…"}`.
  Returns 200 with the lifted item. If the item is already lifted it is
  returned unchanged. Returns 404 if the uuid was never taken down.
- `GET /moderation/v1/takedowns?state=active|lifted` lists items, `active` by
  default, oldest `since` first. Returns `{"takedowns": [...]}`. This route
  scans the table, so it has no paging. A [takedown reader](#reader-the-catalog-node)
  gets a narrower view of the active list.
- `PATCH /moderation/v1/reports/{id}` with `takedown`. What a report says about
  its content is the reporter's word, so the moderator's app names what the
  moderator opened:
  `"verifiedTarget": {"payloadHash", "policyId", "policyBindings": [...]}`, read
  from the manifest it fetched by that hash, with the binding of every key
  access object (base64, of the 32 bytes or of their hex). `payloadHash` must be
  the report's, and `policyId` too when the report has one (uuids compare in any
  case); otherwise 409 and nothing changes. It records a `recording` takedown.
  This needs `MODERATION_RECORDING_TAKEDOWNS=on`, else 409. Without a
  `verifiedTarget` it is a 409 too, unless the report has a `policyId` that a
  moderator has already taken down as a whole with the PUT above. The takedown carries the report's
  ID, `payloadHash` (if any) and reason codes, and its reason is the moderator's
  note, cut to 1,024 characters, or `report <id>` when there is no note. It is written after the action events
  are delivered and before the report is stored as actioned. If the takedown
  write fails, the PATCH returns 503 and the report is unchanged, so the
  moderator can retry. The takedown may not have been recorded; if the write only
  ran out of time it may have been, and then it is in force after the next list
  refresh. A retry is safe either way. If the takedown is written but the report write then
  fails (503, or 409 when another moderator changed the report), the takedown
  stays active and names a report that is still open. The moderator decided
  it, and it can be lifted. The PATCH keeps its 503 or 409 and adds
  `"takedown": "recorded"` and the `policyId`, so the moderator knows the
  recording is down; arks logs a warning naming the report. A retry for the
  same report finds the takedown active with that report as its latest entry
  and leaves it unchanged, with no second history entry. A takedown from a
  different report still appends its own entry. If takedowns are off, the `policyId` is
  ignored and a warning is logged.

A store failure on these routes returns 503. A concurrent change that is still
racing after the retries also returns 503 ("takedown kept changing").

### Reader: the catalog node

`GET /moderation/v1/takedowns?state=active` (or with no `state`) also accepts
a takedown reader. Production lists `catalog-node`.

**Token.** A client-credentials service CWT for a client listed in
`MODERATION_TAKEDOWN_READER_IDS`, whose `aud` contains
`MEDIA_PLATFORM_AUDIENCE` (production `https://platform.arkavo.net`). This is
the same token shape the catalog node already sends to the decision route. It
is checked exactly as a suspension reader's: `sub` `client:<id>`, role
`service-account`, `<id>` in `aud`, and `aud` also containing
`MEDIA_PLATFORM_AUDIENCE`. Any other service client gets
403 and a token minted for another server gets 401. A reader may only list
active takedowns: `state=lifted`, `PUT` and `DELETE` are 403 for it.

```json
{
  "complete": true,
  "takedowns": [
    {
      "policyId": "3f1c9e2a-7b4d-4e8f-9a21-5c6d7e8f9a0b",
      "decidedAt": 1796515200,
      "reportId": "6f9619ff-8b86-d011-b42d-00c04fc964ff",
      "payloadHash": "4f8a0c1e…64 lowercase hex…",
      "reportReasons": ["copyright"]
    }
  ]
}
```

- `policyId` is the lowercase canonical uuid. Each `policyId` appears at most
  once, because it is the table's partition key, and the list is sorted by it.
- A `recording` takedown is not listed, because a reader blocks whole uuids.
- `decidedAt` is the item's `since` in Unix seconds: when the current
  takedown began.
- `reportId`, `payloadHash` and `reportReasons` are omitted, not null, when
  absent. A direct moderator takedown has no `payloadHash` or
  `reportReasons`.
- The view never carries `history`, the moderator (`by`), any account
  subject, or the free-text `reason`. The node logs what it reads.
- **The list is always complete.** It is served from a fresh scan of the
  table, never from this instance's in-memory list, so a takedown or lift on
  any instance shows at once. There is no paging: the body is the whole active
  list, with `complete: true`.
- **Bound: at most 20,000 items and 4 MiB** (4,194,304 bytes of serialised
  JSON). The catalog node treats a larger answer as a failed read, so arks
  never sends one. If the active list is over either limit, the answer is the
  same 503 as a scan failure, never a truncated list. arks logs
  `ERROR takedown reader list exceeds the reader bound (N items, M bytes)`.
- **Never a partial list.** If the scan cannot finish (a store error, or more
  than 30 seconds) the answer is 503, with no takedowns at all:
  `{"error": "takedown store unavailable"}`. A reader must keep its previous
  list on any non-200.
- **Lifts are inferred from absence.** A lifted uuid is simply not in the
  list. A reader that held it should treat it as lifted once a 200 with
  `complete: true` no longer contains it.

### Creator requests

A creator who wants their own recording taken down files an ordinary report,
for a moderator to review: `creator` set to their own account, and
`policyId` set to the recording's policy uuid (see
[Report format](#report-format)). arks marks such a report
`fromCreator`, and moderators can list these with `?fromCreator=true`.
`fromCreator` is **unverified**, because the reporter writes
`creator`. It is a sorting and filtering aid only and triggers
nothing. A moderator decides with the usual `takedown` action.

### Refresh

Each arks instance keeps the active uuids in memory and swaps the whole map in
place after each scan. Key release reads the map with no I/O.

- **Startup.** arks scans the table once at startup. If that first load fails,
  arks does not start, unless a saved copy is configured (below).
- **Saved copy.** With `TAKEDOWN_SAVED_LIST_PATH` set (an absolute file path
  in a directory only arks can write), arks writes the active list there after
  every successful scan: a temporary file in the same directory, fsync, then a
  rename, mode 0600. The file holds a read time, the policy uuids and their
  scopes, and a SHA-256 over them; no reasons, reporters or report ids. If the
  first scan at startup fails, arks starts from the copy only when it is
  intact and was read from the table no more than
  `TAKEDOWN_SAVED_LIST_MAX_AGE_SECS` ago (default 86400, 24 hours). A missing,
  unreadable, corrupt, foreign or too old copy means arks does not start, as
  with no copy configured; so does a first start before any copy was written.
  Starting from the copy logs `ERROR takedown list: first load failed: …;
  starting from the saved copy …`, and every refresh that fails after it logs
  `ERROR takedown list is the saved copy …` until a scan succeeds, which logs
  `INFO takedown list read from the table; no longer the saved copy`. The
  stale alarm counts from the copy's read time. A takedown made while the
  table cannot be read is not enforced until a scan succeeds. A copy that
  cannot be written logs a WARN and changes nothing else. The reader route
  always scans the table itself, so it never serves the saved copy (503 while
  the table cannot be read).
- **Background refresh.** The table is then scanned every
  `TAKEDOWN_REFRESH_SECS` (default 30). A failed scan on any page fails the
  whole refresh, and the last map is kept. A scan that takes longer than 30
  seconds counts as failed, at startup too.
- **Stale alarm.** Once the last successful load is older than
  `TAKEDOWN_STALE_ALARM_SECS` (default 300), every failed refresh logs
  `ERROR takedown list stale: last loaded <n>s ago, …`. This line is the
  alarm. The next success logs `INFO takedown list recovered`. Failures before
  the threshold log a WARN.
- **Propagation.** A takedown or lift made on one instance applies to that
  instance at once. Other instances pick it up within one refresh interval.
- **Local changes during a scan.** A refresh never drops a local change. Each
  local takedown or lift bumps a generation counter, and a refresh replaces
  the map only if the generation is unchanged since its scan began; the check
  and the swap happen under one lock. If a change raced the scan, the refresh
  rescans once. If that rescan races too, the current map is kept until the
  next refresh. Such a refresh still read the store, so it counts as a success
  for the stale alarm.

### Refusal

At `POST /media/v1/key-request` the order is:

1. The manifest is verified, as for any key request: the DEK is unwrapped and
   every policy binding is checked (profile v1, v2 and the key envelope).
2. The bound policy `uuid` is looked up in the map. It must be a hyphenated
   UUID in either case, or the manifest is refused at step 1, and it is
   lowercased there (see `docs/fairplay.md`).
3. Only if it is not taken down does the request go on to the platform
   decision.

An active item refuses whatever its scope. The refusal is the usual 403
`LicenseError::Forbidden`, with one added field:

```json
{"error": "forbidden", "message": "content removed", "reason": "content_removed"}
```

The only other refusal with a `reason` is `assessment_refused`
(`docs/fairplay-key-envelope.md` "Required assessment", off by default);
elsewhere the field is absent, not null. Shipped
viewers therefore decode every response as before. arks logs
`license <rid>: refused takedown policy=<uuid>` at INFO, and the NATS
`key_request` event records `policy_denied` as for any 403.

`POST /media/v1/session/start` gives the same 403 and `reason` when its
`assetId` is a hyphenated uuid (either case, lowercased) in the active set. This is a **hint
only**: `assetId` is the caller's own text there. Key release, on the verified
policy uuid, is the check that enforces a takedown.

### Table

Production table (create once):

```sh
aws dynamodb create-table \
    --region us-east-1 \
    --table-name prod-moderation-takedowns \
    --attribute-definitions AttributeName=policyUuid,AttributeType=S \
    --key-schema AttributeName=policyUuid,KeyType=HASH \
    --billing-mode PAY_PER_REQUEST \
    --sse-specification Enabled=true \
    --deletion-protection-enabled
aws dynamodb update-continuous-backups --region us-east-1 \
    --table-name prod-moderation-takedowns \
    --point-in-time-recovery-specification PointInTimeRecoveryEnabled=true
```

Each item has the attributes `policyUuid` (S), `state` (S, which the refresh
filters on), `scope` (S), `record` (S, the item as JSON) and `version` (N), and
with scope `recording` also `policyBindings` (L of S, standard base64). The
platform's KAS reads the same table and uses `scope` and `policyBindings`; a
platform that predates them applies every active item to the whole uuid, so turn
`MODERATION_RECORDING_TAKEDOWNS` on only after it reads them. Before turning it
on, check that the live table's only key is `policyUuid`, so a uuid can't have
two items; this must print just `policyUuid HASH`:

```sh
aws dynamodb describe-table --region us-east-1 \
    --table-name prod-moderation-takedowns \
    --query 'Table.KeySchema[].[AttributeName,KeyType]' --output text
```

Check the scopes too. arks only ever writes `all` or `recording`; the platform
logs an ERROR at each load for an item with any other scope, or none, and
applies it to the whole uuid. This prints each scope in use:

```sh
aws dynamodb scan --region us-east-1 --table-name prod-moderation-takedowns \
    --projection-expression '#s' --expression-attribute-names '{"#s":"scope"}' \
    --query 'Items[].[scope.S || `"none"`]' --output text | sort | uniq -c
```

There is no TTL.
For DynamoDB Local, run the same `create-table` through the `ddb` alias
above.

Create the table and grant the permission (see [Credentials](#credentials))
before you set `MODERATION_TAKEDOWNS_TABLE`. Otherwise the first load fails and
arks does not start.

## NATS events

| Subject | When | Body |
|---|---|---|
| `moderation.reports.received` | A new report is stored | `type`, `id`, `reasons`, `creatorSubject`, `contentId`, `payloadHash`, `policyId`, `fromCreator`, `receivedAt` |
| `moderation.actions.takedown` | A report is actioned with `takedown` | `type`, `action`, `reportId`, `creatorSubject`, `account`, `contentId`, `payloadHash`, `policyId`, `moderator`, `reason`, `at` |
| `moderation.actions.suspend` | A report is actioned with `suspend` | same |
| `moderation.actions.lift` | A moderator lifts a suspension | `type`, `action`, `creatorSubject`, `account`, `reportId` (the lifted suspension's, if one was stored), `moderator`, `reason`, `at` |

`creatorSubject` is the subject as reported (for a lift, as given in the path).
`account` is the account key (see [Suspensions](#suspensions)): pair a suspend
with its lift on `account`. `reason` is the moderator's note: a suspend's or a
lift's reason, which #93 sends on to identity's publishing-suspension API.

`MODERATION_NATS_PREFIX` changes the `moderation` prefix. Each publish is
flushed to the NATS server within 2 seconds.

- `reports.received` is best effort. The report is stored first, so the queue
  (`GET … ?status=received`) is the backstop when NATS is down.
- The action subjects are the hand-off to the enforcing services. A successful
  publish means the NATS server has the event, not that a subscriber took it:
  core NATS keeps nothing for a subscriber that is down. The node can't reach
  this NATS and identity doesn't subscribe, so until arkavo-rs#93 makes arks
  call them directly, a moderator carries out the takedown, the identity
  suspension and the node's suspension by hand: see
  [moderation-runbook.md](moderation-runbook.md). The platform's publishing
  refusal comes from the suspension record (see [Suspensions](#suspensions)).

## Publishing approvals

A creator without a paid membership publishes once a moderator approves their
account. Identity holds the approval and derives the publish entitlement from it
at every token mint (authnz-rs `docs/creator-publishing-entitlement.md`,
"Publishing approval"). Identity sees only arks's `arkavo-moderation` client, so
arks checks the moderator and keeps the record of who acted. On with
`MODERATION_PUBLISHING_APPROVALS=on` (default off: a moderator gets
`503 approvals_off` on every route, anyone else the usual `401` or `403`). With
`MODERATION_INTAKE` off the routes don't exist. Added in arks 0.40.0.

All three routes need a moderator's session CWT. An approval or a revocation
also needs that moderator's passkey signature over the exact action; the role
alone isn't enough.

### Look an account up

`POST /moderation/v1/publishing-approvals/lookup` with `{"handle": "name.example"}`.
The handle is the full permanent one (any case) and matches exactly one account
or none. It is in the body so that no log of URLs holds it. `200`:

```json
{
  "handle": "name.example",
  "subject": "33333333-3333-3333-3333-333333333333",
  "stateVersion": "9f2c…32 lowercase hex…",
  "approval": {
    "approved": false,
    "ticket": "SUP-1234", "approvedAt": "2027-01-15T08:00:00Z",
    "revokedAt": "2027-02-01T09:00:00Z", "revocationTicket": "SUP-1300"
  },
  "sources": [
    {"source": "app_store", "state": "notGranting", "since": null},
    {"source": "approval", "state": "notGranting", "since": null},
    {"source": "market", "state": "unknown", "since": null},
    {"source": "patreon", "state": "granting", "since": null}
  ],
  "suspension": {"suspended": true, "since": "2027-02-03T10:00:00Z", "heldBy": ["moderation", "identity"]},
  "canPublish": false
}
```

- `approval`: only `approved` when the account was never approved; the two
  revocation members only after a revocation.
- `sources`: what identity reports, by its names. An app must accept a name it
  doesn't know. `state` is `granting`, `notGranting` or `unknown` (the source
  couldn't be asked). Identity dates only its approval, so `since` is `null` for
  the others. The publisher campaign's owner (the official account) is reported
  as `patreon`.
- `suspension`: `since` (the earliest known, or `null`) and `heldBy` only while
  suspended. `moderation` is arks's record, which the platform enforces;
  `identity` is the one that withholds the entitlement from tokens. They are set
  and lifted separately.
- `canPublish`: whether a token minted now would carry the entitlement and not be
  refused for a suspension; `null` when no source grants and one is unknown.
- `stateVersion` changes when the approval or a suspension does, not when a
  membership does. Treat it as opaque.

### Approve or revoke

`POST /moderation/v1/publishing-approvals/actions` with
`{"record": "<the action's JSON text>", "signature": "…"}`. `signature` has the
form of a [signed report](#report-format)'s, over the bytes of `record`. The
record is strict JSON: no repeated or unknown key, and an absent value is left
out.

| Key | Rule |
|---|---|
| `schema` | `arkavo.publishing-approval/1` |
| `id` | Lowercase UUID, new for each action |
| `kind` | `approve` or `revoke` |
| `moderator` | The session token's account ID, without an `arkavo:` prefix |
| `subject`, `handle`, `stateVersion` | From the lookup, unchanged |
| `ticket` | The support ticket: 1 to 64 ASCII letters, digits or `. _ : # / -`. No address or sentence passes |
| `adultConfirmed` | `true` on an approval: the moderator confirms the person is 18 or older. Absent on a revocation |
| `timestamp` | RFC 3339, whole seconds; accepted for 5 minutes, and at most 60 s ahead |

The answer is the account's new state, as a lookup gives it: `201` for a new
approval, otherwise `200`. A revocation takes back only Arkavo's approval; an
account with another granting source goes on publishing, and `sources` and
`canPublish` say so.

An action is applied at most once: sent again, the same record is checked like
the first time and changes nothing, so a repeated approval can't undo a later
revocation. It answers `200` with the state as it is now if it took effect,
`409 changed` if it was refused, `409 expired` if an outage stopped it before
identity was asked, and `503 outcome_unknown` if it is still running, was cut
short, got no answer, or its result can't be read now. After any of those, look
the account up and sign a new action. A recorded action goes on, and its result
is recorded, when the client disconnects. A shutdown waits for it within the 10
seconds that open connections get; one that takes longer, or that a crash cuts
short, stays `pending`. Once open connections are drained no new action starts: it
answers `503 identity_unavailable`, with nothing changed.

arks carries out one action at a time on an account and compares `stateVersion`
again right before it asks identity, so of two moderators acting at once the
second gets `409 changed`. Actions on different accounts don't wait for each
other. An action, a revocation too, waits at most 15 seconds for an earlier one
on the same account. Then it answers `503 identity_unavailable`; nothing was
changed or recorded, and the same signed action can be sent again within its 5
minutes. An action that gets older than that while it waits is `409 expired`.
Each call to the moderation store ends after 5 seconds, retries included.

Two things aren't covered:

- Identity's routes take no expected state. A change made there by another
  client, or a request that arks gave up on and identity applies late, isn't
  noticed if it lands after that comparison. The recorded outcome and the
  returned state come from identity's state after the write, so the answer shows
  what holds.
- The order holds within one arks process. Two that run at the same time, as
  during a replacement, don't wait for each other.

| Status | `code` | Meaning |
|---|---|---|
| 400 | `invalid_request` | A malformed body, record, handle, ticket, limit or cursor, or no 18+ confirmation |
| 401 | `sign_in_required` | No valid person's session |
| 403 | `not_moderator` | |
| 403 | `own_account` | A moderator can't act on their own account |
| 403 | `passkey_refused` | Signed by another account, or the passkey was revoked |
| 404 | `unknown_handle` | No live account has the handle |
| 409 | `changed` | The approval or a suspension changed since the lookup |
| 409 | `handle_moved` | The handle is no longer the subject's |
| 409 | `suspended` | Approvals only. Lift the suspension first |
| 409 | `expired` | The action is over 5 minutes old, in the future, or was stopped by an outage before identity was asked: sign it again |
| 409 | `action_used` | The `id` was used for a different action |
| 422 | `signature_invalid` | |
| 429 | `too_many_requests` | With `Retry-After`. Per moderator per hour: 20 approvals recorded, 120 lookups, 300 approvals and repeats sent, refused ones included, and, counted apart, 300 actions whose signature didn't verify. An approval counts as recorded only once its turn has come. One signed action can be sent 10 times an hour, whatever came of it; after that sign a new one. A new, verified revocation is never refused for a limit |
| 503 | `identity_unavailable`, `store_unavailable` | Also when another action on the account is still running, or arks is stopping. This request changed nothing; try again. If the same action was sent before, look the account up: that one may have been applied |
| 503 | `outcome_unknown` | It may or may not have been applied, or is still running: look the account up. Also the answer to every action while identity's keys can't be fetched to check its signature |
| 503 | `approvals_off` | Off here, or identity doesn't list this client |

A body over 64 KiB is a `413` without a code.

### Record

Each action is one item in the reports table: the moderator, the account, the
handle, the ticket, the confirmation, the time, the outcome, and the signed text
with its signature. It is written as `pending` before identity is asked, and
nothing is asked if that write fails. `outcome` then becomes `approved`,
`alreadyApproved`, `revoked`, `notApproved`, `refused`, `notSent` (an outage came
first; identity wasn't asked) or `unknown`. A record
that stays `pending` was cut short: look the account up. That includes a record
whose write succeeded but whose reply was lost: the action answers
`503 outcome_unknown`, though identity was never asked. Requests refused before
that point aren't recorded.

`GET /moderation/v1/publishing-approvals?limit=&cursor=` lists them for
moderators, newest first: `{"entries": [{id, action, moderator, subject, handle,
ticket, adultConfirmed?, at, outcome}], "nextCursor"}`. The signature stays in
the table. `limit` is 50 unless given, and at most 100. A record that can't be
read is left out and logged at ERROR with its key, so a page can be shorter than
`limit`; only `nextCursor` says whether there is more.

#### Retention

A record is removed two years after the action, or when the account it is about
is deleted, whichever comes first. The two years are the table's TTL, which isn't
immediate: DynamoDB typically removes an expired item within a few days.

arks isn't told of a deletion. At startup and then once a day it looks up each
account it has records about in identity's credentials table
(`MODERATION_ACCOUNTS_TABLE`; authnz-rs `docs/account-deletion-lookup.md`) and
deletes every record about a deleted one. So they are gone within about a day of
the deletion while arks runs. Every account is looked up before anything is
deleted: a run that can't read the records or an account deletes nothing. A
failed run logs `records of deleted accounts not removed` at ERROR, with the AWS
action that failed and no account or record ID, and is tried again every hour
until it succeeds. Each run first tries both permissions on keys nothing has, so a
missing one shows at startup and not when the first account is deleted.

The table's point-in-time recovery can restore an item for 35 days after its
removal. A deleted account's records are therefore beyond recovery about 36 days
after the deletion while arks runs, and later if arks is down or its runs fail. A
record that reached its two years has the same 35 days after the TTL removes it.

- A record that can't be read is never deleted here, as its account isn't known.
  Each run logs its key at ERROR and goes on with the others; its two years still
  apply.
- A record stays when the **moderator's** account is deleted: it is about the
  account they acted on. It names the moderator by account ID only.
- The removal goes on while `MODERATION_PUBLISHING_APPROVALS` is off, as long as
  the table is set.
- Reports and suspensions aren't touched.

### When it takes effect

The entitlement is in the token, so an approval reaches the next token minted. A
revocation does not reach tokens already issued: for up to an hour plus 60
seconds such a token still opens a publish session and saves a catalog, and an
open session at the node lasts up to 15 minutes more. Recordings already
published stay listed and playable. To stop an account at once, suspend it; to
remove a recording, take it down.

## Storage

One DynamoDB table in `us-east-1`, `prod-moderation-reports`, holds the reports
and the suspensions.

| Attribute | Use |
|---|---|
| `report_id` (S, hash key) | Report ID; for a suspension, `suspension#<subject>`; for a publishing approval action, `publishing-approval#<id>`. No report ID (a UUID) can take either |
| `status` (S), `received_at` (N) | GSI `status-received_at-index` (projection ALL), the moderator queue. Suspension items have neither, so they stay out of it. Approval actions have the status `publishing-approval`, which no report has |
| `expires_at` (N) | TTL (retention); written when a report is resolved, and on an approval action (two years after it). Suspension items never expire |
| `record` (S) | The full record as JSON: a report, or an account's current suspension and its history |
| `version` (N) | Suspension items only: guards the read-modify-write of a suspend or lift |
| `from_creator` (BOOL) | Reports since 0.19.0: the `fromCreator` filter. Older reports lack it and count as false |

Takedowns are kept in a separate table: see [Takedowns](#table).

### Production: AWS DynamoDB

Production uses AWS DynamoDB in the Arkavo account (976193232136), reached with
the `arks-prod` IAM user that also signs C2PA claims with KMS. Leave
`MODERATION_DYNAMODB_ENDPOINT` unset. The table was created with the CLI below,
as in authnz-rs `docs/app-attest-gate-deployment.md`, with deletion protection
on. devsecops defines it as `ModerationReportsTable` in `lambdas/template.yaml`;
bring the existing table under that stack with a CloudFormation IMPORT change
set, never by letting the stack create a new one.

```sh
aws dynamodb create-table \
    --region us-east-1 \
    --table-name prod-moderation-reports \
    --attribute-definitions \
        AttributeName=report_id,AttributeType=S \
        AttributeName=status,AttributeType=S \
        AttributeName=received_at,AttributeType=N \
    --key-schema AttributeName=report_id,KeyType=HASH \
    --global-secondary-indexes \
        'IndexName=status-received_at-index,KeySchema=[{AttributeName=status,KeyType=HASH},{AttributeName=received_at,KeyType=RANGE}],Projection={ProjectionType=ALL}' \
    --billing-mode PAY_PER_REQUEST \
    --sse-specification Enabled=true \
    --deletion-protection-enabled
aws dynamodb wait table-exists --region us-east-1 --table-name prod-moderation-reports

# Retention.
aws dynamodb update-time-to-live --region us-east-1 \
    --table-name prod-moderation-reports \
    --time-to-live-specification Enabled=true,AttributeName=expires_at

# Point-in-time recovery is off by default. These records are the evidence of
# timely responses, so turn it on.
aws dynamodb update-continuous-backups --region us-east-1 \
    --table-name prod-moderation-reports \
    --point-in-time-recovery-specification PointInTimeRecoveryEnabled=true
```

### Development: DynamoDB Local

For development, the table can run in a DynamoDB Local container instead of AWS. arks then needs no AWS credentials for moderation. `MODERATION_DYNAMODB_ENDPOINT` points only the moderation client at the container, with fixed placeholder credentials, so the process's AWS credentials, used by C2PA KMS signing, are not affected.

```sh
docker volume create arks-dynamodb-data
# DynamoDB Local runs as uid 1000; a fresh named volume is root-owned.
docker run --rm -v arks-dynamodb-data:/d alpine chown 1000:1000 /d
docker run -d --name arks-dynamodb --restart unless-stopped \
    -p 127.0.0.1:8000:8000 -v arks-dynamodb-data:/home/dynamodblocal/data \
    -w /home/dynamodblocal amazon/dynamodb-local \
    -jar DynamoDBLocal.jar -sharedDb -dbPath ./data

# The container listens on 127.0.0.1 only. Reach it from the CLI through its
# network namespace.
alias ddb='docker run --rm --network container:arks-dynamodb \
    -e AWS_ACCESS_KEY_ID=local -e AWS_SECRET_ACCESS_KEY=local amazon/aws-cli \
    --endpoint-url http://127.0.0.1:8000 --region us-east-1'
ddb dynamodb create-table --table-name prod-moderation-reports \
    --attribute-definitions AttributeName=report_id,AttributeType=S \
        AttributeName=status,AttributeType=S AttributeName=received_at,AttributeType=N \
    --key-schema AttributeName=report_id,KeyType=HASH \
    --global-secondary-indexes 'IndexName=status-received_at-index,KeySchema=[{AttributeName=status,KeyType=HASH},{AttributeName=received_at,KeyType=RANGE}],Projection={ProjectionType=ALL}' \
    --billing-mode PAY_PER_REQUEST
ddb dynamodb update-time-to-live --table-name prod-moderation-reports \
    --time-to-live-specification Enabled=true,AttributeName=expires_at
```

What DynamoDB Local does not give you:

- **Backups.** There is no point-in-time recovery. The data is one SQLite file in the `arks-dynamodb-data` volume. Back it up, for example nightly with `docker run --rm -v arks-dynamodb-data:/d -v "$PWD":/b alpine tar czf /b/arks-dynamodb-$(date +%F).tgz -C /d .`. These records are the evidence of timely responses.
- **Availability while Docker is down.** The container restarts with Docker. While Docker is down, intake returns 503.
- **A service AWS supports for production use.** AWS supports DynamoDB Local for development only, which is why production uses AWS.

### Credentials

The arks host needs `dynamodb:PutItem`, `GetItem` and `Query` on the table and
its index, and `PutItem`, `GetItem` and `Scan` on the takedowns table when
`MODERATION_TAKEDOWNS_TABLE` is set. A suspend writes the report and the suspension with
`TransactWriteItems`, which IAM authorises as the `PutItem` of each item. With
`MODERATION_ACCOUNTS_TABLE` it also needs the last two statements: `DeleteItem`
on publishing-approval items only, the one thing arks deletes, and `GetItem` of
two attributes of identity's credentials table, by the conditions that identity's
contract sets:

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Action": ["dynamodb:PutItem", "dynamodb:GetItem", "dynamodb:Query"],
    "Resource": [
      "arn:aws:dynamodb:us-east-1:<account-id>:table/prod-moderation-reports",
      "arn:aws:dynamodb:us-east-1:<account-id>:table/prod-moderation-reports/index/*"
    ]
  }, {
    "Effect": "Allow",
    "Action": ["dynamodb:PutItem", "dynamodb:GetItem", "dynamodb:Scan"],
    "Resource": "arn:aws:dynamodb:us-east-1:<account-id>:table/prod-moderation-takedowns"
  }, {
    "Effect": "Allow",
    "Action": "dynamodb:DeleteItem",
    "Resource": "arn:aws:dynamodb:us-east-1:<account-id>:table/prod-moderation-reports",
    "Condition": {
      "ForAllValues:StringLike": {"dynamodb:LeadingKeys": ["publishing-approval#*"]},
      "Null": {"dynamodb:LeadingKeys": "false"}
    }
  }, {
    "Effect": "Allow",
    "Action": "dynamodb:GetItem",
    "Resource": "arn:aws:dynamodb:us-east-1:<account-id>:table/<identity's credentials table>",
    "Condition": {
      "ForAllValues:StringEquals": {"dynamodb:Attributes": ["user_id", "deleted_at"]},
      "StringEquals": {"dynamodb:Select": "SPECIFIC_ATTRIBUTES"}
    }
  }]
}
```

To turn publishing approvals on for a host that already runs the intake, add only
the last two statements and leave its existing policies as they are. Then check
the read as the arks user, on the account ID that no account has:

```sh
T=<identity's credentials table>
K='{"user_id":{"S":"00000000-0000-0000-0000-000000000000"}}'
# Must succeed, with no item:
aws dynamodb get-item --region us-east-1 --table-name "$T" --key "$K" \
    --projection-expression 'user_id, deleted_at'
# Must be refused with AccessDeniedException:
aws dynamodb get-item --region us-east-1 --table-name "$T" --key "$K"
```

If the first is refused too, arks deletes nothing and logs the error. Don't relax
`StringEquals` on `dynamodb:Select` to `StringEqualsIfExists`: a read that names no
attributes could then return the whole row.

Production attaches this as the inline policy `arks-moderation-dynamodb` on the
`arks-prod` IAM user. arks uses the default AWS credential chain, as the C2PA KMS
signer does: `production/start.sh` exports `AWS_PROFILE=arks-prod`,
`AWS_SHARED_CREDENTIALS_FILE` and `AWS_REGION=us-east-1`, which also works under
`sudo`. Prefer that IAM user's keys over SSO credentials, which expire.

## Configuration

```sh
MODERATION_INTAKE=on                              # off (default) | on
MODERATION_REPORTS_TABLE=prod-moderation-reports  # required when on
MODERATION_SUSPENSION_READER_IDS=opentdf-platform  # service clients that may read suspensions; empty = none
MODERATION_TAKEDOWN_READER_IDS=catalog-node       # service clients that may list active takedowns; empty = none
MEDIA_PLATFORM_AUDIENCE=https://platform.arkavo.net  # default shown; also required in the aud of every token these routes take
MODERATION_STATUS_INDEX=status-received_at-index  # default shown
MODERATION_EXPECTED_AUD=arkavo                    # default shown
MODERATION_COSE_KEYS_URL=…                        # default ${OIDC_ISSUER}/.well-known/cose-keys
OIDC_ISSUER=https://identity.arkavo.net           # default shown; shared with the AuthZEN facade; not https -> arks does not start (a debug build takes http on loopback)
MODERATION_RETENTION_DAYS=365
MODERATION_RATE_LIMIT_HOURLY=10                   # 0 disables
MODERATION_RATE_LIMIT_DAILY=50                    # 0 disables
MODERATION_NATS_PREFIX=moderation
AWS_REGION=us-east-1                              # for DynamoDB, if not already set
MODERATION_ALERTS=on                              # off (default) | on: pushes to moderators' phones; needs APNS_KEY_PATH, APNS_KEY_ID, APNS_TEAM_ID and OWNER_KAS_RELAY_CLIENT_SECRET (docs/owner-kas.md), not OWNER_KAS=on
MODERATION_PUBLISHING_APPROVALS=on                # off (default) | on: moderators approve accounts to publish; needs ARKS_MODERATION_CLIENT_SECRET, MODERATION_ACCOUNTS_TABLE, and the client on identity's PUBLISHING_APPROVAL_CLIENT_IDS and MODERATION_CLIENT_IDS (without the second, a lookup of an account identity suspended logs ERROR and lacks that suspension's date)
MODERATION_ACCOUNTS_TABLE=…                       # identity's credentials table; required with MODERATION_PUBLISHING_APPROVALS=on; while set, approval records about deleted accounts are removed daily
ARKS_MODERATION_CLIENT_ID=arkavo-moderation       # default shown
ARKS_MODERATION_CLIENT_SECRET=…                   # no default
MODERATION_RECORDING_TAKEDOWNS=off                # off (default) | on: a takedown may name one recording; needs MODERATION_TAKEDOWNS_TABLE and a platform KAS that reads the scope
MODERATION_DYNAMODB_ENDPOINT=http://127.0.0.1:8000 # development only: DynamoDB Local instead of AWS; unset in production
MODERATION_TAKEDOWNS_TABLE=prod-moderation-takedowns # set: takedowns on (key release checks); unset: off
TAKEDOWN_REFRESH_SECS=30                          # at least 1; scan interval
TAKEDOWN_STALE_ALARM_SECS=300                     # at least 1; a failed refresh past this logs ERROR "takedown list stale"
TAKEDOWN_SAVED_LIST_PATH=/var/db/arks/takedowns.saved # optional, absolute; unset: arks does not start when the first scan fails
TAKEDOWN_SAVED_LIST_MAX_AGE_SECS=86400            # at least 1; the oldest saved copy arks starts from
```

## Privacy

Each stored report holds:

- the reporter's account ID;
- the reported creator and recording;
- the reasons and the optional note, sealed to the moderators, in the signed
  document, which is kept whole, with identity's
  statement of the account and handle the passkey belongs to;
- the policy uuid the reporter gave, and whether the reporter named their own
  account as the creator (`fromCreator`);
- whether the reporter blocked the creator;
- the app version and the two timestamps;
- the last alert sent to moderators about it (`alertedHours`).

Each publishing approval action holds the moderator's and the account's IDs, the
account's handle, the ticket reference, the 18+ confirmation, the times and the
moderator's passkey signature.

Neither holds an IP address, device identifier or token. Rate-limit counters hold
the account ID in Redis for at most a day. Reports are deleted 365 days after
resolution, and an open report is kept until it is resolved. Approval actions go
after two years, or within about a day of the account's deletion, and can be
restored from the table's recovery window for 35 days more
([Retention](#retention)). The App Privacy
label (arkavo-ios ARK-388) and the privacy policy
should describe this data.
