# Moderation runbook: working reports and enforcing actions by hand

A moderator follows this procedure until arkavo-rs#93 ships. Today, actioning a
report in arks (`PATCH … "actioned"`) records the decision and publishes
`moderation.actions.*` on NATS, but **nothing enforces it**. The tdf-iroh-s3
node can't reach that NATS (see its `docs/publishing-and-moderation.md`, "Not
included"), and identity doesn't subscribe either. Until #93 makes arks call
both services itself, the moderator carries out each takedown and suspension
with the calls below.

Commitment: Arkavo reviews reports within 24 hours (App Store Guideline 1.2).
Reported non-consensual intimate imagery must be removed within 48 hours (TAKE
IT DOWN Act). Check the queue at least once a day, and every few hours while an
App Store review is open.

## Identifiers

An account is its **account UUID**. arks, the node and identity all compare on
it: the token `sub` is `arkavo:<uuid>`, a report's `creatorSubject` is the
creator's subject in the same form, and `arkavo:<uuid>` and a bare `<uuid>`
are the same account everywhere. The username, the `.arkavo.social` handle and
the `did:web`/`did:webvh` IDs only name an account: use them to look up the
UUID, never in a call or a configuration list. In the calls below,
`<creatorSubject>` takes either form; identity's `<account uuid>` takes the
bare UUID.

Arkavo's moderator is the official `arkavo` account, which holds the
`moderator` role at identity. arks refuses (403) any
response by a moderator to a report they filed or one about their own account.
Arkavo's own recordings are published by the Patreon campaign owner's account,
not by `arkavo`, so they can be moderated as usual. A report naming `arkavo`
itself is handled by hand: see [below](#reports-about-the-arkavo-account).

## What you need

| Item | Where it comes from |
|---|---|
| `$CWT`: a moderator's **person** session CWT | Sign in with a passkey to an account holding the `moderator` role at identity. Agent tokens are refused. |
| `$OP`: an operator **service** CWT | `client_credentials` for the moderation client at identity (below). One client must be listed in both the node's `[publishing] operator_client_ids` and identity's `MODERATION_CLIENT_IDS`. |

```sh
# Operator token. Keep the secret off argv and out of shell history.
OP=$(printf 'grant_type=client_credentials&client_id=%s&client_secret=%s' \
       "$MOD_CLIENT_ID" "$MOD_CLIENT_SECRET" \
     | curl -s -X POST https://identity.arkavo.net/oauth/token \
         -H 'content-type: application/x-www-form-urlencoded' --data-binary @- \
     | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["access_token"])')
ARKS=https://platform.arkavo.net
NODE=https://iroh.arkavo.net
IDP=https://identity.arkavo.net
```

### Pre-flight (once, before relying on this runbook)

Each check is read-only.

```sh
curl -s -o /dev/null -w '%{http_code}\n' -H "Authorization: Bearer $CWT" \
  "$ARKS/moderation/v1/reports?status=received"         # 200: you are a moderator (403: no moderator role in your token)
curl -s -o /dev/null -w '%{http_code}\n' -H "Authorization: Bearer $OP" \
  "$NODE/moderation/blocks"                              # 200: the client is a node operator (403/503: it isn't)
curl -s -o /dev/null -w '%{http_code}\n' -H "X-Auth-Token: $OP" \
  "$IDP/admin/users/<any account uuid>/publishing-suspension"  # 200: the client is an identity moderation client
```

## 1. Watch the queue

With `MODERATION_ALERTS=on`, the Arkavo app on a moderator's phone gets a push
when a report arrives, and again after 12 and 20 hours without a response
([moderation.md](moderation.md#report-alerts)). A push can fail, and
`moderation.reports.received` on NATS is best effort with no subscriber, so the
queue stays the source of truth:

```sh
curl -s -H "Authorization: Bearer $CWT" "$ARKS/moderation/v1/reports?status=received"
curl -s -H "Authorization: Bearer $CWT" "$ARKS/moderation/v1/reports/<id>"    # the report and its document; only the moderator's app opens the note
```

## 2. Acknowledge it

The first change out of `received` sets `firstResponseAt` and
`responseSeconds`, the measure behind the 24-hour commitment. Do it as soon as
you start on a report:

```sh
curl -s -X PATCH -H "Authorization: Bearer $CWT" -H 'content-type: application/json' \
  -d '{"status":"reviewing"}' "$ARKS/moderation/v1/reports/<id>"
```

If no action is warranted, finish with
`{"status":"dismissed","note":"…"}`. `actioned` and `dismissed` are final,
so enforce first (steps 3 and 4) and mark the report `actioned` last.

## 3. Takedown of a recording

The report names the recording by `contentId` and, from viewers on arks
0.13.0 or later, by `payloadHash`, the hash the node blocks.

**With `payloadHash`:**

1. Block the hash, naming the creator it must belong to:
   ```sh
   curl -s -X PUT -H "Authorization: Bearer $OP" -H 'content-type: application/json' \
     -d '{"reason":"<short reason>","reportId":"<report id>","owner":"<creatorSubject>"}' \
     "$NODE/moderation/blocks/<payloadHash>"
   ```
   The node checks `owner` against its own record of who pushed the hash, so a
   wrong or hostile hash can't take down another creator's recording:
   - 200: blocked; the record shows `"ownerCheck": "passed"`.
   - 409 `recording belongs to another account`: the hash isn't that creator's.
     Dismiss the report, or use the catalog block below.
   - 409 `recording has no owner`: the node has no owner record for the hash.
     Use the catalog block. Only when the content must come down at once (for
     example, reported non-consensual intimate imagery) send `"owner": null` in
     a second, deliberate call, with a `reason` that says why. The block is
     then recorded with `"ownerCheck": "skipped"`.
   - 400 `invalid owner`: `owner` isn't a valid subject. Check the report's
     `creatorSubject`.
   - 502 `storage unavailable`: nothing was written; retry.

   A refusal writes no block and no audit event. The owner check is live on
   the node since 2026-12-06 (tdf-iroh-s3 #75).

   A block takes effect on every node instance within 30 seconds
   (`moderation_refresh_secs`). Iroh fetches and pushes of the hash are refused,
   and no catalog may list it.

   Always send `owner`. Leaving the key out is an unchecked block on the
   current node, and the node will refuse it once it requires the key
   (tdf-iroh-s3#76).
2. Confirm: `curl -s -H "Authorization: Bearer $OP" "$NODE/moderation/blocks"` lists it.
3. Record the decision, with the recording you opened as `verifiedTarget`
   (see [moderation.md](moderation.md#takedowns)):
   ```sh
   curl -s -X PATCH -H "Authorization: Bearer $CWT" -H 'content-type: application/json' \
     -d '{"status":"actioned","actions":["takedown"],"note":"<what was done>",
          "verifiedTarget":{"payloadHash":"<payloadHash>","policyId":"<policy uuid>","policyBindings":["<hash of each key access object>"]}}' \
     "$ARKS/moderation/v1/reports/<id>"
   ```

This takedown covers that one recording, so a mistaken or hostile report can't
take down another creator's recording that carries the same policy uuid. The
creator can evade it by publishing the recording again under the same uuid:
the new copy has another policy binding, so its keys are released. If that
happens, take the whole uuid down, and suspend the creator (step 4):

```sh
curl -s -X PUT -H "Authorization: Bearer $CWT" -H 'content-type: application/json' \
  -d '{"reason":"<short reason>","reportId":"<report id>"}' \
  "$ARKS/moderation/v1/takedowns/<policy uuid>"
```

It refuses every recording under that uuid, whoever made it, so first check
that no other creator uses the uuid.

**Without `payloadHash`**, or when the node refuses the hash: block the
creator's whole catalog. arks records no takedown without a verified recording,
so close the report as `dismissed` with a note saying what was blocked, or as
`actioned` with `suspend` when the creator is suspended too.

```sh
curl -s -X PUT -H "Authorization: Bearer $OP" -H 'content-type: application/json' \
  -d '{"reason":"<short reason>","reportId":"<report id>"}' \
  "$NODE/moderation/blocks/catalogs/<creatorSubject>"
```

## 4. Suspending a creator

Make all three calls. `:id` at identity is the bare account uuid, without `arkavo:`.

```sh
# a) arks: the decision, plus the suspension record that the platform's publishing_status reads
curl -s -X PATCH -H "Authorization: Bearer $CWT" -H 'content-type: application/json' \
  -d '{"status":"actioned","actions":["suspend"],"note":"<reason, ≤1024 chars>"}' \
  "$ARKS/moderation/v1/reports/<id>"

# b) identity: the next token for the account lacks the publishing entitlement (current tokens last up to 1 h)
curl -s -X PUT -H "X-Auth-Token: $OP" -H 'content-type: application/json' \
  -d '{"reason":"<reason>","reportId":"<report id>"}' \
  "$IDP/admin/users/<account uuid>/publishing-suspension"

# c) node: block the creator's catalog, so it and its documents are refused
curl -s -X PUT -H "Authorization: Bearer $OP" -H 'content-type: application/json' \
  -d '{"reason":"<reason>","reportId":"<report id>"}' \
  "$NODE/moderation/blocks/catalogs/<creatorSubject>"
```

The node keeps no suspension state (owner decisions 2026-10-22 and 2026-10-25,
tdf-iroh-s3#35, arkavo-rs#93): don't use its `/moderation/suspensions` route,
which is being removed. Publishing is refused by the platform's decision
service, which reads arks' suspension record (a), at the creator's next publish
session, within 15 minutes. Identity (b) drops the publish entitlement from new
tokens. The creator's recordings stay up unless they are also taken down.

For a takedown and a suspension together, do steps 3.1–3.2 and 4b–4c, then
send one PATCH with `"actions":["takedown","suspend"]`.

## Reports about the `arkavo` account

`arkavo` is the only moderator, and arks refuses its response to a report about
itself or one it filed. The owner handles such a report outside arks:

1. Read it as usual (step 1). arks never changes its status: it stays in
   `received`, and its alerts end after the 20-hour one.
2. Decide within 24 hours, like any other report. Reported non-consensual
   intimate imagery still has to be gone within 48 hours.
3. If content must come down, take it down with the node calls in step 3, or
   delete it from the `arkavo` account. For a recording with a policy uuid,
   also stop new playback keys with a
   [takedown](moderation.md#takedowns), giving the `reportId`; that call doesn't
   depend on whose recording it is.
4. Write down, outside arks: the report ID, when it arrived, when and what you
   decided, why, and what you did. arks holds no response time for this report,
   so this note is the evidence.

## Limits

- **No key denial yet.** The decided takedown is a node block **and** refused
  rewraps (#93); the rewrap denial isn't built. Until it is, a copy a viewer
  has already downloaded can still be decrypted, and a block stops further
  distribution only.
- **Bytes stay in S3.** A block does not delete the blob.
- **Earlier versions** of a recording have other payload hashes. Block each one
  you know of.

## Undoing an action

```sh
curl -s -X DELETE -H "Authorization: Bearer $OP" "$NODE/moderation/blocks/<payloadHash>"
curl -s -X DELETE -H "Authorization: Bearer $OP" "$NODE/moderation/blocks/catalogs/<creatorSubject>"
curl -s -X DELETE -H "X-Auth-Token: $OP" "$IDP/admin/users/<account uuid>/publishing-suspension"
curl -s -X DELETE -H "Authorization: Bearer $CWT" -H 'content-type: application/json' \
  -d '{"reason":"<why>"}' "$ARKS/moderation/v1/suspensions/<creatorSubject>"
```

The report itself stays `actioned`. Every lift is recorded, never deleted.
