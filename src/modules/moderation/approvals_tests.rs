// Included in `api::tests`, whose harness it uses.

use crate::modules::moderation::approvals::{AuthorityError, Outcome};

const LOOKUP: &str = "/moderation/v1/publishing-approvals/lookup";
const ACTIONS: &str = "/moderation/v1/publishing-approvals/actions";
const LIST: &str = "/moderation/v1/publishing-approvals";

async fn send(h: &Harness, uri: &str, sub: &str, body: Value) -> (StatusCode, Value) {
    let bearer = token_with(sub, &["user", "moderator"], &[]);
    let (s, _, v) = call(&h.app, "POST", uri, Some(&bearer), Some(body)).await;
    (s, v)
}

async fn look(h: &Harness) -> Value {
    let (s, v) = send(h, LOOKUP, MODERATOR, json!({"handle": "fan.example"})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    v
}

/// An unsigned action by MODERATOR on the state just looked up.
async fn action(h: &Harness, kind: &str) -> Value {
    let state = look(h).await;
    let mut r = json!({
        "schema": "arkavo.publishing-approval/1",
        "id": Uuid::new_v4().to_string(),
        "kind": kind,
        "moderator": MODERATOR,
        "subject": state["subject"],
        "handle": state["handle"],
        "stateVersion": state["stateVersion"],
        "ticket": "SUP-1",
        "timestamp": rfc3339(chrono::Utc::now().timestamp()),
    });
    if kind == "approve" {
        r["adultConfirmed"] = json!(true);
    }
    r
}

/// The request body: `record` signed with `sub`'s passkey.
fn signed_by(sub: &str, record: &Value) -> Value {
    let text = record.to_string();
    json!({"signature": encode(&sign(sub, text.as_bytes())), "record": text})
}

async fn submit_action(h: &Harness, record: &Value) -> (StatusCode, Value) {
    h.passkey_status
        .set(Ok(PasskeyStatus::Held(MODERATOR.into())));
    send(h, ACTIONS, MODERATOR, signed_by(MODERATOR, record)).await
}

async fn act(h: &Harness, kind: &str) -> (StatusCode, Value) {
    let record = action(h, kind).await;
    submit_action(h, &record).await
}

fn outcomes(h: &Harness) -> Vec<Outcome> {
    h.audit.latest().iter().map(|r| r.outcome).collect()
}

/// The calls that change something at identity.
fn changes(h: &Harness) -> usize {
    let calls = h.authority.calls.lock().unwrap();
    calls.iter().filter(|c| !c.starts_with("resolve")).count()
}

fn refusal(status: StatusCode, code: &str) -> (StatusCode, Value) {
    (status, json!(code))
}

fn coded((s, v): (StatusCode, Value)) -> (StatusCode, Value) {
    (s, v["code"].clone())
}

#[tokio::test]
async fn a_lookup_shows_every_source_and_the_suspension() {
    let h = harness(10);
    let v = look(&h).await;
    assert_eq!(v["handle"], "fan.example");
    assert_eq!(v["subject"], CREATOR);
    assert_eq!(v["approval"], json!({"approved": false}));
    assert_eq!(v["suspension"], json!({"suspended": false}));
    assert_eq!(v["canPublish"], false);
    assert_eq!(v["sources"].as_array().unwrap().len(), 4);
    assert!(h.audit.latest().is_empty());
    {
        let mut a = h.authority.view.lock().unwrap();
        a.sources.insert("patreon".into(), None);
        a.sources.insert("newer".into(), Some(true));
        a.publishing = None;
    }
    let v = look(&h).await;
    let sources = v["sources"].as_array().unwrap();
    assert!(sources.contains(&json!({"source": "patreon", "state": "unknown", "since": null})));
    assert!(sources.contains(&json!({"source": "newer", "state": "granting", "since": null})));
    assert_eq!(v["canPublish"], Value::Null);
}

#[tokio::test]
async fn a_moderator_approves_and_revokes_and_the_signed_actions_are_kept() {
    let h = harness(10);
    let record = action(&h, "approve").await;
    let (s, v) = submit_action(&h, &record).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_eq!(
        v["approval"],
        json!({"approved": true, "ticket": "SUP-1", "approvedAt": "2027-01-15T08:00:00Z"})
    );
    assert_eq!(v["canPublish"], true);
    let since = json!({"source": "approval", "state": "granting", "since": "2027-01-15T08:00:00Z"});
    assert!(v["sources"].as_array().unwrap().contains(&since));
    assert_eq!(v["stateVersion"], look(&h).await["stateVersion"]);
    assert_ne!(v["stateVersion"], record["stateVersion"]);
    {
        // Recorded before identity was asked, then with the result.
        let w = h.audit.writes.lock().unwrap();
        assert_eq!(
            (w.len(), w[0].outcome, w[1].outcome),
            (2, Outcome::Pending, Outcome::Approved)
        );
        assert_eq!(w[0].id, record["id"].as_str().unwrap());
        assert_eq!(w[1].id, w[0].id);
        assert_eq!(
            (w[1].moderator.as_str(), w[1].account_id.as_str()),
            (MODERATOR, CREATOR)
        );
        assert_eq!(
            (w[1].handle.as_str(), w[1].ticket.as_str()),
            ("fan.example", "SUP-1")
        );
        assert_eq!(w[1].adult_confirmed, Some(true));
        assert_eq!(w[1].signed.record, record.to_string());
        assert!(!w[1].signed.signature.is_empty());
    }
    // A membership goes on granting after the revocation.
    h.authority
        .view
        .lock()
        .unwrap()
        .sources
        .insert("patreon".into(), Some(true));
    let (s, v) = act(&h, "revoke").await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["approval"]["approved"], false);
    assert_eq!(v["approval"]["revokedAt"], "2027-01-15T08:01:40Z");
    assert_eq!(v["approval"]["revocationTicket"], "SUP-1");
    assert_eq!(v["canPublish"], true);
    act(&h, "revoke").await;
    assert_eq!(
        outcomes(&h),
        [Outcome::Approved, Outcome::Revoked, Outcome::NotApproved]
    );
    assert_eq!(h.audit.latest()[1].adult_confirmed, None);
    let calls = h.authority.calls.lock().unwrap();
    assert!(calls.contains(&format!("approve {CREATOR} fan.example SUP-1")));
    assert!(calls.contains(&format!("revoke {CREATOR} SUP-1")));
}

#[tokio::test]
async fn a_repeat_of_an_applied_action_changes_nothing() {
    let h = harness(10);
    let approve = action(&h, "approve").await;
    submit_action(&h, &approve).await;
    act(&h, "revoke").await;
    let before = (changes(&h), h.audit.writes.lock().unwrap().len());
    // The old approval, sent again, never approves again.
    let (s, v) = submit_action(&h, &approve).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["approval"]["approved"], false);
    assert_eq!(before, (changes(&h), h.audit.writes.lock().unwrap().len()));
    // Its id with other content is refused.
    let mut other = action(&h, "approve").await;
    other["id"] = approve["id"].clone();
    assert_eq!(
        coded(submit_action(&h, &other).await),
        refusal(StatusCode::CONFLICT, "action_used")
    );
}

#[tokio::test]
async fn only_a_moderators_session_reaches_the_routes() {
    let h = harness(10);
    let body = signed_by(MODERATOR, &action(&h, "approve").await);
    let (service, viewer) = (service_token(NODE), token(VIEWER));
    h.authority.calls.lock().unwrap().clear();
    for (bearer, want, code) in [
        (None, StatusCode::UNAUTHORIZED, "sign_in_required"),
        (Some(&service), StatusCode::UNAUTHORIZED, "sign_in_required"),
        (Some(&viewer), StatusCode::FORBIDDEN, "not_moderator"),
    ] {
        for (method, uri, body) in [
            ("POST", LOOKUP, Some(json!({"handle": "fan.example"}))),
            ("POST", ACTIONS, Some(body.clone())),
            ("GET", LIST, None),
        ] {
            let (s, _, v) = call(&h.app, method, uri, bearer.map(|b| b.as_str()), body).await;
            assert_eq!((s, &v["code"]), (want, &json!(code)), "{method} {uri}");
        }
    }
    assert!(h.authority.calls.lock().unwrap().is_empty());
    assert!(h.audit.latest().is_empty());
}

#[tokio::test]
async fn the_role_alone_is_not_enough_to_act() {
    let h = harness(10);
    let record = action(&h, "approve").await;
    h.passkey_status
        .set(Ok(PasskeyStatus::Held(MODERATOR.into())));
    let good = signed_by(MODERATOR, &record);
    let mut changed = good.clone();
    changed["record"] = json!(record.to_string().replace("SUP-1", "SUP-2"));
    let invalid = refusal(StatusCode::UNPROCESSABLE_ENTITY, "signature_invalid");
    assert_eq!(coded(send(&h, ACTIONS, MODERATOR, changed).await), invalid);
    // Another account's passkey over the moderator's record.
    let foreign = signed_by(VIEWER, &record);
    let refused = refusal(StatusCode::FORBIDDEN, "passkey_refused");
    assert_eq!(coded(send(&h, ACTIONS, MODERATOR, foreign).await), refused);
    // A record another moderator signed, sent with this session.
    assert_eq!(
        coded(send(&h, ACTIONS, VIEWER, good.clone()).await),
        refused
    );
    // The session's own passkey over a record naming another moderator.
    let mut misnamed = record.clone();
    misnamed["moderator"] = json!(VIEWER);
    assert_eq!(coded(submit_action(&h, &misnamed).await), refused);
    h.passkey_status.set(Ok(PasskeyStatus::Gone));
    assert_eq!(
        coded(send(&h, ACTIONS, MODERATOR, good.clone()).await),
        refused
    );
    h.passkey_status.set(Err("down".into()));
    assert_eq!(
        coded(send(&h, ACTIONS, MODERATOR, good).await),
        refusal(StatusCode::SERVICE_UNAVAILABLE, "identity_unavailable")
    );
    assert_eq!(changes(&h), 0);
    assert!(h.audit.latest().is_empty());
}

#[tokio::test]
async fn a_malformed_action_is_refused() {
    let h = harness(10);
    let good = action(&h, "approve").await;
    let with = |k: &str, v: Value| {
        let mut r = good.clone();
        r[k] = v;
        r
    };
    let without = |k: &str| {
        let mut r = good.clone();
        r.as_object_mut().unwrap().remove(k);
        r
    };
    let mut bad: Vec<Value> = good
        .as_object()
        .unwrap()
        .keys()
        .map(|k| without(k))
        .collect();
    bad.extend([
        with("schema", json!("arkavo.moderation-report/1")),
        with("id", json!(REPORT_ID)),
        with("kind", json!("suspend")),
        with("subject", json!(format!("arkavo:{CREATOR}"))),
        with("handle", json!("FAN.example")),
        with("ticket", json!("")),
        with("ticket", json!("fan@example.com")),
        with("ticket", json!("two words")),
        with("ticket", json!("a".repeat(65))),
        with("adultConfirmed", json!(false)),
        with("adultConfirmed", json!("true")),
        with("adultConfirmed", Value::Null),
        with("timestamp", json!("2026-12-26T10:00:00.5Z")),
        with("timestamp", json!("today")),
        with("extra", json!(1)),
        // The confirmation belongs to approvals only.
        with("kind", json!("revoke")),
    ]);
    for r in bad {
        assert_eq!(
            coded(submit_action(&h, &r).await),
            refusal(StatusCode::BAD_REQUEST, "invalid_request"),
            "{r}"
        );
    }
    let repeated = good.to_string().replacen('{', r#"{"ticket":"SUP-9","#, 1);
    let body =
        json!({"signature": encode(&sign(MODERATOR, repeated.as_bytes())), "record": repeated});
    for body in [
        body,
        json!({}),
        json!({"record": good.to_string()}),
        json!([1]),
    ] {
        assert_eq!(
            coded(send(&h, ACTIONS, MODERATOR, body).await),
            refusal(StatusCode::BAD_REQUEST, "invalid_request")
        );
    }
    assert_eq!(changes(&h), 0);
    let longest = with("ticket", json!("a".repeat(64)));
    assert_eq!(submit_action(&h, &longest).await.0, StatusCode::CREATED);
}

#[tokio::test]
async fn an_action_is_good_for_five_minutes() {
    let h = harness(10);
    let now = chrono::Utc::now().timestamp();
    for (at, ok) in [(now - 310, false), (now + 90, false), (now - 280, true)] {
        let mut r = action(&h, "revoke").await;
        r["timestamp"] = json!(rfc3339(at));
        let got = submit_action(&h, &r).await;
        if ok {
            assert_eq!(got.0, StatusCode::OK);
        } else {
            assert_eq!(coded(got), refusal(StatusCode::CONFLICT, "expired"));
        }
    }
}

#[tokio::test]
async fn an_unknown_or_malformed_handle_finds_nobody() {
    let h = harness(10);
    for bad in [
        "..",
        ".",
        "a..b",
        "a.",
        ".a",
        "a/b",
        "a b",
        "a?b",
        "@fan.example",
        "",
    ] {
        let got = send(&h, LOOKUP, MODERATOR, json!({"handle": bad})).await;
        assert_eq!(
            coded(got),
            refusal(StatusCode::BAD_REQUEST, "invalid_request"),
            "{bad}"
        );
    }
    assert!(h.authority.calls.lock().unwrap().is_empty());
    let got = send(&h, LOOKUP, MODERATOR, json!({"handle": "fan.exampl"})).await;
    assert_eq!(coded(got), refusal(StatusCode::NOT_FOUND, "unknown_handle"));
    let (s, v) = send(&h, LOOKUP, MODERATOR, json!({"handle": " FAN.example "})).await;
    assert_eq!((s, &v["handle"]), (StatusCode::OK, &json!("fan.example")));
}

#[tokio::test]
async fn a_moved_handle_and_a_moved_state_are_told_apart() {
    let h = harness(10);
    let stale = action(&h, "approve").await;
    act(&h, "approve").await;
    assert_eq!(
        coded(submit_action(&h, &stale).await),
        refusal(StatusCode::CONFLICT, "changed")
    );
    let r = action(&h, "revoke").await;
    *h.authority.moved_to.lock().unwrap() = Some(Uuid::new_v4());
    assert_eq!(
        coded(submit_action(&h, &r).await),
        refusal(StatusCode::CONFLICT, "handle_moved")
    );
    assert_eq!(changes(&h), 1);
}

#[tokio::test]
async fn a_membership_change_does_not_move_the_state() {
    let h = harness(10);
    let r = action(&h, "approve").await;
    h.authority
        .view
        .lock()
        .unwrap()
        .sources
        .insert("market".into(), None);
    assert_eq!(submit_action(&h, &r).await.0, StatusCode::CREATED);
}

#[tokio::test]
async fn a_moderator_never_acts_on_their_own_account() {
    let h = harness(10);
    h.passkey_status
        .set(Ok(PasskeyStatus::Held(CREATOR.into())));
    for kind in ["approve", "revoke"] {
        let mut r = action(&h, kind).await;
        r["moderator"] = json!(CREATOR);
        let got = send(
            &h,
            ACTIONS,
            &format!("arkavo:{CREATOR}"),
            signed_by(CREATOR, &r),
        )
        .await;
        assert_eq!(coded(got), refusal(StatusCode::FORBIDDEN, "own_account"));
    }
    assert_eq!(changes(&h), 0);
}

#[tokio::test]
async fn a_suspended_account_is_not_approved_wherever_it_is_suspended() {
    let suspended = refusal(StatusCode::CONFLICT, "suspended");
    let h = harness(10);
    act(&h, "approve").await;
    // Suspended here; identity doesn't know.
    h.passkey_status.set(Ok(PasskeyStatus::Held(VIEWER.into())));
    let (s, v) = post(&h, VIEWER, signed(VIEWER)).await;
    assert!(s.is_success(), "{v}");
    let body = json!({"status": "actioned", "actions": ["suspend"], "note": "harassment"});
    assert_eq!(patch(&h, body).await.0, StatusCode::OK);
    let v = look(&h).await;
    assert_eq!(v["suspension"]["suspended"], true);
    assert_eq!(v["suspension"]["heldBy"], json!(["moderation"]));
    assert!(v["suspension"]["since"].as_str().unwrap().ends_with('Z'));
    assert_eq!(v["canPublish"], false);
    assert_eq!(coded(act(&h, "approve").await), suspended);
    // It can still be revoked.
    assert_eq!(act(&h, "revoke").await.0, StatusCode::OK);

    let h = harness(10);
    let before = action(&h, "approve").await;
    h.authority.view.lock().unwrap().suspended = true;
    assert_eq!(coded(submit_action(&h, &before).await), suspended);
    let v = look(&h).await;
    assert_eq!(
        v["suspension"],
        json!({"suspended": true, "since": "2023-11-14T22:13:20Z", "heldBy": ["identity"]})
    );
    assert_eq!(changes(&h), 0);

    // Not knowing is not "not suspended".
    let h = harness(10);
    let r = action(&h, "approve").await;
    *h.suspensions.fail.lock().unwrap() = true;
    let down = refusal(StatusCode::SERVICE_UNAVAILABLE, "store_unavailable");
    assert_eq!(coded(submit_action(&h, &r).await), down);
    let got = send(&h, LOOKUP, MODERATOR, json!({"handle": "fan.example"})).await;
    assert_eq!(coded(got), down);
    assert_eq!(changes(&h), 0);
}

#[tokio::test]
async fn nothing_changes_without_a_record() {
    let h = harness(10);
    *h.audit.fail_from.lock().unwrap() = Some(0);
    for kind in ["approve", "revoke"] {
        assert_eq!(
            coded(act(&h, kind).await),
            refusal(StatusCode::SERVICE_UNAVAILABLE, "store_unavailable")
        );
    }
    assert_eq!(changes(&h), 0);
    // A result that can't be stored leaves the record pending.
    *h.audit.fail_from.lock().unwrap() = Some(1);
    assert_eq!(act(&h, "approve").await.0, StatusCode::CREATED);
    assert_eq!(outcomes(&h), [Outcome::Pending]);
}

#[tokio::test]
async fn a_copy_sent_while_the_first_is_running_is_not_applied() {
    let h = harness(10);
    let r = action(&h, "approve").await;
    // The first copy's record, as it stands while identity is being asked.
    submit_action(&h, &r).await;
    h.audit.writes.lock().unwrap().truncate(1);
    act(&h, "revoke").await;
    let n = changes(&h);
    let unknown = refusal(StatusCode::SERVICE_UNAVAILABLE, "outcome_unknown");
    assert_eq!(coded(submit_action(&h, &r).await), unknown);
    assert_eq!(changes(&h), n);

    // Both past the first check: only the one that creates the record goes on.
    let h = harness(10);
    let r = action(&h, "approve").await;
    *h.audit.taken.lock().unwrap() = true;
    assert_eq!(coded(submit_action(&h, &r).await), unknown);
    assert_eq!(changes(&h), 0);
}

#[tokio::test]
async fn an_account_with_another_handle_is_not_answered() {
    let h = harness(10);
    let r = action(&h, "revoke").await;
    h.authority.view.lock().unwrap().handle = "Fan.example".into();
    let got = send(&h, LOOKUP, MODERATOR, json!({"handle": "fan.example"})).await;
    assert_eq!(coded(got), refusal(StatusCode::NOT_FOUND, "unknown_handle"));
    assert_eq!(
        coded(submit_action(&h, &r).await),
        refusal(StatusCode::CONFLICT, "handle_moved")
    );
    assert_eq!(changes(&h), 0);
}

#[tokio::test]
async fn identitys_failures_are_recorded_and_named() {
    let h = harness(10);
    let down = StatusCode::SERVICE_UNAVAILABLE;
    for (fail, status, code, outcome) in [
        (
            AuthorityError::Refused(409),
            StatusCode::CONFLICT,
            "changed",
            Outcome::Refused,
        ),
        (
            AuthorityError::NotFound,
            StatusCode::NOT_FOUND,
            "unknown_handle",
            Outcome::Refused,
        ),
        (
            AuthorityError::NotAllowed,
            down,
            "approvals_off",
            Outcome::Refused,
        ),
        (
            AuthorityError::Unavailable,
            down,
            "outcome_unknown",
            Outcome::Unknown,
        ),
    ] {
        for kind in ["approve", "revoke"] {
            let r = action(&h, kind).await;
            *h.authority.fail.lock().unwrap() = Some(fail.clone());
            assert_eq!(
                coded(submit_action(&h, &r).await),
                refusal(status, code),
                "{kind}"
            );
            assert_eq!(outcomes(&h).last(), Some(&outcome));
            // The same signed action is never tried again.
            let n = changes(&h);
            let again = match outcome {
                Outcome::Refused => refusal(StatusCode::CONFLICT, "changed"),
                _ => refusal(down, "outcome_unknown"),
            };
            assert_eq!(coded(submit_action(&h, &r).await), again);
            assert_eq!(changes(&h), n);
        }
    }
    let r = action(&h, "approve").await;
    let n = changes(&h);
    *h.authority.fail_show.lock().unwrap() = true;
    let unreachable = refusal(down, "identity_unavailable");
    assert_eq!(coded(submit_action(&h, &r).await), unreachable);
    let got = send(&h, LOOKUP, MODERATOR, json!({"handle": "fan.example"})).await;
    assert_eq!(coded(got), unreachable);
    assert_eq!(changes(&h), n);
}

#[tokio::test]
async fn approvals_are_limited_per_moderator_and_need_the_counter() {
    let h = harness(10);
    let too_many = refusal(StatusCode::TOO_MANY_REQUESTS, "too_many_requests");
    for _ in 0..20 {
        assert!(act(&h, "approve").await.0.is_success());
    }
    assert_eq!(coded(act(&h, "approve").await), too_many);
    let body = signed_by(MODERATOR, &action(&h, "approve").await);
    let (_, headers, _) = call(&h.app, "POST", ACTIONS, Some(&token(MODERATOR)), Some(body)).await;
    assert!(headers.contains_key("retry-after"));
    assert_eq!(h.audit.latest().len(), 20);
    // Taking an approval back is never limited.
    for _ in 0..25 {
        assert_eq!(act(&h, "revoke").await.0, StatusCode::OK);
    }
    *h.limiter.1.lock().unwrap() = true;
    let n = changes(&h);
    assert_eq!(act(&h, "approve").await.0, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(changes(&h), n);
    assert_eq!(act(&h, "revoke").await.0, StatusCode::OK);
    *h.limiter.1.lock().unwrap() = false;
    for _ in 0..130 {
        send(&h, LOOKUP, MODERATOR, json!({"handle": "fan.example"})).await;
    }
    let got = send(&h, LOOKUP, MODERATOR, json!({"handle": "fan.example"})).await;
    assert_eq!(coded(got), too_many);
    // Another moderator has their own count.
    let got = send(&h, LOOKUP, VIEWER, json!({"handle": "fan.example"})).await;
    assert_eq!(got.0, StatusCode::OK);
}

#[tokio::test]
async fn moderators_read_who_did_what_newest_first() {
    let h = harness(10);
    act(&h, "approve").await;
    act(&h, "revoke").await;
    let page = |uri: String| {
        let app = h.app.clone();
        async move { call(&app, "GET", &uri, Some(&token(MODERATOR)), None).await }
    };
    let (s, _, v) = page(format!("{LIST}?limit=1")).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let e = &v["entries"][0];
    assert_eq!(v["entries"].as_array().unwrap().len(), 1);
    assert_eq!(
        (&e["action"], &e["outcome"]),
        (&json!("revoke"), &json!("revoked"))
    );
    assert_eq!(
        (&e["moderator"], &e["subject"]),
        (&json!(MODERATOR), &json!(CREATOR))
    );
    assert!(e["at"].as_str().unwrap().ends_with('Z'));
    assert!(e.get("signed").is_none());
    let (_, _, v) = page(format!(
        "{LIST}?cursor={}",
        v["nextCursor"].as_str().unwrap()
    ))
    .await;
    assert_eq!(v["entries"][0]["action"], "approve");
    assert_eq!(v["entries"][0]["adultConfirmed"], true);
    assert_eq!(v["nextCursor"], Value::Null);
    assert_eq!(
        page(format!("{LIST}?cursor=zz")).await.0,
        StatusCode::BAD_REQUEST
    );
}

#[tokio::test]
async fn switched_off_every_approval_route_is_503() {
    let h = harness(10);
    let app = router(Arc::new(h.state()));
    for (method, uri) in [("POST", LOOKUP), ("POST", ACTIONS), ("GET", LIST)] {
        let (s, _, v) = call(&app, method, uri, Some(&token(MODERATOR)), Some(json!({}))).await;
        assert_eq!(
            (s, &v["code"]),
            (StatusCode::SERVICE_UNAVAILABLE, &json!("approvals_off"))
        );
    }
}

/// Identity's tokens name an account `arkavo:<uuid>`; the record and the
/// stored action name it by the bare uuid.
#[tokio::test]
async fn a_session_with_the_prefixed_subject_signs_with_the_bare_account_id() {
    let h = harness(10);
    let r = action(&h, "approve").await;
    h.passkey_status
        .set(Ok(PasskeyStatus::Held(MODERATOR.into())));
    let sub = format!("arkavo:{MODERATOR}");
    let (s, v) = send(&h, ACTIONS, &sub, signed_by(MODERATOR, &r)).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_eq!(h.audit.latest()[0].moderator, MODERATOR);
}
