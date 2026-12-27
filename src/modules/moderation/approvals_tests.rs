// Included in `api::tests`, whose harness it uses.

use crate::modules::moderation::approvals::{Approval, AuthorityError, Outcome};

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
        with("kind", json!({"approve": null})),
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
    // The store's own key goes round, also one that isn't a UUID.
    let odd = encode_cursor(&Cursor {
        id: "by hand".into(),
        received_at: 5,
    });
    assert_eq!(page(format!("{LIST}?cursor={odd}")).await.0, StatusCode::OK);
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

fn another_moderators(ticket: &str, granted_at: i64) -> Approval {
    Approval {
        reason: ticket.into(),
        granted_at,
        removed_at: None,
        removal_reason: None,
    }
}

/// The client goes away while identity is being asked: the action still ends
/// with its result recorded.
#[tokio::test]
async fn an_action_outlives_the_client_that_sent_it() {
    use tokio::io::AsyncWriteExt;
    let h = harness(10);
    let body = signed_by(MODERATOR, &action(&h, "approve").await).to_string();
    h.passkey_status
        .set(Ok(PasskeyStatus::Held(MODERATOR.into())));
    let hold = Arc::new(tokio::sync::Semaphore::new(0));
    *h.authority.hold.lock().unwrap() = Some(hold.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = h.app.clone();
    tokio::spawn(async move { axum::serve(listener, app).await });
    let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
    let head = format!(
        "POST {ACTIONS} HTTP/1.1\r\nhost: x\r\nauthorization: Bearer {}\r\ncontent-length: {}\r\n\r\n",
        token(MODERATOR),
        body.len()
    );
    client.write_all(head.as_bytes()).await.unwrap();
    client.write_all(body.as_bytes()).await.unwrap();
    let wait = async |done: &dyn Fn() -> bool| {
        for _ in 0..500 {
            if done() {
                return true;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        false
    };
    assert!(wait(&|| changes(&h) == 1).await);
    drop(client);
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert_eq!(outcomes(&h), [Outcome::Pending]);
    // A shutdown waits for it, but not past its time.
    let within = |ms| tokio::time::Instant::now() + std::time::Duration::from_millis(ms);
    assert!(!h.turns.settled(within(50)).await);
    hold.add_permits(1);
    assert!(h.turns.settled(within(5_000)).await);
    assert_eq!(outcomes(&h), [Outcome::Approved]);
}

#[tokio::test]
async fn two_copies_at_once_are_applied_once() {
    let h = harness(10);
    let r = action(&h, "approve").await;
    // Both are past the look for an earlier copy before either goes on.
    *h.authority.together.lock().unwrap() = Some(Arc::new(tokio::sync::Barrier::new(2)));
    let (a, b) = tokio::join!(submit_action(&h, &r), submit_action(&h, &r));
    let mut got = [coded(a), coded(b)];
    got.sort_by_key(|(s, _)| *s);
    assert_eq!(got[0].0, StatusCode::CREATED);
    assert_eq!(
        got[1],
        refusal(StatusCode::SERVICE_UNAVAILABLE, "outcome_unknown")
    );
    assert_eq!(changes(&h), 1);
    assert_eq!(outcomes(&h), [Outcome::Approved]);
}

/// Identity made the change, but answers 409 to its own store's retry.
#[tokio::test]
async fn a_change_identity_made_is_recorded_as_made_whatever_it_answers() {
    let h = harness(10);
    for (kind, status, outcome) in [
        ("approve", StatusCode::CREATED, Outcome::Approved),
        ("revoke", StatusCode::OK, Outcome::Revoked),
    ] {
        let r = action(&h, kind).await;
        *h.authority.lost_reply.lock().unwrap() = true;
        let (s, v) = submit_action(&h, &r).await;
        assert_eq!((s, &v["approval"]["approved"]), (status, &json!(kind == "approve")));
        assert_eq!(outcomes(&h).last(), Some(&outcome));
        assert_eq!(submit_action(&h, &r).await.0, StatusCode::OK);
    }
    // A 409 that can't be looked into is not "nothing changed".
    let r = action(&h, "approve").await;
    *h.authority.lost_reply.lock().unwrap() = true;
    let hold = Arc::new(tokio::sync::Semaphore::new(0));
    *h.authority.hold.lock().unwrap() = Some(hold.clone());
    let unknown = refusal(StatusCode::SERVICE_UNAVAILABLE, "outcome_unknown");
    let (got, ()) = tokio::join!(submit_action(&h, &r), async {
        while changes(&h) < 3 {
            tokio::task::yield_now().await;
        }
        *h.authority.fail_show.lock().unwrap() = true;
        hold.add_permits(1);
    });
    assert_eq!(coded(got), unknown);
    assert_eq!(outcomes(&h).last(), Some(&Outcome::Unknown));
}

/// Another moderator acts after this action's checks.
#[tokio::test]
async fn a_change_just_before_the_write_stops_the_action() {
    let h = harness(10);
    let r = action(&h, "approve").await;
    let mut theirs = h.authority.view.lock().unwrap().clone();
    let mut a = another_moderators("SUP-7", 1_799_999_000);
    a.removed_at = Some(1_799_999_100);
    a.removal_reason = Some("SUP-8".into());
    theirs.record = Some(a);
    *h.authority.change_at_show.lock().unwrap() = Some((2, theirs));
    let changed = refusal(StatusCode::CONFLICT, "changed");
    assert_eq!(coded(submit_action(&h, &r).await), changed);
    assert_eq!(changes(&h), 0);
    assert_eq!(outcomes(&h), [Outcome::Refused]);
    assert_eq!(coded(submit_action(&h, &r).await), changed);
}

/// The outcome is what the write did, not what the read before it suggests.
#[tokio::test]
async fn a_revocation_is_recorded_by_what_it_took_back() {
    let h = harness(10);
    // Approved by another moderator as this revocation arrives.
    let r = action(&h, "revoke").await;
    let mut theirs = h.authority.view.lock().unwrap().clone();
    theirs.approved = true;
    theirs.record = Some(another_moderators("SUP-7", 1_799_999_000));
    *h.authority.change_at_write.lock().unwrap() = Some(theirs);
    assert_eq!(submit_action(&h, &r).await.0, StatusCode::OK);
    assert_eq!(outcomes(&h), [Outcome::Revoked]);

    // Taken back by another moderator as this revocation arrives.
    let h = harness(10);
    act(&h, "approve").await;
    let r = action(&h, "revoke").await;
    let mut theirs = h.authority.view.lock().unwrap().clone();
    theirs.approved = false;
    let a = theirs.record.as_mut().unwrap();
    a.removed_at = Some(1_800_000_050);
    a.removal_reason = Some("SUP-8".into());
    *h.authority.change_at_write.lock().unwrap() = Some(theirs);
    assert_eq!(submit_action(&h, &r).await.0, StatusCode::OK);
    assert_eq!(outcomes(&h), [Outcome::Approved, Outcome::NotApproved]);
}

#[tokio::test]
async fn a_repeat_is_checked_like_the_first() {
    let h = harness(10);
    let r = action(&h, "approve").await;
    submit_action(&h, &r).await;
    let mut other = signed_by(MODERATOR, &r);
    let elsewhere = signed_by(MODERATOR, &action(&h, "revoke").await);
    other["signature"] = elsewhere["signature"].clone();
    assert_eq!(
        coded(send(&h, ACTIONS, MODERATOR, other).await),
        refusal(StatusCode::UNPROCESSABLE_ENTITY, "signature_invalid")
    );
    h.passkey_status.set(Ok(PasskeyStatus::Gone));
    assert_eq!(
        coded(send(&h, ACTIONS, MODERATOR, signed_by(MODERATOR, &r)).await),
        refusal(StatusCode::FORBIDDEN, "passkey_refused")
    );
}

/// "Nothing changed" is never said of an action that was applied.
#[tokio::test]
async fn a_repeat_while_something_is_down_does_not_say_nothing_changed() {
    let unknown = refusal(StatusCode::SERVICE_UNAVAILABLE, "outcome_unknown");
    let h = harness(10);
    let r = action(&h, "approve").await;
    submit_action(&h, &r).await;
    for down in ["identity", "passkey status", "audit", "suspensions"] {
        let set = |on: bool| match down {
            "identity" => *h.authority.fail_show.lock().unwrap() = on,
            "audit" => *h.audit.fail_get.lock().unwrap() = on,
            "suspensions" => *h.suspensions.fail.lock().unwrap() = on,
            _ => h.passkey_status.set(match on {
                true => Err("down".into()),
                false => Ok(PasskeyStatus::Held(MODERATOR.into())),
            }),
        };
        set(true);
        let got = send(&h, ACTIONS, MODERATOR, signed_by(MODERATOR, &r)).await;
        assert_eq!(coded(got), unknown, "{down}");
        set(false);
        let got = send(&h, ACTIONS, MODERATOR, signed_by(MODERATOR, &r)).await;
        assert_eq!(got.0, StatusCode::OK, "{down}");
    }
    assert_eq!(changes(&h), 1);
}

#[tokio::test]
async fn approvals_and_repeats_are_limited_and_a_new_revocation_never_is() {
    let h = harness(10);
    // Refused before it is recorded, over and over.
    let mut r = action(&h, "approve").await;
    h.authority.view.lock().unwrap().suspended = true;
    for _ in 0..298 {
        r["id"] = json!(Uuid::new_v4().to_string());
        let got = submit_action(&h, &r).await;
        assert_eq!(coded(got), refusal(StatusCode::CONFLICT, "suspended"));
    }
    h.authority.view.lock().unwrap().suspended = false;
    assert_eq!(submit_action(&h, &r).await.0, StatusCode::CREATED);
    assert_eq!(submit_action(&h, &r).await.0, StatusCode::OK);
    let too_many = refusal(StatusCode::TOO_MANY_REQUESTS, "too_many_requests");
    // Over the limit an approval is refused, a new revocation never is.
    let n = changes(&h);
    assert_eq!(coded(act(&h, "approve").await), too_many);
    assert_eq!(changes(&h), n);
    let revoke = action(&h, "revoke").await;
    let (s, v) = submit_action(&h, &revoke).await;
    assert_eq!((s, &v["approval"]["approved"]), (StatusCode::OK, &json!(false)));
    assert_eq!(outcomes(&h).last(), Some(&Outcome::Revoked));
    // Its repeat is.
    let body = signed_by(MODERATOR, &revoke);
    let (s, headers, v) =
        call(&h.app, "POST", ACTIONS, Some(&token(MODERATOR)), Some(body)).await;
    assert_eq!((s, v["code"].clone()), too_many);
    let wait: u64 = headers["retry-after"].to_str().unwrap().parse().unwrap();
    assert!((1..=3_600).contains(&wait));
    // Without the counter, revocations go through and approvals don't.
    *h.limiter.1.lock().unwrap() = true;
    assert_eq!(act(&h, "revoke").await.0, StatusCode::OK);
    assert_eq!(act(&h, "approve").await.0, StatusCode::SERVICE_UNAVAILABLE);
}

/// Revocations don't use up what approvals and repeats have.
#[tokio::test]
async fn a_new_revocation_is_not_counted() {
    let h = harness(10);
    for _ in 0..5 {
        assert_eq!(act(&h, "revoke").await.0, StatusCode::OK);
    }
    assert!(!h.limiter.0.lock().unwrap().keys().any(|k| k.contains(":send:")));
    act(&h, "approve").await;
    let sends = h.limiter.0.lock().unwrap().iter().find(|(k, _)| k.contains(":send:")).map(|(_, n)| *n);
    assert_eq!(sends, Some(1));
}

#[tokio::test]
async fn the_list_checks_the_session_first_and_then_its_query() {
    let h = harness(10);
    for _ in 0..3 {
        act(&h, "revoke").await;
    }
    let get = |query: &str, bearer: Option<String>| {
        let (app, uri) = (h.app.clone(), format!("{LIST}?{query}"));
        async move {
            let (s, _, v) = call(&app, "GET", &uri, bearer.as_deref(), None).await;
            (s, v)
        }
    };
    for bad in ["limit=abc", "limit=-1", "limit=1&limit=2", "cursor=zz"] {
        assert_eq!(
            coded(get(bad, None).await),
            refusal(StatusCode::UNAUTHORIZED, "sign_in_required"),
            "{bad}"
        );
        assert_eq!(
            coded(get(bad, Some(token(MODERATOR))).await),
            refusal(StatusCode::BAD_REQUEST, "invalid_request"),
            "{bad}"
        );
    }
    for (query, n) in [("limit=0", 1), ("limit=2", 2), ("limit=100000", 3), ("", 3)] {
        let (s, v) = get(query, Some(token(MODERATOR))).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(v["entries"].as_array().unwrap().len(), n, "{query}");
    }
}

/// Sends that don't verify have their own count.
#[tokio::test]
async fn unverified_sends_are_limited_apart() {
    let h = harness(10);
    let approve = action(&h, "approve").await;
    let mut forged = signed_by(MODERATOR, &approve);
    forged["signature"] = signed_by(MODERATOR, &json!({"other": 1}))["signature"].clone();
    let too_many = refusal(StatusCode::TOO_MANY_REQUESTS, "too_many_requests");
    for _ in 0..300 {
        assert_eq!(
            coded(send(&h, ACTIONS, MODERATOR, forged.clone()).await),
            refusal(StatusCode::UNPROCESSABLE_ENTITY, "signature_invalid")
        );
    }
    assert_eq!(coded(send(&h, ACTIONS, MODERATOR, forged).await), too_many);
    // Verified: an approval, its repeat and a revocation.
    assert_eq!(submit_action(&h, &approve).await.0, StatusCode::CREATED);
    assert_eq!(submit_action(&h, &approve).await.0, StatusCode::OK);
    assert_eq!(act(&h, "revoke").await.0, StatusCode::OK);
}

#[tokio::test]
async fn an_outage_before_the_write_is_recorded_as_not_sent() {
    let h = harness(10);
    let r = action(&h, "revoke").await;
    *h.authority.fail_at_show.lock().unwrap() = Some(2);
    assert_eq!(
        coded(submit_action(&h, &r).await),
        refusal(StatusCode::SERVICE_UNAVAILABLE, "identity_unavailable")
    );
    assert_eq!(changes(&h), 0);
    let kept = serde_json::to_value(outcomes(&h)).unwrap();
    assert_eq!(kept, json!(["notSent"]));
    // Its repeat is told to sign again, not that the account changed.
    assert_eq!(
        coded(submit_action(&h, &r).await),
        refusal(StatusCode::CONFLICT, "expired")
    );
    assert_eq!(act(&h, "revoke").await.0, StatusCode::OK);
}

/// Two moderators, one account and one ticket: the second sees the first's.
#[tokio::test]
async fn actions_on_one_account_take_turns() {
    let h = harness(10);
    let (a, b) = (action(&h, "approve").await, action(&h, "approve").await);
    // Both are checked against the state before either is applied.
    *h.authority.together.lock().unwrap() = Some(Arc::new(tokio::sync::Barrier::new(2)));
    let hold = Arc::new(tokio::sync::Semaphore::new(0));
    *h.authority.hold.lock().unwrap() = Some(hold.clone());
    let (a, b, ()) = tokio::join!(submit_action(&h, &a), submit_action(&h, &b), async {
        while changes(&h) == 0 {
            tokio::task::yield_now().await;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        assert_eq!(changes(&h), 1, "one at a time");
        hold.add_permits(2);
    });
    let mut got = [coded(a), coded(b)];
    got.sort_by_key(|(s, _)| *s);
    assert_eq!(got[0].0, StatusCode::CREATED);
    assert_eq!(got[1], refusal(StatusCode::CONFLICT, "changed"));
    assert_eq!(changes(&h), 1);
    let mut kept = outcomes(&h);
    kept.sort_by_key(|o| *o != Outcome::Approved);
    assert_eq!(kept, [Outcome::Approved, Outcome::Refused]);
}

#[tokio::test]
async fn an_action_on_another_account_does_not_wait() {
    use std::time::Duration;
    let turns = Turns::default();
    let (a, b) = (Uuid::new_v4(), Uuid::new_v4());
    let soon = Duration::from_millis(50);
    let held = turns.take(a).await;
    let other = tokio::time::timeout(soon, turns.take(b)).await;
    assert!(other.is_ok(), "another account");
    assert!(tokio::time::timeout(soon, turns.take(a)).await.is_err());
    let within = || tokio::time::Instant::now() + soon;
    drop((held, other));
    // A finished turn is forgotten, also one given up while waiting.
    for _ in 0..100 {
        turns.take(Uuid::new_v4()).await;
    }
    assert!(turns.len() <= 1);
    let held = turns.take(a).await;
    assert!(!turns.settled(within()).await);
    drop(held);
    assert!(turns.settled(within()).await);
}

/// One signature is good for ten sends, also when none of them is recorded.
#[tokio::test]
async fn one_action_is_sent_ten_times_at_most() {
    let h = harness(10);
    let mut r = action(&h, "revoke").await;
    r["stateVersion"] = json!("0".repeat(64));
    let asked = || h.passkey_status.1.load(std::sync::atomic::Ordering::SeqCst);
    for _ in 0..10 {
        let got = coded(submit_action(&h, &r).await);
        assert_eq!(got, refusal(StatusCode::CONFLICT, "changed"));
    }
    let before = (asked(), h.authority.calls.lock().unwrap().len());
    let got = coded(submit_action(&h, &r).await);
    assert_eq!(got, refusal(StatusCode::TOO_MANY_REQUESTS, "too_many_requests"));
    assert_eq!((asked(), h.authority.calls.lock().unwrap().len()), before);
    // Another one isn't affected.
    assert_eq!(act(&h, "revoke").await.0, StatusCode::OK);
}

#[tokio::test]
async fn an_expired_action_is_refused_without_asking_identity() {
    let h = harness(10);
    let mut r = action(&h, "revoke").await;
    r["timestamp"] = json!(rfc3339(chrono::Utc::now().timestamp() - 310));
    let calls = h.authority.calls.lock().unwrap().len();
    let got = coded(submit_action(&h, &r).await);
    assert_eq!(got, refusal(StatusCode::CONFLICT, "expired"));
    assert_eq!(h.passkey_status.1.load(std::sync::atomic::Ordering::SeqCst), 0);
    assert_eq!(h.authority.calls.lock().unwrap().len(), calls);
}

/// The wait for the account's turn ends, and leaves nothing behind.
#[tokio::test]
async fn an_action_waits_only_so_long_for_its_turn() {
    let h = harness(10);
    let r = action(&h, "approve").await;
    tokio::time::pause();
    let held = h.turns.take(h.authority.account).await;
    let start = tokio::time::Instant::now();
    let sent = tokio::time::timeout(
        std::time::Duration::from_secs(60),
        submit_action(&h, &r),
    );
    let got = coded(sent.await.expect("an answer"));
    assert_eq!(got, refusal(StatusCode::SERVICE_UNAVAILABLE, "identity_unavailable"));
    assert!(start.elapsed() <= std::time::Duration::from_secs(16));
    assert_eq!((changes(&h), outcomes(&h).len()), (0, 0));
    assert!(!h.limiter.0.lock().unwrap().keys().any(|k| k.contains(":approve:")));
    drop(held);
    assert_eq!(submit_action(&h, &r).await.0, StatusCode::CREATED);
}

#[tokio::test]
async fn an_action_that_expires_while_it_waits_is_not_applied() {
    let h = harness(10);
    let mut r = action(&h, "approve").await;
    r["timestamp"] = json!(rfc3339(chrono::Utc::now().timestamp() - 298));
    let held = h.turns.take(h.authority.account).await;
    let free = async {
        tokio::time::sleep(std::time::Duration::from_millis(3_100)).await;
        drop(held);
    };
    let (got, ()) = tokio::join!(submit_action(&h, &r), free);
    assert_eq!(coded(got), refusal(StatusCode::CONFLICT, "expired"));
    assert_eq!((changes(&h), outcomes(&h).len()), (0, 0));
    assert!(!h.limiter.0.lock().unwrap().keys().any(|k| k.contains(":approve:")));
}

/// A signature whose attestation names a key identity's cached set lacks.
fn signed_with_unknown_key() -> String {
    use crate::modules::moderation::passkey::{CREDENTIAL_CONTENT_TYPE, test_support::*};
    let mut s = sign(MODERATOR, b"any");
    let credential = sign_credential(
        vec![],
        &passkey(9),
        b"another",
        Some(CREDENTIAL_CONTENT_TYPE),
    );
    s.credential = URL_SAFE_NO_PAD.encode(credential);
    encode(&s)
}

/// Without identity's keys nothing about the signature is known, so the answer
/// doesn't depend on whether the action is recorded.
#[tokio::test]
async fn an_unchecked_signature_is_answered_alike_for_every_action() {
    let h = harness(10);
    let known = action(&h, "approve").await;
    submit_action(&h, &known).await;
    let new = action(&h, "approve").await;
    for r in [known, new] {
        let mut body = signed_by(MODERATOR, &r);
        body["signature"] = json!(signed_with_unknown_key());
        let got = coded(send(&h, ACTIONS, MODERATOR, body).await);
        assert_eq!(got, refusal(StatusCode::SERVICE_UNAVAILABLE, "outcome_unknown"));
    }
}

/// Once a shutdown waits for the running actions, no other one starts.
#[tokio::test]
async fn no_action_starts_after_the_shutdown_wait() {
    let h = harness(10);
    let r = action(&h, "revoke").await;
    assert!(h.turns.settled(tokio::time::Instant::now()).await);
    assert_eq!(
        coded(submit_action(&h, &r).await),
        refusal(StatusCode::SERVICE_UNAVAILABLE, "identity_unavailable")
    );
    assert_eq!((changes(&h), outcomes(&h).len()), (0, 0));
}

/// Also waited for: an action that has asked for its turn and isn't in the
/// queue for it yet.
#[tokio::test]
async fn the_shutdown_wait_sees_an_action_before_it_queues() {
    let turns = Turns::default();
    let within = |ms| tokio::time::Instant::now() + std::time::Duration::from_millis(ms);
    let asked = turns.register(Uuid::new_v4());
    assert!(!turns.settled(within(50)).await);
    drop(asked);
    assert!(turns.settled(within(1_000)).await);
}
