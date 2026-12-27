//! Identity's answers, and the stored item.

use super::*;
use crate::modules::owner_kas::identity::test_server::{TOKEN_OK, client_config, server};

const ID: &str = "33333333-3333-3333-3333-333333333333";
const VIEW: &str = r#"{"user_id":"33333333-3333-3333-3333-333333333333","handle":"fan.example",
    "approved":true,"record":{"handle":"fan.example","reason":"SUP-1","adult_confirmed":true,
    "granted_by":"client:arkavo-moderation","granted_at":1796000000},"history":[],
    "sources":{"approval":true,"patreon":null,"app_store":false,"market":false},
    "suspended":false,"publishing":true}"#;

fn identity(base: &str) -> IdentityAuthority {
    let mut a = IdentityAuthority::new(client_config(base), base);
    // Loopback test server is plain HTTP.
    a.client.http = reqwest::Client::new();
    a
}

fn account() -> Uuid {
    Uuid::parse_str(ID).unwrap()
}

#[tokio::test]
async fn each_call_has_identitys_form() {
    let owner = r#"{"handle":"fan.example","user_id":"33333333-3333-3333-3333-333333333333"}"#;
    let (base, seen) = server(vec![
        (200, TOKEN_OK),
        (200, owner),
        (201, VIEW),
        (200, VIEW),
        (200, VIEW),
        (200, VIEW),
        (
            200,
            r#"{"user_id":"x","suspended":true,"suspension":{"suspended_at":1700000000}}"#,
        ),
        (500, ""),
    ])
    .await;
    let a = identity(&base);
    assert_eq!(a.resolve("fan.example").await, Ok(account()));
    let (new, view) = a.approve(account(), "fan.example", "SUP-1").await.unwrap();
    assert!(new && view.approved);
    assert_eq!(view.record.unwrap().reason, "SUP-1");
    assert_eq!(view.sources["patreon"], None);
    let (new, _) = a.approve(account(), "fan.example", "SUP-1").await.unwrap();
    assert!(!new);
    a.revoke(account(), "SUP-2").await.unwrap();
    a.show(account()).await.unwrap();
    assert_eq!(a.suspended_since(account()).await, Some(1_700_000_000));
    assert_eq!(a.suspended_since(account()).await, None);
    let seen = seen.lock().unwrap();
    let path = format!("/admin/users/{ID}/publishing-approval HTTP/1.1");
    assert!(seen[1].starts_with("GET /admin/handles/fan.example HTTP/1.1"));
    assert!(seen[2].starts_with(&format!("PUT {path}")));
    let sent = |i: usize| -> Value {
        serde_json::from_str(seen[i].split("\r\n\r\n").nth(1).unwrap()).unwrap()
    };
    assert_eq!(
        sent(2),
        json!({"handle": "fan.example", "reason": "SUP-1", "adult_confirmed": true})
    );
    assert!(seen[4].starts_with(&format!("DELETE {path}")));
    assert_eq!(sent(4), json!({"reason": "SUP-2"}));
    assert!(seen[5].starts_with(&format!("GET {path}")));
    assert!(seen[6].starts_with(&format!(
        "GET /admin/users/{ID}/publishing-suspension HTTP/1.1"
    )));
    assert!((1..7).all(|i| seen[i].to_ascii_lowercase().contains("x-auth-token: svc")));
}

#[tokio::test]
async fn refusals_are_told_apart_from_no_answer() {
    let (base, _) = server(vec![
        (200, TOKEN_OK),
        (404, ""),
        (400, "handle is not this account's"),
        (409, ""),
        (403, ""),
        (500, ""),
        // Applied, but the answer can't be read.
        (201, "{}"),
    ])
    .await;
    let a = identity(&base);
    assert_eq!(a.resolve("x.example").await, Err(AuthorityError::NotFound));
    for want in [
        AuthorityError::Refused(400),
        AuthorityError::Refused(409),
        AuthorityError::NotAllowed,
        AuthorityError::Unavailable,
        AuthorityError::Unavailable,
        // Nothing listens any more.
        AuthorityError::Unavailable,
    ] {
        let got = a.approve(account(), "fan.example", "SUP-1").await;
        assert_eq!(got.unwrap_err(), want);
    }
}

#[test]
fn a_record_is_stored_for_two_years_outside_the_report_queues() {
    let r = AuditRecord {
        id: "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d".into(),
        action: Act::Approve,
        moderator: "m".into(),
        account_id: ID.into(),
        handle: "fan.example".into(),
        ticket: "SUP-1".into(),
        adult_confirmed: Some(true),
        at: 1_800_000_000,
        outcome: Outcome::Pending,
        signed: Signed {
            record: "{}".into(),
            signature: "sig".into(),
        },
    };
    let i = item(&r).unwrap();
    let s = |k: &str| i[k].as_s().unwrap().clone();
    assert_eq!(
        s("report_id"),
        "publishing-approval#0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d"
    );
    assert_eq!(s("status"), "publishing-approval");
    assert_eq!(
        crate::modules::moderation::report::Status::parse(&s("status")),
        None
    );
    assert_eq!(i["received_at"].as_n().unwrap(), "1800000000");
    // 1,800,000,000 + 730 days
    assert_eq!(i["expires_at"].as_n().unwrap(), "1863072000");
    assert_eq!(
        serde_json::from_str::<AuditRecord>(&s("record")).unwrap(),
        r
    );
}
