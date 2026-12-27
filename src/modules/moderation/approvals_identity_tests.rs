//! Identity's answers, and the stored item.

use super::*;
use crate::modules::owner_kas::identity::test_server::{TOKEN_OK, client_config, server};
use std::sync::Mutex;

const ID: &str = "33333333-3333-3333-3333-333333333333";
const VIEW: &str = r#"{"user_id":"33333333-3333-3333-3333-333333333333","handle":"fan.example",
    "approved":true,"record":{"handle":"fan.example","reason":"SUP-1","adult_confirmed":true,
    "granted_by":"client:arkavo-moderation","granted_at":1796000000},"history":[],
    "sources":{"approval":true,"patreon":null,"app_store":false,"market":false},
    "suspended":false,"publishing":true}"#;

fn identity(base: &str) -> IdentityAuthority {
    IdentityAuthority::new(client_config(base), base)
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

fn stored_record() -> AuditRecord {
    AuditRecord {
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
    }
}

#[test]
fn a_record_is_stored_for_two_years_outside_the_report_queues() {
    let r = stored_record();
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

/// The store's requests and answers in DynamoDB's wire form.
#[tokio::test]
async fn the_audit_store_speaks_dynamodb() {
    use wiremock::{Mock, MockServer, Request, ResponseTemplate};
    let r = stored_record();
    let key = format!("publishing-approval#{}", r.id);
    let text = serde_json::to_string(&r).unwrap();
    let last = json!({
        "report_id": {"S": "publishing-approval#bad"},
        "status": {"S": "publishing-approval"},
        "received_at": {"N": "1799999999"},
    });
    let good = json!({"report_id": {"S": key}, "record": {"S": text}});
    let bad = json!({"report_id": {"S": "publishing-approval#bad"}, "record": {"S": "{}"}});
    let taken = r#"{"__type":"com.amazonaws.dynamodb.v20120810#ConditionalCheckFailedException"}"#;
    let answers = Mutex::new(std::collections::VecDeque::from([
        ResponseTemplate::new(200).set_body_string("{}"),
        ResponseTemplate::new(400).set_body_string(taken),
        ResponseTemplate::new(200).set_body_string("{}"),
        ResponseTemplate::new(200).set_body_json(json!({ "Item": good })),
        ResponseTemplate::new(200).set_body_string("{}"),
        ResponseTemplate::new(200).set_body_json(json!({"Item": bad})),
        // The page ends with an item that can't be read.
        ResponseTemplate::new(200)
            .set_body_json(json!({"Items": [good, bad], "LastEvaluatedKey": last})),
        ResponseTemplate::new(200).set_body_json(json!({"Items": []})),
        ResponseTemplate::new(200).set_body_string("{}"),
    ]));
    let server = MockServer::start().await;
    Mock::given(wiremock::matchers::any())
        .respond_with(move |_: &Request| answers.lock().unwrap().pop_front().unwrap())
        .mount(&server)
        .await;
    let client = memory::client_at(&server);
    let store = DynamoAuditStore::new(client, "reports".into(), "by-status".into());
    assert!(store.create(&r).await.unwrap());
    assert!(!store.create(&r).await.unwrap());
    store.put(&r).await.unwrap();
    assert_eq!(store.get(&r.id).await.unwrap(), Some(r.clone()));
    assert_eq!(store.get(&r.id).await.unwrap(), None);
    // One record that can't be read is not "no such record".
    assert!(store.get("bad").await.is_err());
    let (records, next) = store.list(2, None).await.unwrap();
    assert_eq!(records, std::slice::from_ref(&r));
    let next = next.unwrap();
    assert_eq!((next.id.as_str(), next.received_at), ("bad", 1_799_999_999));
    let (records, end) = store.list(2, Some(next)).await.unwrap();
    assert!(records.is_empty() && end.is_none());
    store.delete(&r.id).await.unwrap();

    let sent: Vec<(String, Value)> = server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .map(|q| {
            let op = q.headers["x-amz-target"].to_str().unwrap();
            let op = op.rsplit('.').next().unwrap().to_string();
            (op, serde_json::from_slice(&q.body).unwrap())
        })
        .collect();
    let ops: Vec<&str> = sent.iter().map(|(op, _)| op.as_str()).collect();
    assert_eq!(
        ops,
        [
            "PutItem",
            "PutItem",
            "PutItem",
            "GetItem",
            "GetItem",
            "GetItem",
            "Query",
            "Query",
            "DeleteItem"
        ]
    );
    assert!(sent.iter().all(|(_, b)| b["TableName"] == "reports"));
    let create = &sent[0].1;
    assert_eq!(
        create["ConditionExpression"],
        "attribute_not_exists(report_id)"
    );
    assert_eq!(create["Item"]["report_id"], json!({ "S": key }));
    assert_eq!(create["Item"]["record"], json!({ "S": text }));
    // The result replaces the record.
    assert_eq!(sent[2].1.get("ConditionExpression"), None);
    assert_eq!(sent[3].1["ConsistentRead"], true);
    assert_eq!(sent[3].1["Key"], json!({"report_id": {"S": key}}));
    let query = &sent[6].1;
    assert_eq!(query["IndexName"], "by-status");
    assert_eq!(
        query["ExpressionAttributeValues"],
        json!({":s": {"S": "publishing-approval"}})
    );
    assert_eq!(
        (&query["Limit"], &query["ScanIndexForward"]),
        (&json!(2), &json!(false))
    );
    assert_eq!(query.get("ExclusiveStartKey"), None);
    assert_eq!(sent[7].1["ExclusiveStartKey"], last);
    assert_eq!(sent[8].1["Key"], json!({"report_id": {"S": key}}));
}

#[tokio::test]
async fn an_answer_about_another_account_or_too_long_is_no_answer() {
    let other = VIEW.replacen("33333333", "44444444", 1);
    let long = VIEW.replacen("SUP-1", &"9".repeat(MAX_ANSWER), 1);
    let (other, long): (&str, &str) = (other.leak(), long.leak());
    let (base, seen) = server(vec![
        (200, TOKEN_OK),
        (200, other),
        (201, other),
        (200, other),
        (200, long),
        (200, VIEW),
    ])
    .await;
    let a = identity(&base);
    let none = AuthorityError::Unavailable;
    assert_eq!(a.show(account()).await, Err(none.clone()));
    let approved = a.approve(account(), "fan.example", "SUP-1").await;
    assert_eq!(approved, Err(none.clone()));
    assert_eq!(a.revoke(account(), "SUP-1").await, Err(none.clone()));
    assert_eq!(a.show(account()).await, Err(none));
    assert!(a.show(account()).await.is_ok());
    assert_eq!(seen.lock().unwrap().len(), 6);
}
