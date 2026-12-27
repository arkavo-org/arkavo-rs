//! Removes the publishing-approval records about a deleted account.
//!
//! Identity has no route for this, by design: a deleted account's row in its
//! credentials table carries `deleted_at`, for good (authnz-rs
//! `docs/account-deletion-lookup.md`). Once a day arks looks up every account
//! it has approval records about and deletes the records of the deleted ones.
//! A record whose *moderator* deleted their account stays: it is about the
//! account they acted on.

use super::approvals::{AuditRecord, AuditStore};
use super::store::{StoreError, unavailable};
use async_trait::async_trait;
use aws_sdk_dynamodb::types::AttributeValue;
use nanotdf::{error, info, warn};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

const EVERY: Duration = Duration::from_secs(24 * 3_600);
/// After a run that failed.
const RETRY: Duration = Duration::from_secs(3_600);
const PAGE: usize = 100;
/// No account has it. Each run asks for it first, so a missing table or grant
/// shows in the log before there is anything to delete.
const PROBE: &str = "00000000-0000-0000-0000-000000000000";
/// Likewise for the delete grant: no record has it (theirs are UUIDs), so
/// deleting it removes nothing.
const DELETE_PROBE: &str = "grant-check";

/// What identity's table says of an account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Account {
    Live,
    Deleted,
    /// No row: never an account, or removed by hand. Not a deletion.
    NoRecord,
}

#[async_trait]
pub trait Accounts: Send + Sync {
    /// An error whenever the table doesn't clearly say.
    async fn account(&self, id: &str) -> Result<Account, StoreError>;
}

/// Identity's credentials table. arks may read these two attributes only, so
/// the projection is required. (GetItem has no `Select` parameter to send.)
pub struct AccountTable {
    client: aws_sdk_dynamodb::Client,
    table: String,
}

impl AccountTable {
    pub fn new(client: aws_sdk_dynamodb::Client, table: String) -> Self {
        Self { client, table }
    }
}

#[async_trait]
impl Accounts for AccountTable {
    async fn account(&self, id: &str) -> Result<Account, StoreError> {
        let out = self
            .client
            .get_item()
            .table_name(&self.table)
            .key("user_id", AttributeValue::S(id.into()))
            .projection_expression("user_id, deleted_at")
            .send()
            .await
            .map_err(|e| {
                let e = aws_sdk_dynamodb::error::DisplayErrorContext(e);
                unavailable(format!("dynamodb:GetItem on the accounts table: {e}"))
            })?;
        let Some(row) = out.item() else {
            return Ok(Account::NoRecord);
        };
        match row.get("deleted_at") {
            None => Ok(Account::Live),
            Some(AttributeValue::N(at)) if at.parse::<i64>().is_ok_and(|at| at > 0) => {
                Ok(Account::Deleted)
            }
            Some(_) => Err(unavailable("an account row's deleted_at is unreadable")),
        }
    }
}

/// One run: how many records were deleted. Every account is looked up before
/// anything is deleted, so an unreadable table deletes nothing.
pub async fn run_once(
    audit: &dyn AuditStore,
    accounts: &dyn Accounts,
) -> Result<usize, StoreError> {
    accounts.account(PROBE).await?;
    audit.delete(DELETE_PROBE).await?;
    let mut by_account: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut after = None;
    loop {
        let (records, next) = audit.list(PAGE, after).await?;
        for AuditRecord { id, account_id, .. } in records {
            by_account.entry(account_id).or_default().push(id);
        }
        after = next;
        if after.is_none() {
            break;
        }
    }
    let (mut due, mut unknown) = (Vec::new(), 0);
    for (account, records) in by_account {
        match accounts.account(&account).await? {
            Account::Live => {}
            Account::Deleted => due.extend(records),
            Account::NoRecord => unknown += 1,
        }
    }
    if unknown > 0 {
        warn!(
            "moderation approvals: {unknown} accounts with records are unknown to identity; kept"
        );
    }
    for id in &due {
        audit.delete(id).await?;
    }
    Ok(due.len())
}

/// Run now, then daily; hourly after a failure.
pub async fn run(audit: Arc<dyn AuditStore>, accounts: Arc<dyn Accounts>) {
    loop {
        let wait = match run_once(audit.as_ref(), accounts.as_ref()).await {
            Ok(n) => {
                info!("moderation approvals: {n} records of deleted accounts removed");
                EVERY
            }
            Err(e) => {
                error!("moderation approvals: records of deleted accounts not removed: {e:?}");
                RETRY
            }
        };
        tokio::time::sleep(wait).await;
    }
}

#[cfg(test)]
mod tests {
    use super::super::approvals::memory::{MemoryAudit, client_at};
    use super::super::approvals::{Act, Outcome, Signed};
    use super::*;
    use std::sync::Mutex;

    /// Accounts by id; one not listed has no row, `None` can't be read.
    #[derive(Default)]
    struct Fake {
        rows: BTreeMap<String, Option<Account>>,
        asked: Mutex<Vec<String>>,
    }

    #[async_trait]
    impl Accounts for Fake {
        async fn account(&self, id: &str) -> Result<Account, StoreError> {
            self.asked.lock().unwrap().push(id.into());
            match self.rows.get(id) {
                Some(Some(a)) => Ok(*a),
                Some(None) => Err(unavailable("down")),
                None => Ok(Account::NoRecord),
            }
        }
    }

    fn accounts(rows: &[(&str, Option<Account>)]) -> Fake {
        Fake {
            rows: rows.iter().map(|(k, v)| (k.to_string(), *v)).collect(),
            ..Fake::default()
        }
    }

    async fn stored(records: &[(&str, &str, &str)]) -> MemoryAudit {
        let audit = MemoryAudit::default();
        for (id, account, moderator) in records {
            let record = AuditRecord {
                id: id.to_string(),
                action: Act::Approve,
                moderator: moderator.to_string(),
                account_id: account.to_string(),
                handle: "fan.example".into(),
                ticket: "SUP-1".into(),
                adult_confirmed: Some(true),
                at: 1_800_000_000,
                outcome: Outcome::Approved,
                signed: Signed {
                    record: "{}".into(),
                    signature: "s".into(),
                },
            };
            assert!(audit.create(&record).await.unwrap());
        }
        audit
    }

    fn left(audit: &MemoryAudit) -> Vec<String> {
        audit.latest().into_iter().map(|r| r.id).collect()
    }

    #[tokio::test]
    async fn every_record_about_a_deleted_account_goes_and_no_other() {
        let audit = stored(&[
            ("1", "gone", "mod"),
            ("2", "live", "mod"),
            ("3", "gone", "mod"),
            ("4", "never", "mod"),
            // The moderator's account is deleted; the record is about `live`.
            ("5", "live", "gone"),
        ])
        .await;
        let accounts = accounts(&[
            ("gone", Some(Account::Deleted)),
            ("live", Some(Account::Live)),
        ]);
        assert_eq!(run_once(&audit, &accounts).await.unwrap(), 2);
        assert_eq!(left(&audit), ["2", "4", "5"]);
        assert_eq!(
            *accounts.asked.lock().unwrap(),
            [PROBE, "gone", "live", "never"]
        );
        assert_eq!(run_once(&audit, &accounts).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn records_past_the_first_page_are_reached() {
        let ids: Vec<String> = (0..2 * PAGE + 1).map(|i| i.to_string()).collect();
        let records: Vec<_> = ids.iter().map(|i| (i.as_str(), "gone", "mod")).collect();
        let audit = stored(&records).await;
        let accounts = accounts(&[("gone", Some(Account::Deleted))]);
        assert_eq!(run_once(&audit, &accounts).await.unwrap(), ids.len());
        assert!(left(&audit).is_empty());
    }

    #[tokio::test]
    async fn an_unreadable_account_stops_the_run_before_any_delete() {
        let audit = stored(&[("1", "gone", "mod"), ("2", "unreadable", "mod")]).await;
        let rows = accounts(&[("gone", Some(Account::Deleted)), ("unreadable", None)]);
        assert!(run_once(&audit, &rows).await.is_err());
        assert_eq!(left(&audit), ["1", "2"]);
        // A missing grant shows with no record to look up.
        let empty = MemoryAudit::default();
        assert!(run_once(&empty, &accounts(&[(PROBE, None)])).await.is_err());
    }

    /// With nothing due, a missing delete grant still fails the run.
    #[tokio::test]
    async fn a_refused_delete_shows_before_a_record_is_due() {
        let audit = stored(&[("1", "live", "mod")]).await;
        let rows = accounts(&[("live", Some(Account::Live))]);
        assert_eq!(run_once(&audit, &rows).await.unwrap(), 0);
        assert_eq!(left(&audit), ["1"]);
        *audit.no_delete.lock().unwrap() = true;
        assert!(run_once(&audit, &rows).await.is_err());
        assert_eq!(left(&audit), ["1"]);
    }

    /// What the operator reads in the log: the refused action, not the account
    /// or the record.
    #[tokio::test]
    async fn a_refusal_names_the_action_and_no_id() {
        use super::super::approvals::DynamoAuditStore;
        use wiremock::matchers::method;
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(400).set_body_string(
                r#"{"__type":"com.amazon.coral.service#AccessDeniedException","Message":"no"}"#,
            ))
            .mount(&server)
            .await;
        let client = client_at(&server);
        let read = AccountTable::new(client.clone(), "credentials".into())
            .account("the-account")
            .await
            .unwrap_err();
        let delete = DynamoAuditStore::new(client, "reports".into(), "index".into())
            .delete("the-record")
            .await
            .unwrap_err();
        for (e, action, id) in [
            (read, "dynamodb:GetItem", "the-account"),
            (delete, "dynamodb:DeleteItem", "the-record"),
        ] {
            let line = format!("{e:?}");
            assert!(line.contains(action), "{line}");
            assert!(line.contains("AccessDeniedException"), "{line}");
            assert!(!line.contains(id), "{line}");
        }
    }

    /// The table's answers, read from DynamoDB's wire form.
    #[tokio::test]
    async fn the_table_is_read_by_two_attributes_and_never_guessed() {
        use wiremock::matchers::{body_partial_json, header, method};
        use wiremock::{Mock, MockServer, ResponseTemplate};
        for (answer, want) in [
            (r#"{"Item":{"user_id":{"S":"a"}}}"#, Some(Account::Live)),
            (
                r#"{"Item":{"user_id":{"S":"a"},"deleted_at":{"N":"1800000000"}}}"#,
                Some(Account::Deleted),
            ),
            ("{}", Some(Account::NoRecord)),
            (
                r#"{"Item":{"user_id":{"S":"a"},"deleted_at":{"S":"1800000000"}}}"#,
                None,
            ),
            (
                r#"{"Item":{"user_id":{"S":"a"},"deleted_at":{"N":"0"}}}"#,
                None,
            ),
        ] {
            let server = MockServer::start().await;
            Mock::given(method("POST"))
                .and(header("x-amz-target", "DynamoDB_20120810.GetItem"))
                .and(body_partial_json(serde_json::json!({
                    "TableName": "credentials",
                    "Key": {"user_id": {"S": "a"}},
                    "ProjectionExpression": "user_id, deleted_at",
                })))
                .respond_with(ResponseTemplate::new(200).set_body_string(answer))
                .expect(1)
                .mount(&server)
                .await;
            let client = client_at(&server);
            let got = AccountTable::new(client, "credentials".into())
                .account("a")
                .await;
            assert_eq!(got.ok(), want, "{answer}");
        }
    }

    /// A record that can't be read stops neither the run nor a deletion, and
    /// is itself never deleted.
    #[tokio::test]
    async fn an_unreadable_record_is_kept_and_the_others_still_go() {
        use super::super::approvals::DynamoAuditStore;
        use wiremock::matchers::{body_partial_json, header, method};
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let gone = stored(&[("1", "gone", "mod")]).await.latest().remove(0);
        let server = MockServer::start().await;
        let target = |op: &str| header("x-amz-target", format!("DynamoDB_20120810.{op}"));
        let items = serde_json::json!({"Items": [
            {"report_id": {"S": "publishing-approval#bad"}, "record": {"S": "{"}},
            {"report_id": {"S": "publishing-approval#1"},
             "record": {"S": serde_json::to_string(&gone).unwrap()}},
        ]});
        Mock::given(method("POST"))
            .and(target("Query"))
            .respond_with(ResponseTemplate::new(200).set_body_json(items))
            .mount(&server)
            .await;
        for key in ["grant-check", "1"] {
            Mock::given(method("POST"))
                .and(target("DeleteItem"))
                .and(body_partial_json(serde_json::json!({
                    "Key": {"report_id": {"S": format!("publishing-approval#{key}")}}
                })))
                .respond_with(ResponseTemplate::new(200).set_body_string("{}"))
                .expect(1)
                .mount(&server)
                .await;
        }
        let audit = DynamoAuditStore::new(client_at(&server), "reports".into(), "index".into());
        let accounts = accounts(&[("gone", Some(Account::Deleted))]);
        assert_eq!(run_once(&audit, &accounts).await.unwrap(), 1);
    }
}
