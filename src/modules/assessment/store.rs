//! Assessment-record storage: one item per record, partition key
//! `policyUuid`, sort key `assessmentId`, plus one owner item per policy
//! (sort key [`OWNER_SK`], attribute `sub`) written in the same transaction
//! as the policy's first record. Records are only inserted, never
//! replaced; a record's `state` only moves forward
//! (`active` → `superseded` → `retired`).

use async_trait::async_trait;
use aws_sdk_dynamodb::types::AttributeValue;
use std::collections::HashMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum State {
    Active,
    Superseded,
    Retired,
}

impl State {
    pub fn as_str(self) -> &'static str {
        match self {
            State::Active => "active",
            State::Superseded => "superseded",
            State::Retired => "retired",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "active" => Some(State::Active),
            "superseded" => Some(State::Superseded),
            "retired" => Some(State::Retired),
            _ => None,
        }
    }

    /// States only move forward, never back and never in place.
    pub fn can_move_to(self, next: State) -> bool {
        next > self
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredRecord {
    pub policy_uuid: String,
    pub assessment_id: String,
    /// base64url SHA-256 of the canonical record bytes: an identical replay
    /// matches it, anything else under the same key is a conflict.
    pub record_digest: String,
    pub policy_digest: String,
    pub sub: String,
    /// `[{"basis","name"}]`, as in the record.
    pub categories: serde_json::Value,
    pub config_digest: String,
    pub supersedes: Option<String>,
    pub key_id: String,
    pub created_at: i64,
    pub accepted_at: i64,
    pub coverage: String,
    pub declined_uncertain: Vec<String>,
    /// The configuration's creator-policy version.
    pub creator_policy: u64,
    pub state: State,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Inserted {
    Created,
    /// A record with this key already exists; it was left unchanged.
    Existing(Box<StoredRecord>),
    /// The record to supersede was no longer `active` when written; nothing
    /// was written. Read it again.
    PriorChanged,
    /// The policy's owner item was not as expected (another filing recorded
    /// an owner first); nothing was written. Read the owner again.
    OwnerChanged,
}

/// How an insert treats the policy's owner item.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwnerWrite<'a> {
    /// The policy has no owner yet: record the new record's `sub` as owner,
    /// only if no owner item exists.
    Claim,
    /// The owner item must still hold this `sub` (its stored form).
    Expect(&'a str),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoreError {
    Unavailable(String),
}

#[async_trait]
pub trait AssessmentStore: Send + Sync {
    /// The record at (`policy_uuid`, `assessment_id`). Only the same policy is
    /// searched: a record of another policy is not found.
    async fn get(
        &self,
        policy_uuid: &str,
        assessment_id: &str,
    ) -> Result<Option<StoredRecord>, StoreError>;

    /// The `sub` in the policy's owner item, or `None` when the policy has
    /// no records yet.
    async fn owner_of(&self, policy_uuid: &str) -> Result<Option<String>, StoreError>;

    /// Stores `record` unless its key exists, in one transaction with the
    /// owner item (`owner`: claim it, or check it still holds the expected
    /// `sub`; `OwnerChanged` otherwise). With `supersede`, the same
    /// transaction moves that record of the same policy from `active` to
    /// `superseded`, only while its stored `sub` is still `owner`
    /// (`PriorChanged` otherwise). If any condition fails, nothing is written.
    async fn insert(
        &self,
        record: &StoredRecord,
        owner: OwnerWrite<'_>,
        supersede: Option<Supersede<'_>>,
    ) -> Result<Inserted, StoreError>;
}

/// The owner item's sort key. Every record's `assessmentId` is a lowercase
/// hyphenated UUID (`record::parse`), which never contains `#`, so no record
/// can take this key.
pub const OWNER_SK: &str = "owner#";

/// The record a new record supersedes, and the `sub` it must still carry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Supersede<'a> {
    pub assessment_id: &'a str,
    pub owner: &'a str,
}

fn unavailable<E: std::fmt::Display>(e: E) -> StoreError {
    StoreError::Unavailable(e.to_string())
}

const PK: &str = "policyUuid";
const SK: &str = "assessmentId";

pub struct DynamoAssessmentStore {
    client: aws_sdk_dynamodb::Client,
    table: String,
}

impl DynamoAssessmentStore {
    pub fn new(client: aws_sdk_dynamodb::Client, table: String) -> Self {
        Self { client, table }
    }
}

fn s(v: &str) -> AttributeValue {
    AttributeValue::S(v.to_string())
}

fn item(r: &StoredRecord) -> Result<HashMap<String, AttributeValue>, StoreError> {
    let json = |v: &serde_json::Value| {
        serde_json::to_string(v).map_err(|e| StoreError::Unavailable(format!("encode: {e}")))
    };
    let list = |v: &[String]| AttributeValue::L(v.iter().map(|x| s(x)).collect());
    let mut item = HashMap::from([
        (PK.to_string(), s(&r.policy_uuid)),
        (SK.to_string(), s(&r.assessment_id)),
        ("recordDigest".to_string(), s(&r.record_digest)),
        ("policyDigest".to_string(), s(&r.policy_digest)),
        ("sub".to_string(), s(&r.sub)),
        ("categories".to_string(), s(&json(&r.categories)?)),
        ("configDigest".to_string(), s(&r.config_digest)),
        ("keyId".to_string(), s(&r.key_id)),
        (
            "createdAt".to_string(),
            AttributeValue::N(r.created_at.to_string()),
        ),
        (
            "acceptedAt".to_string(),
            AttributeValue::N(r.accepted_at.to_string()),
        ),
        ("coverage".to_string(), s(&r.coverage)),
        ("declinedUncertain".to_string(), list(&r.declined_uncertain)),
        (
            "creatorPolicy".to_string(),
            AttributeValue::N(r.creator_policy.to_string()),
        ),
        ("state".to_string(), s(r.state.as_str())),
    ]);
    if let Some(prior) = &r.supersedes {
        item.insert("supersedes".to_string(), s(prior));
    }
    Ok(item)
}

fn record(item: &HashMap<String, AttributeValue>) -> Result<StoredRecord, StoreError> {
    let bad = |k: &str| StoreError::Unavailable(format!("item has no valid {k}"));
    let text = |k: &str| {
        item.get(k)
            .and_then(|v| v.as_s().ok())
            .cloned()
            .ok_or_else(|| bad(k))
    };
    let number = |k: &str| {
        item.get(k)
            .and_then(|v| v.as_n().ok())
            .and_then(|n| n.parse::<i64>().ok())
            .ok_or_else(|| bad(k))
    };
    let list = |k: &str| -> Result<Vec<String>, StoreError> {
        item.get(k)
            .and_then(|v| v.as_l().ok())
            .ok_or_else(|| bad(k))?
            .iter()
            .map(|v| v.as_s().cloned().map_err(|_| bad(k)))
            .collect()
    };
    Ok(StoredRecord {
        policy_uuid: text(PK)?,
        assessment_id: text(SK)?,
        record_digest: text("recordDigest")?,
        policy_digest: text("policyDigest")?,
        sub: text("sub")?,
        categories: serde_json::from_str(&text("categories")?).map_err(|_| bad("categories"))?,
        config_digest: text("configDigest")?,
        supersedes: item.get("supersedes").and_then(|v| v.as_s().ok()).cloned(),
        key_id: text("keyId")?,
        created_at: number("createdAt")?,
        accepted_at: number("acceptedAt")?,
        coverage: text("coverage")?,
        declined_uncertain: list("declinedUncertain")?,
        creator_policy: item
            .get("creatorPolicy")
            .and_then(|v| v.as_n().ok())
            .and_then(|n| n.parse::<u64>().ok())
            .ok_or_else(|| bad("creatorPolicy"))?,
        state: State::parse(&text("state")?).ok_or_else(|| bad("state"))?,
    })
}

fn condition_failed(reasons: &[aws_sdk_dynamodb::types::CancellationReason], index: usize) -> bool {
    reasons
        .get(index)
        .and_then(|r| r.code())
        .is_some_and(|c| c == "ConditionalCheckFailed")
}

fn conflicted(reasons: &[aws_sdk_dynamodb::types::CancellationReason]) -> bool {
    reasons
        .iter()
        .any(|r| r.code() == Some("TransactionConflict"))
}

impl DynamoAssessmentStore {
    async fn existing(&self, r: &StoredRecord) -> Result<Inserted, StoreError> {
        match self.get(&r.policy_uuid, &r.assessment_id).await? {
            Some(existing) => Ok(Inserted::Existing(Box::new(existing))),
            None => Err(StoreError::Unavailable(
                "conditional write failed but item is missing".into(),
            )),
        }
    }
}

#[async_trait]
impl AssessmentStore for DynamoAssessmentStore {
    async fn get(
        &self,
        policy_uuid: &str,
        assessment_id: &str,
    ) -> Result<Option<StoredRecord>, StoreError> {
        if assessment_id == OWNER_SK {
            return Ok(None);
        }
        let out = self
            .client
            .get_item()
            .table_name(&self.table)
            .key(PK, s(policy_uuid))
            .key(SK, s(assessment_id))
            .consistent_read(true)
            .send()
            .await
            .map_err(|e| unavailable(aws_sdk_dynamodb::error::DisplayErrorContext(e)))?;
        out.item().map(record).transpose()
    }

    async fn owner_of(&self, policy_uuid: &str) -> Result<Option<String>, StoreError> {
        let out = self
            .client
            .get_item()
            .table_name(&self.table)
            .key(PK, s(policy_uuid))
            .key(SK, s(OWNER_SK))
            .consistent_read(true)
            .send()
            .await
            .map_err(|e| unavailable(aws_sdk_dynamodb::error::DisplayErrorContext(e)))?;
        match out.item() {
            None => Ok(None),
            Some(item) => item
                .get("sub")
                .and_then(|v| v.as_s().ok())
                .cloned()
                .map(Some)
                .ok_or_else(|| StoreError::Unavailable("owner item has no sub".into())),
        }
    }

    async fn insert(
        &self,
        r: &StoredRecord,
        owner: OwnerWrite<'_>,
        supersede: Option<Supersede<'_>>,
    ) -> Result<Inserted, StoreError> {
        use aws_sdk_dynamodb::types::{ConditionCheck, Put, TransactWriteItem, Update};
        // 0: the record; 1: the owner item; 2: the superseded record.
        let put = Put::builder()
            .table_name(&self.table)
            .set_item(Some(item(r)?))
            .condition_expression("attribute_not_exists(#pk)")
            .expression_attribute_names("#pk", PK)
            .build()
            .map_err(unavailable)?;
        let owner_op = match owner {
            OwnerWrite::Claim => TransactWriteItem::builder()
                .put(
                    Put::builder()
                        .table_name(&self.table)
                        .item(PK, s(&r.policy_uuid))
                        .item(SK, s(OWNER_SK))
                        .item("sub", s(&r.sub))
                        .condition_expression("attribute_not_exists(#pk)")
                        .expression_attribute_names("#pk", PK)
                        .build()
                        .map_err(unavailable)?,
                )
                .build(),
            OwnerWrite::Expect(sub) => TransactWriteItem::builder()
                .condition_check(
                    ConditionCheck::builder()
                        .table_name(&self.table)
                        .key(PK, s(&r.policy_uuid))
                        .key(SK, s(OWNER_SK))
                        .condition_expression("#sub = :sub")
                        .expression_attribute_names("#sub", "sub")
                        .expression_attribute_values(":sub", s(sub))
                        .build()
                        .map_err(unavailable)?,
                )
                .build(),
        };
        let mut tx = self
            .client
            .transact_write_items()
            .client_request_token(uuid::Uuid::new_v4().to_string())
            .transact_items(TransactWriteItem::builder().put(put).build())
            .transact_items(owner_op);
        if let Some(prior) = supersede {
            let update = Update::builder()
                .table_name(&self.table)
                .key(PK, s(&r.policy_uuid))
                .key(SK, s(prior.assessment_id))
                .update_expression("SET #s = :next")
                .condition_expression("#s = :active AND #sub = :sub")
                .expression_attribute_names("#s", "state")
                .expression_attribute_names("#sub", "sub")
                .expression_attribute_values(":next", s(State::Superseded.as_str()))
                .expression_attribute_values(":active", s(State::Active.as_str()))
                .expression_attribute_values(":sub", s(prior.owner))
                .build()
                .map_err(unavailable)?;
            tx = tx.transact_items(TransactWriteItem::builder().update(update).build());
        }
        match tx.send().await {
            Ok(_) => Ok(Inserted::Created),
            Err(e) => {
                let reasons = e
                    .as_service_error()
                    .and_then(|s| match s {
                        aws_sdk_dynamodb::operation::transact_write_items::TransactWriteItemsError::TransactionCanceledException(c) => {
                            Some(c.cancellation_reasons().to_vec())
                        }
                        _ => None,
                    });
                match reasons {
                    Some(r0) if condition_failed(&r0, 0) => self.existing(r).await,
                    Some(r1) if condition_failed(&r1, 1) => Ok(Inserted::OwnerChanged),
                    Some(r2) if condition_failed(&r2, 2) => Ok(Inserted::PriorChanged),
                    // Another transaction held one of the items: read again.
                    Some(rc) if conflicted(&rc) => Ok(Inserted::PriorChanged),
                    _ => Err(unavailable(aws_sdk_dynamodb::error::DisplayErrorContext(e))),
                }
            }
        }
    }
}

#[cfg(test)]
pub mod memory {
    use super::*;
    use std::sync::Mutex;

    /// In-memory store with the DynamoDB store's semantics, for tests.
    #[derive(Default)]
    pub struct MemoryAssessmentStore {
        pub records: Mutex<HashMap<(String, String), StoredRecord>>,
        /// Owner items: policy uuid -> `sub`. Kept apart from records, as
        /// DynamoDB keeps them under a sort key no record can take.
        pub owners: Mutex<HashMap<String, String>>,
        pub fail: Mutex<bool>,
    }

    impl MemoryAssessmentStore {
        fn check(&self) -> Result<(), StoreError> {
            if *self.fail.lock().unwrap() {
                Err(StoreError::Unavailable("injected".into()))
            } else {
                Ok(())
            }
        }
    }

    #[async_trait]
    impl AssessmentStore for MemoryAssessmentStore {
        async fn get(
            &self,
            policy_uuid: &str,
            assessment_id: &str,
        ) -> Result<Option<StoredRecord>, StoreError> {
            self.check()?;
            Ok(self
                .records
                .lock()
                .unwrap()
                .get(&(policy_uuid.to_string(), assessment_id.to_string()))
                .cloned())
        }

        async fn owner_of(&self, policy_uuid: &str) -> Result<Option<String>, StoreError> {
            self.check()?;
            Ok(self.owners.lock().unwrap().get(policy_uuid).cloned())
        }

        async fn insert(
            &self,
            r: &StoredRecord,
            owner: OwnerWrite<'_>,
            supersede: Option<Supersede<'_>>,
        ) -> Result<Inserted, StoreError> {
            self.check()?;
            // One lock over both maps: the transaction is all or nothing.
            let mut records = self.records.lock().unwrap();
            let mut owners = self.owners.lock().unwrap();
            let key = (r.policy_uuid.clone(), r.assessment_id.clone());
            if let Some(existing) = records.get(&key) {
                return Ok(Inserted::Existing(Box::new(existing.clone())));
            }
            let owner_ok = match owner {
                OwnerWrite::Claim => !owners.contains_key(&r.policy_uuid),
                OwnerWrite::Expect(sub) => {
                    owners.get(&r.policy_uuid).map(String::as_str) == Some(sub)
                }
            };
            if !owner_ok {
                return Ok(Inserted::OwnerChanged);
            }
            if let Some(prior) = supersede {
                let prior_key = (r.policy_uuid.clone(), prior.assessment_id.to_string());
                match records.get_mut(&prior_key) {
                    Some(p) if p.state == State::Active && p.sub == prior.owner => {
                        p.state = State::Superseded
                    }
                    _ => return Ok(Inserted::PriorChanged),
                }
            }
            if owner == OwnerWrite::Claim {
                owners.insert(r.policy_uuid.clone(), r.sub.clone());
            }
            records.insert(key, r.clone());
            Ok(Inserted::Created)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::memory::MemoryAssessmentStore;
    use super::*;

    pub fn prior<'a>(id: &'a str, owner: &'a str) -> Option<Supersede<'a>> {
        Some(Supersede {
            assessment_id: id,
            owner,
        })
    }

    pub fn stored(policy: &str, id: &str, supersedes: Option<&str>) -> StoredRecord {
        StoredRecord {
            policy_uuid: policy.into(),
            assessment_id: id.into(),
            record_digest: format!("digest-{id}"),
            policy_digest: "pd".into(),
            sub: "s".into(),
            categories: serde_json::json!([]),
            config_digest: "cd".into(),
            supersedes: supersedes.map(str::to_string),
            key_id: "k".into(),
            created_at: 1,
            accepted_at: 2,
            coverage: "complete".into(),
            declined_uncertain: vec![],
            creator_policy: 3,
            state: State::Active,
        }
    }

    #[test]
    fn states_only_move_forward() {
        use State::*;
        assert!(Active.can_move_to(Superseded));
        assert!(Active.can_move_to(Retired));
        assert!(Superseded.can_move_to(Retired));
        for (from, to) in [
            (Superseded, Active),
            (Retired, Active),
            (Retired, Superseded),
            (Active, Active),
        ] {
            assert!(!from.can_move_to(to), "{from:?} -> {to:?}");
        }
        for st in [Active, Superseded, Retired] {
            assert_eq!(State::parse(st.as_str()), Some(st));
        }
        assert_eq!(State::parse("deleted"), None);
    }

    #[test]
    fn items_round_trip() {
        let mut r = stored("p", "a", Some("b"));
        r.categories = serde_json::json!([{"basis": "machine", "name": "nudity"}]);
        r.declined_uncertain = vec!["violence".into()];
        r.state = State::Superseded;
        assert_eq!(record(&item(&r).unwrap()).unwrap(), r);
        let plain = stored("p", "a", None);
        let i = item(&plain).unwrap();
        assert!(!i.contains_key("supersedes"));
        assert_eq!(record(&i).unwrap(), plain);
    }

    /// The store contract, run against the memory store here and against
    /// DynamoDB Local in `dynamodb_local`.
    pub async fn store_contract(store: &dyn AssessmentStore) {
        use OwnerWrite::{Claim, Expect};
        let first = stored("p", "a", None);
        assert_eq!(store.owner_of("p").await, Ok(None));
        assert_eq!(
            store.insert(&first, Claim, None).await,
            Ok(Inserted::Created)
        );
        assert_eq!(store.get("p", "a").await, Ok(Some(first.clone())));
        // A replay finds the record, whichever owner write it carries.
        for owner in [Claim, Expect("s")] {
            assert!(matches!(
                store.insert(&first, owner, None).await,
                Ok(Inserted::Existing(_))
            ));
        }
        assert_eq!(store.owner_of("p").await, Ok(Some("s".into())));
        assert_eq!(store.owner_of("q").await, Ok(None));
        // The owner item is never read as a record.
        assert_eq!(store.get("p", OWNER_SK).await, Ok(None));

        // A second claim, or an unexpected owner, writes nothing.
        let mut theirs = stored("p", "x", None);
        theirs.sub = "other".into();
        assert_eq!(
            store.insert(&theirs, Claim, None).await,
            Ok(Inserted::OwnerChanged)
        );
        assert_eq!(
            store.insert(&theirs, Expect("other"), None).await,
            Ok(Inserted::OwnerChanged)
        );
        assert_eq!(store.get("p", "x").await, Ok(None));
        assert_eq!(store.owner_of("p").await, Ok(Some("s".into())));

        // Superseding a missing record writes nothing.
        let next = stored("p", "b", Some("a"));
        assert_eq!(
            store.insert(&next, Expect("s"), prior("zzz", "s")).await,
            Ok(Inserted::PriorChanged)
        );
        assert_eq!(store.get("p", "b").await, Ok(None));
        // Nor does one whose stored sub is not the expected owner.
        assert_eq!(
            store.insert(&next, Expect("s"), prior("a", "other")).await,
            Ok(Inserted::PriorChanged)
        );
        assert_eq!(store.get("p", "b").await, Ok(None));
        assert_eq!(
            store.get("p", "a").await.unwrap().unwrap().state,
            State::Active
        );
        assert_eq!(
            store.insert(&next, Expect("s"), prior("a", "s")).await,
            Ok(Inserted::Created)
        );
        assert_eq!(
            store.get("p", "a").await.unwrap().unwrap().state,
            State::Superseded
        );
        // A superseded record is not superseded again.
        assert_eq!(
            store
                .insert(&stored("p", "c", Some("a")), Expect("s"), prior("a", "s"))
                .await,
            Ok(Inserted::PriorChanged)
        );
        // Another policy's record of the same id is a different record.
        assert_eq!(store.get("q", "a").await, Ok(None));

        // Two accounts filing the first record of one policy at once, each
        // the way the intake does (read the owner, claim or check it, read
        // again when the write reports a change): exactly one wins.
        let mut one = stored("r", "1", None);
        one.sub = "one".into();
        let mut two = stored("r", "2", None);
        two.sub = "two".into();
        let (x, y) = tokio::join!(file(store, &one), file(store, &two));
        let mut outcomes = [x, y];
        outcomes.sort();
        assert_eq!(outcomes, [Filed::Won, Filed::Refused]);
        let winner = store.owner_of("r").await.unwrap().unwrap();
        let present = [
            store.get("r", "1").await.unwrap().map(|r| r.sub),
            store.get("r", "2").await.unwrap().map(|r| r.sub),
        ];
        assert_eq!(present.iter().flatten().collect::<Vec<_>>(), vec![&winner]);
        // The same account's concurrent filings both land.
        let (t1, t2) = (stored("t", "1", None), stored("t", "2", None));
        let (x, y) = tokio::join!(file(store, &t1), file(store, &t2));
        assert_eq!((x, y), (Filed::Won, Filed::Won));
    }

    #[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
    enum Filed {
        Won,
        Refused,
    }

    /// The intake's owner handling, without the HTTP around it.
    async fn file(store: &dyn AssessmentStore, r: &StoredRecord) -> Filed {
        for _ in 0..10 {
            let owner = store.owner_of(&r.policy_uuid).await.unwrap();
            let write = match &owner {
                Some(o) if *o != r.sub => return Filed::Refused,
                Some(o) => OwnerWrite::Expect(o),
                None => OwnerWrite::Claim,
            };
            match store.insert(r, write, None).await.unwrap() {
                Inserted::Created => return Filed::Won,
                Inserted::OwnerChanged | Inserted::PriorChanged => continue,
                Inserted::Existing(_) => panic!("unexpected existing record"),
            }
        }
        panic!("owner kept changing")
    }

    #[tokio::test]
    async fn memory_store_meets_the_store_contract() {
        let store = MemoryAssessmentStore::default();
        store_contract(&store).await;
        // Owner items are kept apart from records.
        assert!(
            store
                .records
                .lock()
                .unwrap()
                .keys()
                .all(|(_, id)| id != OWNER_SK)
        );
    }
}

#[cfg(test)]
mod dynamodb_local {
    use super::*;
    use aws_sdk_dynamodb::types::{
        AttributeDefinition, BillingMode, KeySchemaElement, KeyType, ScalarAttributeType,
    };

    /// `DYNAMODB_ENDPOINT=http://127.0.0.1:8000 cargo test --bin arks
    /// dynamodb_local_assessment -- --ignored`
    #[tokio::test]
    #[ignore]
    async fn dynamodb_local_assessment_round_trip() {
        let endpoint = std::env::var("DYNAMODB_ENDPOINT").expect("DYNAMODB_ENDPOINT");
        let shared = aws_config::load_from_env().await;
        let conf = aws_sdk_dynamodb::config::Builder::from(&shared)
            .endpoint_url(endpoint)
            .build();
        let client = aws_sdk_dynamodb::Client::from_conf(conf);
        let table = format!("test-assessment-{}", uuid::Uuid::new_v4());
        let attr = |n: &str| {
            AttributeDefinition::builder()
                .attribute_name(n)
                .attribute_type(ScalarAttributeType::S)
                .build()
                .unwrap()
        };
        let key = |n: &str, t: KeyType| {
            KeySchemaElement::builder()
                .attribute_name(n)
                .key_type(t)
                .build()
                .unwrap()
        };
        client
            .create_table()
            .table_name(&table)
            .attribute_definitions(attr(PK))
            .attribute_definitions(attr(SK))
            .key_schema(key(PK, KeyType::Hash))
            .key_schema(key(SK, KeyType::Range))
            .billing_mode(BillingMode::PayPerRequest)
            .send()
            .await
            .unwrap();
        let store = DynamoAssessmentStore::new(client.clone(), table.clone());
        super::tests::store_contract(&store).await;
        // A record with categories round-trips.
        let mut rich = super::tests::stored("s", "a", None);
        rich.categories = serde_json::json!([{"basis": "machine", "name": "nudity"}]);
        assert_eq!(
            store.insert(&rich, OwnerWrite::Claim, None).await,
            Ok(Inserted::Created)
        );
        assert_eq!(store.get("s", "a").await.unwrap(), Some(rich));
        // The owner item sits beside the records under its reserved key,
        // holding only the keys and `sub`.
        let owner = client
            .get_item()
            .table_name(&table)
            .key(PK, s("p"))
            .key(SK, s(OWNER_SK))
            .send()
            .await
            .unwrap();
        let owner = owner.item().unwrap();
        assert_eq!(owner.len(), 3);
        assert_eq!(owner.get("sub").and_then(|v| v.as_s().ok()).unwrap(), "s");
        client
            .delete_table()
            .table_name(&table)
            .send()
            .await
            .unwrap();
    }
}
