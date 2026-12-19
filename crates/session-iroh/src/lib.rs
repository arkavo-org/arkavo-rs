//! Each Arkavo service's own Iroh node for TDF session objects.
//!
//! A session object is sealed by identity for one audience (opentdf's
//! `session_kas`, arkavo-org/opentdf-rs#148) and carries the issuer's
//! ML-DSA-87 signed TTL. Identity pushes it to the audience service's node;
//! the node keeps it for exactly that TTL and no longer.
//!
//! - [`SessionObjects`] is the node's store: an iroh-blobs store plus an
//!   index of the current generation of each session. It keeps a blob only
//!   while its signed TTL runs ([`SessionObjects::gc_config`] protects the
//!   live ones; the store's collector deletes the rest), and serves it only
//!   until then, whatever the collector has done yet.
//! - [`PushProtocol`] takes pushes over Iroh from the endpoints a service
//!   allows (identity's), on [`ALPN`]. [`push`] is identity's side.
//! - [`pq::provider`] is the QUIC crypto provider for these endpoints:
//!   ML-KEM-1024 key exchange only.
//!
//! # Replay rules
//!
//! The signature (checked by the [`SessionObjectVerifier`] the service
//! supplies) means a push can only carry what identity sealed. The index
//! then refuses what would replay it:
//!
//! - an object whose TTL has run out;
//! - an older generation than the one held for its session (rollback);
//! - a different object under the generation held (equivocation);
//! - anything for a session whose signed end is held, until that end's TTL
//!   has run out, so a captured push can't bring a signed-out session back.
//!
//! An ended session's entry outlives its blob's use only to remember the end.

pub mod pq;
mod protocol;

pub use iroh_blobs::Hash;
pub use protocol::{ALPN, MAX_OBJECT_BYTES, PushError, PushProtocol, PushReply, push};

use bytes::Bytes;
use iroh_blobs::api::Store;
use iroh_blobs::store::mem::{MemStore, Options};
use iroh_blobs::store::{GcConfig, ProtectOutcome};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// What the issuer signed about one session object, as a verifier read it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lifetime {
    /// The session.
    pub sid: String,
    /// Its generation (+1 on every renewal).
    pub generation: u64,
    /// The end of the signed TTL (`iat + ttl`, Unix seconds).
    pub expires_at: i64,
    /// Whether this object is the signed end of the session.
    pub ended: bool,
}

/// Checks a session object's signed TTL. The service implements it with
/// opentdf's `session_kas::session_ttl` and identity's pinned ML-DSA-87 key:
///
/// ```ignore
/// impl SessionObjectVerifier for IdentityKey {
///     fn verify(&self, object: &[u8]) -> Result<Lifetime, String> {
///         let t = opentdf::session_kas::session_ttl(object, &self.0)
///             .map_err(|e| e.to_string())?;
///         Ok(Lifetime {
///             expires_at: t.expires_at(),
///             sid: t.sid,
///             generation: t.generation,
///             ended: t.ended,
///         })
///     }
/// }
/// ```
pub trait SessionObjectVerifier: Send + Sync + 'static {
    /// The verified lifetime, or why the object is refused.
    fn verify(&self, object: &[u8]) -> Result<Lifetime, String>;
}

/// The clock: Unix seconds.
pub type Clock = Arc<dyn Fn() -> i64 + Send + Sync>;

/// The system clock.
pub fn system_clock() -> Clock {
    Arc::new(|| {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
            .unwrap_or(0)
    })
}

/// Why a push was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Refused {
    #[error("larger than {MAX_OBJECT_BYTES} bytes")]
    TooLarge,
    #[error("signature or TTL does not verify: {0}")]
    Unverified(String),
    #[error("the signed TTL has run out")]
    Expired,
    #[error("an older generation than the one held")]
    Stale,
    #[error("another object under the generation held")]
    Conflict,
    #[error("the session has ended")]
    Ended,
    #[error("store: {0}")]
    Store(String),
}

impl Refused {
    /// The short code a push reply carries.
    pub fn code(&self) -> &'static str {
        match self {
            Self::TooLarge => "too_large",
            Self::Unverified(_) => "unverified",
            Self::Expired => "expired",
            Self::Stale => "stale",
            Self::Conflict => "conflict",
            Self::Ended => "ended",
            Self::Store(_) => "store",
        }
    }
}

/// A lookup's answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Lookup {
    /// The current object of that generation.
    Found { hash: Hash, object: Bytes },
    /// The session has a signed end.
    Ended,
    /// The node holds another generation of the session.
    OtherGeneration { held: u64 },
    /// Nothing live for this session.
    Missing,
}

#[derive(Debug, Clone)]
struct Entry {
    generation: u64,
    hash: Hash,
    expires_at: i64,
    ended: bool,
}

/// A service node's session objects.
pub struct SessionObjects {
    store: Store,
    index: Mutex<HashMap<String, Entry>>,
    verifier: Arc<dyn SessionObjectVerifier>,
    clock: Clock,
}

impl std::fmt::Debug for SessionObjects {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionObjects").finish_non_exhaustive()
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl SessionObjects {
    /// A node with an in-memory store, whose collector runs every
    /// `gc_interval` and deletes every blob whose signed TTL has run out.
    ///
    /// Session objects live at most a day and are pushed again on every
    /// renewal, so memory is the store: a restarted node is refilled by the
    /// next pushes, and a session whose object is missing renews.
    pub fn in_memory(
        verifier: Arc<dyn SessionObjectVerifier>,
        clock: Clock,
        gc_interval: Duration,
    ) -> Arc<Self> {
        Arc::new_cyclic(|weak: &std::sync::Weak<Self>| {
            let weak = weak.clone();
            let add_protected: iroh_blobs::store::ProtectCb =
                Arc::new(move |live: &mut HashSet<Hash>| {
                    let this = weak.upgrade();
                    Box::pin(async move {
                        match this {
                            Some(this) => {
                                live.extend(this.live_hashes());
                                ProtectOutcome::Continue
                            }
                            // The node is gone: delete nothing.
                            None => ProtectOutcome::Abort,
                        }
                    })
                });
            let store = MemStore::new_with_opts(Options {
                gc_config: Some(GcConfig {
                    interval: gc_interval,
                    add_protected: Some(add_protected),
                }),
            });
            Self {
                store: store.into(),
                index: Mutex::default(),
                verifier,
                clock,
            }
        })
    }

    /// The blobs store, for an iroh-blobs protocol handler if the service
    /// serves these objects to other nodes.
    pub fn store(&self) -> &Store {
        &self.store
    }

    /// The hashes to keep: every entry whose TTL has not run out. Drops the
    /// entries whose TTL has.
    fn live_hashes(&self) -> Vec<Hash> {
        let now = (self.clock)();
        let mut index = lock(&self.index);
        index.retain(|_, e| e.expires_at > now);
        index.values().map(|e| e.hash).collect()
    }

    /// Verify and store one sealed session object.
    pub async fn publish(&self, object: Bytes) -> Result<Hash, Refused> {
        if object.len() > MAX_OBJECT_BYTES {
            return Err(Refused::TooLarge);
        }
        let lifetime = self.verifier.verify(&object).map_err(Refused::Unverified)?;
        let now = (self.clock)();
        if lifetime.expires_at <= now {
            return Err(Refused::Expired);
        }
        let hash = Hash::new(&object);
        // Decide before writing, so a refused push stores nothing.
        self.admit(&lifetime, hash, now, false)?;
        // A temporary tag protects the blob until it is in the index; from
        // then on the collector's callback does.
        let tag = self
            .store
            .add_bytes(object)
            .temp_tag()
            .await
            .map_err(|e| Refused::Store(e.to_string()))?;
        debug_assert_eq!(tag.hash(), hash);
        self.admit(&lifetime, hash, (self.clock)(), true)?;
        drop(tag);
        Ok(hash)
    }

    /// Check `lifetime` against the index, and with `commit` record it.
    fn admit(
        &self,
        lifetime: &Lifetime,
        hash: Hash,
        now: i64,
        commit: bool,
    ) -> Result<(), Refused> {
        let mut index = lock(&self.index);
        if let Some(held) = index.get(&lifetime.sid).filter(|e| e.expires_at > now) {
            if held.ended {
                // Its own end, pushed again, is accepted; nothing else is.
                if held.hash == hash {
                    return Ok(());
                }
                return Err(Refused::Ended);
            }
            if lifetime.generation < held.generation {
                return Err(Refused::Stale);
            }
            if lifetime.generation == held.generation && held.hash != hash && !lifetime.ended {
                return Err(Refused::Conflict);
            }
            if lifetime.generation == held.generation && held.hash == hash {
                return Ok(());
            }
        }
        if commit {
            index.insert(
                lifetime.sid.clone(),
                Entry {
                    generation: lifetime.generation,
                    hash,
                    expires_at: lifetime.expires_at,
                    ended: lifetime.ended,
                },
            );
        }
        Ok(())
    }

    /// The current object of `sid` at `generation`, while its TTL runs.
    pub async fn get(&self, sid: &str, generation: u64) -> Result<Lookup, Refused> {
        let now = (self.clock)();
        let entry = {
            let index = lock(&self.index);
            index.get(sid).filter(|e| e.expires_at > now).cloned()
        };
        let Some(entry) = entry else {
            return Ok(Lookup::Missing);
        };
        if entry.ended {
            return Ok(Lookup::Ended);
        }
        if entry.generation != generation {
            return Ok(Lookup::OtherGeneration {
                held: entry.generation,
            });
        }
        let object = self
            .store
            .get_bytes(entry.hash)
            .await
            .map_err(|e| Refused::Store(e.to_string()))?;
        Ok(Lookup::Found {
            hash: entry.hash,
            object,
        })
    }

    /// The object with `hash`, while it is the current, live object of its
    /// session.
    pub async fn get_by_hash(&self, hash: Hash) -> Result<Option<Bytes>, Refused> {
        let now = (self.clock)();
        let live = {
            let index = lock(&self.index);
            index
                .values()
                .any(|e| e.hash == hash && !e.ended && e.expires_at > now)
        };
        if !live {
            return Ok(None);
        }
        self.store
            .get_bytes(hash)
            .await
            .map(Some)
            .map_err(|e| Refused::Store(e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicI64, Ordering};

    /// Objects in tests are JSON lifetimes standing in for signed TDFs.
    struct JsonVerifier;

    impl SessionObjectVerifier for JsonVerifier {
        fn verify(&self, object: &[u8]) -> Result<Lifetime, String> {
            let v: serde_json::Value = serde_json::from_slice(object).map_err(|e| e.to_string())?;
            if v["sig"] != "ok" {
                return Err("bad signature".into());
            }
            Ok(Lifetime {
                sid: v["sid"].as_str().unwrap().into(),
                generation: v["gen"].as_u64().unwrap(),
                expires_at: v["exp"].as_i64().unwrap(),
                ended: v["ended"].as_bool().unwrap_or(false),
            })
        }
    }

    const NOW: i64 = 1_800_000_000;

    fn node() -> (Arc<SessionObjects>, Arc<AtomicI64>) {
        let now = Arc::new(AtomicI64::new(NOW));
        let clock_now = now.clone();
        let objects = SessionObjects::in_memory(
            Arc::new(JsonVerifier),
            Arc::new(move || clock_now.load(Ordering::SeqCst)),
            Duration::from_secs(3600),
        );
        (objects, now)
    }

    fn object(sid: &str, generation: u64, exp: i64, extra: &str) -> Bytes {
        Bytes::from(format!(
            r#"{{"sig":"ok","sid":"{sid}","gen":{generation},"exp":{exp},"x":"{extra}"}}"#
        ))
    }

    fn end(sid: &str, generation: u64, exp: i64) -> Bytes {
        Bytes::from(format!(
            r#"{{"sig":"ok","sid":"{sid}","gen":{generation},"exp":{exp},"ended":true}}"#
        ))
    }

    #[tokio::test]
    async fn keeps_an_object_for_its_signed_ttl_only() {
        let (n, now) = node();
        let o = object("s", 1, NOW + 60, "");
        let hash = n.publish(o.clone()).await.unwrap();
        assert_eq!(
            n.get("s", 1).await.unwrap(),
            Lookup::Found {
                hash,
                object: o.clone()
            }
        );
        assert_eq!(n.get_by_hash(hash).await.unwrap(), Some(o));
        assert_eq!(n.live_hashes(), vec![hash]);

        now.store(NOW + 60, Ordering::SeqCst);
        assert_eq!(n.get("s", 1).await.unwrap(), Lookup::Missing);
        assert_eq!(n.get_by_hash(hash).await.unwrap(), None);
        // The collector's next run keeps nothing.
        assert!(n.live_hashes().is_empty());
    }

    #[tokio::test]
    async fn refuses_unsigned_oversize_and_expired_objects() {
        let (n, _) = node();
        let unsigned = Bytes::from(r#"{"sig":"no","sid":"s","gen":1,"exp":1900000000}"#);
        assert!(matches!(
            n.publish(unsigned).await,
            Err(Refused::Unverified(_))
        ));
        let big = Bytes::from(vec![b' '; MAX_OBJECT_BYTES + 1]);
        assert_eq!(n.publish(big).await, Err(Refused::TooLarge));
        assert_eq!(
            n.publish(object("s", 1, NOW, "")).await,
            Err(Refused::Expired)
        );
    }

    #[tokio::test]
    async fn a_renewal_replaces_and_an_older_generation_is_refused() {
        let (n, _) = node();
        n.publish(object("s", 1, NOW + 60, "")).await.unwrap();
        let newer = n.publish(object("s", 2, NOW + 60, "")).await.unwrap();
        assert_eq!(
            n.get("s", 1).await.unwrap(),
            Lookup::OtherGeneration { held: 2 }
        );
        assert!(
            matches!(n.get("s", 2).await.unwrap(), Lookup::Found { hash, .. } if hash == newer)
        );
        // The older object, pushed again (a replay), is refused.
        assert_eq!(
            n.publish(object("s", 1, NOW + 60, "")).await,
            Err(Refused::Stale)
        );
    }

    #[tokio::test]
    async fn one_generation_holds_one_object() {
        let (n, _) = node();
        let first = n.publish(object("s", 1, NOW + 60, "a")).await.unwrap();
        // The same object again is idempotent.
        assert_eq!(n.publish(object("s", 1, NOW + 60, "a")).await, Ok(first));
        assert_eq!(
            n.publish(object("s", 1, NOW + 60, "b")).await,
            Err(Refused::Conflict)
        );
    }

    #[tokio::test]
    async fn a_signed_end_holds_until_its_ttl() {
        let (n, now) = node();
        let live = n.publish(object("s", 2, NOW + 60, "")).await.unwrap();
        let ended = n.publish(end("s", 3, NOW + 600)).await.unwrap();
        assert_eq!(n.get("s", 2).await.unwrap(), Lookup::Ended);
        assert_eq!(n.get_by_hash(live).await.unwrap(), None);
        assert_eq!(n.get_by_hash(ended).await.unwrap(), None);
        // A replayed live object, older or newer, can't reopen it.
        assert_eq!(
            n.publish(object("s", 2, NOW + 60, "")).await,
            Err(Refused::Ended)
        );
        assert_eq!(
            n.publish(object("s", 4, NOW + 60, "")).await,
            Err(Refused::Ended)
        );
        // Its own end again is fine.
        assert_eq!(n.publish(end("s", 3, NOW + 600)).await, Ok(ended));

        // Once the end's TTL has run out, the session id is free.
        now.store(NOW + 600, Ordering::SeqCst);
        assert_eq!(n.get("s", 3).await.unwrap(), Lookup::Missing);
        assert!(n.live_hashes().is_empty());
    }

    #[tokio::test]
    async fn an_end_may_replace_the_current_generation() {
        let (n, _) = node();
        n.publish(object("s", 2, NOW + 60, "")).await.unwrap();
        // Sign-out at the same generation.
        n.publish(end("s", 2, NOW + 600)).await.unwrap();
        assert_eq!(n.get("s", 2).await.unwrap(), Lookup::Ended);
    }

    #[tokio::test]
    async fn the_collector_deletes_an_expired_blob() {
        let now = Arc::new(AtomicI64::new(NOW));
        let clock_now = now.clone();
        let n = SessionObjects::in_memory(
            Arc::new(JsonVerifier),
            Arc::new(move || clock_now.load(Ordering::SeqCst)),
            Duration::from_millis(20),
        );
        let hash = n.publish(object("s", 1, NOW + 60, "")).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(n.store().has(hash).await.unwrap(), "kept while live");
        now.store(NOW + 60, Ordering::SeqCst);
        let mut gone = false;
        for _ in 0..50 {
            tokio::time::sleep(Duration::from_millis(20)).await;
            if !n.store().has(hash).await.unwrap() {
                gone = true;
                break;
            }
        }
        assert!(gone, "deleted once its TTL ran out");
    }

    #[tokio::test]
    async fn sessions_are_independent() {
        let (n, _) = node();
        n.publish(end("a", 1, NOW + 60)).await.unwrap();
        let b = n.publish(object("b", 1, NOW + 60, "")).await.unwrap();
        assert!(matches!(n.get("b", 1).await.unwrap(), Lookup::Found { hash, .. } if hash == b));
    }
}
