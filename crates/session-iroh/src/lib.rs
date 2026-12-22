//! Each Arkavo service's own Iroh node for TDF session objects.
//!
//! A session object is sealed by identity for one audience (opentdf's
//! `session_kas`, arkavo-org/opentdf-rs#148). It holds the session row only,
//! no account facts, and carries the issuer's ML-DSA-87 signed TTL. The node
//! never opens it: it reads only the signed TTL. Identity pushes it to the audience service's node;
//! the node keeps it for exactly that TTL and no longer.
//!
//! - [`SessionObjects`] is the node's store: the current object of each
//!   session, in memory, addressed by its BLAKE3 hash. It serves an object
//!   only while its signed TTL runs, and drops it once the TTL has run out
//!   ([`SessionObjects::sweep`], run every interval by
//!   [`SessionObjects::spawn_sweeper`], and on every write).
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

pub use protocol::{ALPN, MAX_OBJECT_BYTES, PushError, PushProtocol, PushReply, push};

use bytes::Bytes;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

/// A session object's BLAKE3 hash: its address, the same hash Iroh's blobs
/// use.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Hash([u8; 32]);

impl Hash {
    /// The hash of `bytes`.
    pub fn new(bytes: &[u8]) -> Self {
        Self(*blake3::hash(bytes).as_bytes())
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Lowercase hex.
    pub fn to_hex(&self) -> String {
        blake3::Hash::from_bytes(self.0).to_hex().to_string()
    }
}

impl std::str::FromStr for Hash {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        blake3::Hash::from_hex(s)
            .map(|h| Self(*h.as_bytes()))
            .map_err(|e| e.to_string())
    }
}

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
    /// The object; none for a signed end, which only has to be remembered.
    object: Option<Bytes>,
}

/// A service node's session objects.
pub struct SessionObjects {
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
    /// A node's store, in memory.
    ///
    /// Session objects live at most a day and are pushed again on every
    /// renewal, so memory is the store: a restarted node is refilled by the
    /// next pushes, and a session whose object is missing renews.
    pub fn in_memory(verifier: Arc<dyn SessionObjectVerifier>, clock: Clock) -> Arc<Self> {
        Arc::new(Self {
            index: Mutex::default(),
            verifier,
            clock,
        })
    }

    /// Drop every entry whose signed TTL has run out. Returns how many.
    pub fn sweep(&self) -> usize {
        let now = (self.clock)();
        let mut index = lock(&self.index);
        let before = index.len();
        index.retain(|_, e| e.expires_at > now);
        before - index.len()
    }

    /// Sweep every `interval` until the store is dropped. Needs a Tokio
    /// runtime.
    pub fn spawn_sweeper(self: &Arc<Self>, interval: Duration) -> tokio::task::JoinHandle<()> {
        let weak: Weak<Self> = Arc::downgrade(self);
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(interval);
            loop {
                tick.tick().await;
                match weak.upgrade() {
                    Some(this) => {
                        this.sweep();
                    }
                    None => return,
                }
            }
        })
    }

    /// How many sessions the node holds an entry for.
    pub fn len(&self) -> usize {
        lock(&self.index).len()
    }

    /// Whether it holds none.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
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
        self.sweep();
        self.admit(&lifetime, hash, now, object)?;
        Ok(hash)
    }

    /// Check `lifetime` against the index and record it.
    fn admit(
        &self,
        lifetime: &Lifetime,
        hash: Hash,
        now: i64,
        object: Bytes,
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
            if lifetime.generation == held.generation && held.hash == hash {
                return Ok(());
            }
            if lifetime.generation == held.generation && !lifetime.ended {
                return Err(Refused::Conflict);
            }
        }
        index.insert(
            lifetime.sid.clone(),
            Entry {
                generation: lifetime.generation,
                hash,
                expires_at: lifetime.expires_at,
                ended: lifetime.ended,
                object: (!lifetime.ended).then_some(object),
            },
        );
        Ok(())
    }

    /// The current object of `sid` at `generation`, while its TTL runs.
    pub fn get(&self, sid: &str, generation: u64) -> Lookup {
        let now = (self.clock)();
        let index = lock(&self.index);
        let Some(entry) = index.get(sid).filter(|e| e.expires_at > now) else {
            return Lookup::Missing;
        };
        if entry.ended {
            return Lookup::Ended;
        }
        if entry.generation != generation {
            return Lookup::OtherGeneration {
                held: entry.generation,
            };
        }
        match &entry.object {
            Some(object) => Lookup::Found {
                hash: entry.hash,
                object: object.clone(),
            },
            None => Lookup::Missing,
        }
    }

    /// The object with `hash`, while it is the current, live object of its
    /// session.
    pub fn get_by_hash(&self, hash: Hash) -> Option<Bytes> {
        let now = (self.clock)();
        let index = lock(&self.index);
        index
            .values()
            .find(|e| e.hash == hash && !e.ended && e.expires_at > now)
            .and_then(|e| e.object.clone())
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
            n.get("s", 1),
            Lookup::Found {
                hash,
                object: o.clone()
            }
        );
        assert_eq!(n.get_by_hash(hash), Some(o));
        assert_eq!(n.len(), 1);

        now.store(NOW + 60, Ordering::SeqCst);
        assert_eq!(n.get("s", 1), Lookup::Missing);
        assert_eq!(n.get_by_hash(hash), None);
        // The next sweep drops it.
        assert_eq!(n.sweep(), 1);
        assert!(n.is_empty());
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
        assert_eq!(n.get("s", 1), Lookup::OtherGeneration { held: 2 });
        assert!(matches!(n.get("s", 2), Lookup::Found { hash, .. } if hash == newer));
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
        assert_eq!(n.get("s", 2), Lookup::Ended);
        assert_eq!(n.get_by_hash(live), None);
        assert_eq!(n.get_by_hash(ended), None);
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
        assert_eq!(n.get("s", 3), Lookup::Missing);
        assert_eq!(n.sweep(), 1);
    }

    #[tokio::test]
    async fn an_end_may_replace_the_current_generation() {
        let (n, _) = node();
        n.publish(object("s", 2, NOW + 60, "")).await.unwrap();
        // Sign-out at the same generation.
        n.publish(end("s", 2, NOW + 600)).await.unwrap();
        assert_eq!(n.get("s", 2), Lookup::Ended);
    }

    #[tokio::test]
    async fn the_sweeper_drops_an_expired_object() {
        let (n, now) = node();
        n.publish(object("s", 1, NOW + 60, "")).await.unwrap();
        let sweeper = n.spawn_sweeper(Duration::from_millis(10));
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(n.len(), 1, "kept while live");
        now.store(NOW + 60, Ordering::SeqCst);
        let mut gone = false;
        for _ in 0..50 {
            tokio::time::sleep(Duration::from_millis(10)).await;
            if n.is_empty() {
                gone = true;
                break;
            }
        }
        assert!(gone, "dropped once its TTL ran out");
        sweeper.abort();
    }

    #[tokio::test]
    async fn sessions_are_independent() {
        let (n, _) = node();
        n.publish(end("a", 1, NOW + 60)).await.unwrap();
        let b = n.publish(object("b", 1, NOW + 60, "")).await.unwrap();
        assert!(matches!(n.get("b", 1), Lookup::Found { hash, .. } if hash == b));
    }
}
