//! A saved copy of the active takedown list, so arks can start when the
//! takedown table cannot be read at startup (`TAKEDOWN_SAVED_LIST_PATH`).
//!
//! After every successful read of the table the active list is written here
//! atomically (temporary file, fsync, rename). At startup, if the first read
//! fails, arks starts from this copy only when it is intact and younger than
//! `TAKEDOWN_SAVED_LIST_MAX_AGE_SECS`; otherwise it refuses to start, as it
//! does with no saved copy configured.
//!
//! The file holds policy uuids, scopes and policy bindings only, no reasons or report ids:
//!
//! ```text
//! arks-takedowns 1 sha256=<hex of the body>\n
//! {"readAt":<unix seconds>,"takedowns":[{"policyUuid":"…","scope":"all"},
//!  {"policyUuid":"…","scope":"recording","policyBindings":["<base64>"]}]}
//! ```

use super::takedown::{Coverage, strict_uuid};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const MAGIC: &str = "arks-takedowns 1 sha256=";
/// Far above any real list (the reader route refuses over 20,000 items).
const MAX_FILE_BYTES: u64 = 16 * 1024 * 1024;
/// A read time this far ahead of the clock is a corrupt or foreign file.
const CLOCK_SKEW: Duration = Duration::from_secs(300);

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Body {
    read_at: u64,
    takedowns: Vec<Entry>,
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Entry {
    policy_uuid: String,
    scope: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    policy_bindings: Vec<String>,
}

/// A copy loaded at startup.
#[derive(Debug, PartialEq, Eq)]
pub struct Loaded {
    /// As the in-memory list keeps them.
    pub entries: Vec<(String, Coverage)>,
    /// How long before startup the table was last read.
    pub age: Duration,
}

#[derive(Debug)]
pub struct SavedList {
    path: PathBuf,
    max_age: Duration,
}

impl SavedList {
    pub fn new(path: PathBuf, max_age: Duration) -> Self {
        Self { path, max_age }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Write the list read at `read_at`, replacing the old copy in one rename.
    pub fn save(&self, entries: &[(String, Coverage)], read_at: SystemTime) -> Result<(), String> {
        let bytes = encode(entries, read_at)?;
        let dir = self
            .path
            .parent()
            .filter(|d| !d.as_os_str().is_empty())
            .ok_or("saved takedown list path has no directory")?;
        let name = self
            .path
            .file_name()
            .ok_or("saved takedown list path has no file name")?
            .to_string_lossy();
        let tmp = dir.join(format!(".{name}.tmp-{}", std::process::id()));
        let result = (|| -> std::io::Result<()> {
            let mut f = open_private(&tmp)?;
            f.write_all(&bytes)?;
            f.sync_all()?;
            drop(f);
            std::fs::rename(&tmp, &self.path)?;
            // The rename is durable once the directory is.
            std::fs::File::open(dir)?.sync_all()
        })();
        if result.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        result.map_err(|e| format!("saving {}: {e}", self.path.display()))
    }

    /// The copy, if it is intact and no older than the age limit at `now`.
    pub fn load(&self, now: SystemTime) -> Result<Loaded, String> {
        let meta = std::fs::metadata(&self.path)
            .map_err(|e| format!("reading {}: {e}", self.path.display()))?;
        if meta.len() > MAX_FILE_BYTES {
            return Err(format!(
                "{} is larger than {MAX_FILE_BYTES} bytes",
                self.path.display()
            ));
        }
        let bytes = std::fs::read(&self.path)
            .map_err(|e| format!("reading {}: {e}", self.path.display()))?;
        decode(&bytes, now, self.max_age)
    }
}

#[cfg(unix)]
fn open_private(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

#[cfg(not(unix))]
fn open_private(path: &Path) -> std::io::Result<std::fs::File> {
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
}

fn unix_secs(t: SystemTime) -> Result<u64, String> {
    t.duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| "clock is before 1970".to_string())
}

fn encode(entries: &[(String, Coverage)], read_at: SystemTime) -> Result<Vec<u8>, String> {
    let mut takedowns: Vec<Entry> = entries
        .iter()
        .map(|(u, s)| Entry {
            policy_uuid: u.clone(),
            scope: s.scope.clone(),
            policy_bindings: s.bindings.iter().map(|b| STANDARD.encode(b)).collect(),
        })
        .collect();
    takedowns.sort_by(|a, b| a.policy_uuid.cmp(&b.policy_uuid));
    let body = serde_json::to_vec(&Body {
        read_at: unix_secs(read_at)?,
        takedowns,
    })
    .map_err(|e| e.to_string())?;
    let mut out = format!("{MAGIC}{}\n", hex::encode(Sha256::digest(&body))).into_bytes();
    out.extend_from_slice(&body);
    Ok(out)
}

fn decode(bytes: &[u8], now: SystemTime, max_age: Duration) -> Result<Loaded, String> {
    let newline = bytes
        .iter()
        .position(|b| *b == b'\n')
        .ok_or("saved takedown list has no header")?;
    let header = std::str::from_utf8(&bytes[..newline]).map_err(|_| "header is not UTF-8")?;
    let want = header
        .strip_prefix(MAGIC)
        .ok_or("saved takedown list has an unknown header")?;
    let body = &bytes[newline + 1..];
    if hex::encode(Sha256::digest(body)) != want {
        return Err("saved takedown list failed its integrity check".into());
    }
    let body: Body =
        serde_json::from_slice(body).map_err(|e| format!("saved takedown list: {e}"))?;
    let now_secs = unix_secs(now)?;
    if body.read_at > now_secs + CLOCK_SKEW.as_secs() {
        return Err("saved takedown list was read in the future".into());
    }
    let age = Duration::from_secs(now_secs.saturating_sub(body.read_at));
    if age > max_age {
        return Err(format!(
            "saved takedown list is {}s old, over the {}s limit",
            age.as_secs(),
            max_age.as_secs()
        ));
    }
    let mut entries = Vec::with_capacity(body.takedowns.len());
    for t in body.takedowns {
        if strict_uuid(&t.policy_uuid).as_deref() != Some(t.policy_uuid.as_str()) {
            return Err("saved takedown list holds a malformed policy uuid".into());
        }
        if t.scope.is_empty() || !t.scope.bytes().all(|b| b.is_ascii_lowercase()) {
            return Err("saved takedown list holds a malformed scope".into());
        }
        let coverage = Coverage::new(&t.scope, &t.policy_bindings);
        entries.push((t.policy_uuid, coverage));
    }
    Ok(Loaded { entries, age })
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d";
    const B: &str = "11111111-2222-4333-8444-555555555555";

    fn at(secs: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(secs)
    }

    fn entries() -> Vec<(String, Coverage)> {
        vec![(B.into(), "all".into()), (A.into(), "all".into())]
    }

    /// A fresh directory under the system temp dir, removed on drop.
    struct TempDir(PathBuf);
    impl TempDir {
        fn path(&self) -> &Path {
            &self.0
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    fn tempdir() -> TempDir {
        use std::sync::atomic::{AtomicU64, Ordering};
        static N: AtomicU64 = AtomicU64::new(0);
        let p = std::env::temp_dir().join(format!(
            "arks-takedown-saved-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        std::fs::create_dir_all(&p).unwrap();
        TempDir(p)
    }

    fn saved(dir: &TempDir, max_age: u64) -> SavedList {
        SavedList::new(
            dir.path().join("takedowns.saved"),
            Duration::from_secs(max_age),
        )
    }

    #[test]
    fn a_recording_scope_survives_the_round_trip() {
        let binding = STANDARD.encode([7u8; 32]);
        let saved = vec![(A.to_string(), Coverage::new("recording", [&binding]))];
        let bytes = encode(&saved, at(100)).unwrap();
        let loaded = decode(&bytes, at(110), Duration::from_secs(60)).unwrap();
        assert_eq!(loaded.entries, saved);
        assert_eq!(loaded.entries[0].1.bindings, vec![[7u8; 32]]);
    }

    #[test]
    fn a_saved_list_loads_back_sorted_with_its_age() {
        let dir = tempdir();
        let s = saved(&dir, 86_400);
        s.save(&entries(), at(1_000_000)).unwrap();
        let loaded = s.load(at(1_000_600)).unwrap();
        assert_eq!(
            loaded.entries,
            vec![(A.to_string(), "all".into()), (B.to_string(), "all".into())]
        );
        assert_eq!(loaded.age, Duration::from_secs(600));
    }

    #[test]
    fn an_empty_list_is_a_valid_copy() {
        let dir = tempdir();
        let s = saved(&dir, 60);
        s.save(&[], at(100)).unwrap();
        assert!(s.load(at(110)).unwrap().entries.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn the_copy_is_private_and_no_temporary_file_is_left() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempdir();
        let s = saved(&dir, 60);
        s.save(&entries(), at(100)).unwrap();
        s.save(&entries(), at(200)).unwrap();
        let mode = std::fs::metadata(s.path()).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let names: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, vec!["takedowns.saved".to_string()]);
    }

    #[test]
    fn a_missing_copy_is_refused() {
        let dir = tempdir();
        assert!(saved(&dir, 60).load(at(100)).is_err());
    }

    #[test]
    fn a_copy_older_than_the_limit_is_refused() {
        let dir = tempdir();
        let s = saved(&dir, 86_400);
        s.save(&entries(), at(1_000_000)).unwrap();
        assert!(s.load(at(1_000_000 + 86_400)).is_ok());
        let err = s.load(at(1_000_000 + 86_401)).unwrap_err();
        assert!(err.contains("over the 86400s limit"), "{err}");
    }

    #[test]
    fn a_copy_read_in_the_future_is_refused() {
        let dir = tempdir();
        let s = saved(&dir, 86_400);
        s.save(&entries(), at(10_000)).unwrap();
        assert!(s.load(at(10_000 - 300)).is_ok());
        assert!(s.load(at(10_000 - 301)).is_err());
    }

    #[test]
    fn a_changed_byte_fails_the_integrity_check() {
        let dir = tempdir();
        let s = saved(&dir, 60);
        s.save(&entries(), at(100)).unwrap();
        let mut bytes = std::fs::read(s.path()).unwrap();
        // Drop one takedown's first digit: still JSON-shaped, no longer the hashed body.
        let i = bytes.iter().rposition(|b| *b == b'0').unwrap();
        bytes[i] = b'1';
        std::fs::write(s.path(), &bytes).unwrap();
        let err = s.load(at(110)).unwrap_err();
        assert!(err.contains("integrity"), "{err}");
    }

    #[test]
    fn a_truncated_or_foreign_file_is_refused() {
        let dir = tempdir();
        let s = saved(&dir, 60);
        for junk in [
            &b""[..],
            b"no header",
            b"arks-takedowns 2 sha256=00\n{}",
            b"{\"readAt\":1}\n",
        ] {
            std::fs::write(s.path(), junk).unwrap();
            assert!(
                s.load(at(110)).is_err(),
                "{:?}",
                String::from_utf8_lossy(junk)
            );
        }
    }

    #[test]
    fn a_body_with_a_bad_uuid_or_extra_fields_is_refused_even_when_hashed() {
        let dir = tempdir();
        let s = saved(&dir, 60);
        for body in [
            r#"{"readAt":100,"takedowns":[{"policyUuid":"0A1B2C3D-4E5F-4A6B-8C7D-9E0F1A2B3C4D","scope":"all"}]}"#,
            r#"{"readAt":100,"takedowns":[{"policyUuid":"not-a-uuid","scope":"all"}]}"#,
            r#"{"readAt":100,"takedowns":[{"policyUuid":"0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d","scope":""}]}"#,
            r#"{"readAt":100,"takedowns":[{"policyUuid":"0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d","scope":"all","reason":"x"}]}"#,
            r#"{"readAt":100,"takedowns":[],"extra":1}"#,
        ] {
            let mut file =
                format!("{MAGIC}{}\n", hex::encode(Sha256::digest(body.as_bytes()))).into_bytes();
            file.extend_from_slice(body.as_bytes());
            std::fs::write(s.path(), file).unwrap();
            assert!(s.load(at(110)).is_err(), "{body}");
        }
    }

    #[test]
    fn a_save_into_a_missing_directory_fails_without_touching_anything() {
        let dir = tempdir();
        let s = SavedList::new(
            dir.path().join("absent/takedowns.saved"),
            Duration::from_secs(60),
        );
        assert!(s.save(&entries(), at(100)).is_err());
    }
}
