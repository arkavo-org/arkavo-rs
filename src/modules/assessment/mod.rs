//! Assessment-record intake (arkavo-rs#94): Creator registers its on-device
//! assessment of a recording, and arks stores it so a later change can refuse
//! FairPlay keys for recordings without an active matching record. Inert
//! unless `ASSESSMENT_INTAKE=on`. See `docs/assessment-records.md`.

pub mod api;
pub mod attestation;
pub mod record;
pub mod store;

use std::collections::HashMap;

/// A pinned assessment configuration's standing in `ASSESSMENT_CONFIGS_PATH`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigStanding {
    Accepted,
    Retired,
}

/// `configDigest` → standing, read once at startup.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ConfigAllowlist(HashMap<String, ConfigStanding>);

impl ConfigAllowlist {
    /// Only an `accepted` digest passes; unknown and retired are the same
    /// refusal, so Creator reassesses under a current configuration.
    pub fn accepts(&self, digest: &str) -> bool {
        self.0.get(digest) == Some(&ConfigStanding::Accepted)
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn accepted(&self) -> usize {
        self.0
            .values()
            .filter(|s| **s == ConfigStanding::Accepted)
            .count()
    }

    /// One entry per line, `<configDigest> accepted|retired`, separated by
    /// whitespace. Blank lines and lines starting with `#` are ignored. The
    /// digest is base64url (no padding) SHA-256, as in the record. A repeated
    /// digest, any other line, or a file with no entries is an error.
    pub fn parse(text: &str) -> Result<Self, String> {
        let mut map = HashMap::new();
        for (n, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let mut parts = line.split_whitespace();
            let (Some(digest), Some(standing), None) = (parts.next(), parts.next(), parts.next())
            else {
                return Err(format!(
                    "line {}: expected `<digest> accepted|retired`",
                    n + 1
                ));
            };
            if !record::is_sha256_b64url(digest) {
                return Err(format!("line {}: digest is not a base64url sha-256", n + 1));
            }
            let standing = match standing {
                "accepted" => ConfigStanding::Accepted,
                "retired" => ConfigStanding::Retired,
                _ => {
                    return Err(format!(
                        "line {}: standing must be accepted or retired",
                        n + 1
                    ));
                }
            };
            if map.insert(digest.to_string(), standing).is_some() {
                return Err(format!("line {}: digest repeated", n + 1));
            }
        }
        if map.is_empty() {
            return Err("no configurations listed".into());
        }
        Ok(Self(map))
    }
}

/// Settings read from the environment when `ASSESSMENT_INTAKE=on`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    pub table: String,
    pub configs: ConfigAllowlist,
    pub issuer: String,
    pub cose_keys_url: String,
    /// Required in the record token's `aud`.
    pub token_audience: String,
    /// DynamoDB endpoint override (DynamoDB Local), development only.
    pub dynamodb_endpoint: Option<String>,
    /// The platform's `GetDecision`, called as the `arks-media` client.
    pub platform_url: String,
    pub token_url: String,
    pub client_id: String,
    pub client_secret: String,
}

pub const DEFAULT_TOKEN_AUDIENCE: &str = "arks:assessment-records";

/// An audience identity can mint and compare: 1 to 128 printable ASCII
/// characters, no space or comma (identity's `ASSESSMENT_TOKEN_AUDIENCE`).
fn valid_audience(aud: &str) -> bool {
    (1..=128).contains(&aud.len()) && aud.bytes().all(|b| b.is_ascii_graphic() && b != b',')
}

/// `Ok(None)` when the intake is off (the default). `read` reads the
/// configuration file.
pub fn settings_from(
    get: impl Fn(&str) -> Option<String>,
    read: impl Fn(&str) -> Result<String, String>,
) -> Result<Option<Settings>, String> {
    let get = |k: &str| get(k).filter(|v| !v.trim().is_empty());
    match get("ASSESSMENT_INTAKE").map(|v| v.to_ascii_lowercase()) {
        None => return Ok(None),
        Some(v) if v == "off" => return Ok(None),
        Some(v) if v == "on" => {}
        Some(other) => return Err(format!("ASSESSMENT_INTAKE must be off or on, got {other}")),
    }
    let table = get("ASSESSMENT_RECORDS_TABLE")
        .ok_or("ASSESSMENT_INTAKE=on requires ASSESSMENT_RECORDS_TABLE")?;
    let path = get("ASSESSMENT_CONFIGS_PATH")
        .ok_or("ASSESSMENT_INTAKE=on requires ASSESSMENT_CONFIGS_PATH")?;
    let configs = read(&path)
        .and_then(|text| ConfigAllowlist::parse(&text))
        .map_err(|e| format!("ASSESSMENT_CONFIGS_PATH {path}: {e}"))?;
    // Without a publish decision no record is accepted: refuse to start
    // rather than skip the check.
    let platform_url = get("OPENTDF_PLATFORM_URL")
        .ok_or("ASSESSMENT_INTAKE=on requires OPENTDF_PLATFORM_URL (publish decision)")?;
    let client_secret = get("ARKS_MEDIA_CLIENT_SECRET")
        .ok_or("ASSESSMENT_INTAKE=on requires ARKS_MEDIA_CLIENT_SECRET (publish decision)")?;
    let token_audience =
        get("ASSESSMENT_TOKEN_AUDIENCE").unwrap_or_else(|| DEFAULT_TOKEN_AUDIENCE.into());
    if !valid_audience(&token_audience) {
        return Err(format!(
            "ASSESSMENT_TOKEN_AUDIENCE must be 1 to 128 printable ASCII characters \
             with no space or comma, got {token_audience:?}"
        ));
    }
    let issuer = get("OIDC_ISSUER").unwrap_or_else(|| "https://identity.arkavo.net".into());
    let issuer_base = issuer.trim_end_matches('/').to_string();
    Ok(Some(Settings {
        table,
        configs,
        cose_keys_url: format!("{issuer_base}/.well-known/cose-keys"),
        token_url: format!("{issuer_base}/oauth/token"),
        issuer,
        token_audience,
        dynamodb_endpoint: get("ASSESSMENT_DYNAMODB_ENDPOINT"),
        platform_url,
        client_id: get("ARKS_MEDIA_CLIENT_ID").unwrap_or_else(|| "arks-media".into()),
        client_secret,
    }))
}

pub fn settings_from_env() -> Result<Option<Settings>, String> {
    settings_from(
        |k| std::env::var(k).ok(),
        |p| std::fs::read_to_string(p).map_err(|e| format!("unreadable: {e}")),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use record::test_support::{CONFIG_DIGEST, POLICY_DIGEST};

    fn settings(
        pairs: &[(&str, &str)],
        file: Result<&str, &str>,
    ) -> Result<Option<Settings>, String> {
        let m: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        settings_from(
            |k| m.get(k).cloned(),
            |_| file.map(str::to_string).map_err(str::to_string),
        )
    }

    fn on() -> Vec<(&'static str, &'static str)> {
        vec![
            ("ASSESSMENT_INTAKE", "on"),
            ("ASSESSMENT_RECORDS_TABLE", "prod-assessment-records"),
            ("ASSESSMENT_CONFIGS_PATH", "/etc/arks/assessment-configs"),
            ("OPENTDF_PLATFORM_URL", "https://platform.svc:8443"),
            ("ARKS_MEDIA_CLIENT_SECRET", "s"),
        ]
    }

    #[test]
    fn off_unless_enabled() {
        assert_eq!(settings(&[], Err("unused")), Ok(None));
        assert_eq!(
            settings(&[("ASSESSMENT_INTAKE", "off")], Err("unused")),
            Ok(None)
        );
        assert!(settings(&[("ASSESSMENT_INTAKE", "yes")], Err("unused")).is_err());
    }

    #[test]
    fn on_needs_table_configs_and_the_platform() {
        let file = format!("{CONFIG_DIGEST} accepted\n");
        let full = on();
        for missing in [
            "ASSESSMENT_RECORDS_TABLE",
            "ASSESSMENT_CONFIGS_PATH",
            "OPENTDF_PLATFORM_URL",
            "ARKS_MEDIA_CLIENT_SECRET",
        ] {
            let p: Vec<_> = full
                .iter()
                .copied()
                .filter(|(k, _)| *k != missing)
                .collect();
            let err = settings(&p, Ok(&file)).unwrap_err();
            assert!(err.contains(missing), "{err}");
        }
        let s = settings(&full, Ok(&file)).unwrap().unwrap();
        assert_eq!(s.table, "prod-assessment-records");
        assert_eq!(s.token_audience, "arks:assessment-records");
        assert_eq!(s.client_id, "arks-media");
        assert_eq!(s.issuer, "https://identity.arkavo.net");
        assert_eq!(
            s.cose_keys_url,
            "https://identity.arkavo.net/.well-known/cose-keys"
        );
        assert_eq!(s.token_url, "https://identity.arkavo.net/oauth/token");
        assert_eq!(s.dynamodb_endpoint, None);
        assert!(s.configs.accepts(CONFIG_DIGEST));
    }

    #[test]
    fn a_missing_or_malformed_configs_file_stops_startup() {
        assert!(settings(&on(), Err("unreadable: not found")).is_err());
        for bad in [
            "",
            "# only a comment\n",
            "short accepted\n",
            &format!("{CONFIG_DIGEST}\n"),
            &format!("{CONFIG_DIGEST} active\n"),
            &format!("{CONFIG_DIGEST} accepted extra\n"),
            &format!("{CONFIG_DIGEST} accepted\n{CONFIG_DIGEST} retired\n"),
        ] {
            assert!(settings(&on(), Ok(bad)).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn only_accepted_digests_pass() {
        let list = ConfigAllowlist::parse(&format!(
            "# pinned configurations\n\n{CONFIG_DIGEST} accepted\n  {POLICY_DIGEST}\tretired  \n"
        ))
        .unwrap();
        assert_eq!((list.len(), list.accepted()), (2, 1));
        assert!(list.accepts(CONFIG_DIGEST));
        assert!(!list.accepts(POLICY_DIGEST));
        assert!(!list.accepts("t5YG-zr-pb0WCe1AtiIULxyYElq8_omnamYbDo40ORB"));
    }

    #[test]
    fn the_token_audience_is_checked() {
        let file = format!("{CONFIG_DIGEST} accepted\n");
        let long = "a".repeat(129);
        for bad in [
            "arks records",
            "arks,other",
            "arks\u{e9}",
            "a\tb",
            long.as_str(),
        ] {
            let mut p = on();
            p.push(("ASSESSMENT_TOKEN_AUDIENCE", bad));
            assert!(settings(&p, Ok(&file)).is_err(), "{bad:?}");
        }
        let max = "a".repeat(128);
        let mut p = on();
        p.push(("ASSESSMENT_TOKEN_AUDIENCE", max.as_str()));
        assert!(settings(&p, Ok(&file)).is_ok());
    }

    #[test]
    fn overrides_are_read() {
        let mut p = on();
        p.push(("ASSESSMENT_TOKEN_AUDIENCE", "https://arks.arkavo.net"));
        p.push(("ASSESSMENT_DYNAMODB_ENDPOINT", "http://127.0.0.1:8000"));
        p.push(("OIDC_ISSUER", "https://identity.test/"));
        let file = format!("{CONFIG_DIGEST} accepted\n");
        let s = settings(&p, Ok(&file)).unwrap().unwrap();
        assert_eq!(s.token_audience, "https://arks.arkavo.net");
        assert_eq!(
            s.dynamodb_endpoint.as_deref(),
            Some("http://127.0.0.1:8000")
        );
        assert_eq!(
            s.cose_keys_url,
            "https://identity.test/.well-known/cose-keys"
        );
    }
}
