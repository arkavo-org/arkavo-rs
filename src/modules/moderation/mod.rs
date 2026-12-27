//! Moderation intake (arkavo-rs#77): signed-in viewers report creators and
//! recordings; moderators are notified, respond, and act. See
//! `docs/moderation.md`.

pub mod alerts;
pub mod api;
pub mod approvals;
pub mod auth;
pub mod document;
pub mod erasure;
pub mod passkey;
pub mod report;
pub mod store;
pub mod takedown;
pub mod takedown_saved;

use crate::modules::owner_kas::identity::RelayClientConfig;
use crate::modules::owner_kas::{ApnsSettings, apns_settings_from, relay_client_from};
use std::collections::HashSet;

/// Settings read from the environment when `MODERATION_INTAKE=on`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    /// Reports, and per-account publishing suspensions (arkavo-rs#93).
    pub table: String,
    /// Service clients that may read suspensions (the platform's
    /// `constraints.publishing_status`).
    pub suspension_readers: HashSet<String>,
    /// Service clients that may list active takedowns (the catalog node),
    /// authenticated exactly as suspension readers are, with the same audience.
    pub takedown_readers: HashSet<String>,
    /// Required in a suspension reader's token `aud`: this server, the same
    /// platform audience the media routes use (`MEDIA_PLATFORM_AUDIENCE`), so a
    /// hostname change re-pins one setting.
    pub suspension_reader_audience: String,
    pub status_index: String,
    pub issuer: String,
    pub cose_keys_url: String,
    pub audience: String,
    pub retention_days: i64,
    pub hourly_limit: u64,
    pub daily_limit: u64,
    pub subject_prefix: String,
    /// DynamoDB endpoint override, e.g. a DynamoDB Local container. When
    /// set, the moderation client uses it with static placeholder
    /// credentials, leaving the process's AWS credentials (KMS) untouched.
    pub dynamodb_endpoint: Option<String>,
    /// Takedowns keyed on the TDF policy uuid, enforced at key release; on
    /// only when `MODERATION_TAKEDOWNS_TABLE` is set.
    pub takedowns: Option<TakedownSettings>,
    /// `MODERATION_RECORDING_TAKEDOWNS=on`: a takedown can name one recording.
    /// Off until the platform's KAS reads the scope, which it would otherwise
    /// apply to the whole policy uuid.
    pub recording_takedowns: bool,
    /// Normalised; a report's note must be sealed at one of them.
    pub kas_urls: Vec<String>,
    /// Report alerts to moderators' phones (arkavo-rs#191); set only with
    /// `MODERATION_ALERTS=on`.
    pub alerts: Option<AlertSettings>,
    /// The moderation client at identity, set only with
    /// `MODERATION_PUBLISHING_APPROVALS=on`: moderators approve publishing.
    pub approvals: Option<RelayClientConfig>,
    /// Identity's credentials table, which says which accounts are deleted.
    /// While set, approval records about those are removed, also with the
    /// approvals off.
    pub accounts_table: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlertSettings {
    pub apns: ApnsSettings,
    /// The `owner-kas-relay` client: identity lets it read push tokens.
    pub client: RelayClientConfig,
    /// Identity's list of moderators' phones (authnz-rs `docs/moderator-push.md`).
    pub push_url: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TakedownSettings {
    /// Its own table: the refresh scans the whole of it.
    pub table: String,
    pub refresh_secs: u64,
    /// A failed refresh logs the ERROR alarm once the last success is older.
    pub stale_alarm_secs: u64,
    /// Where the last good list is saved; unset means arks does not start
    /// when the first read fails (`TAKEDOWN_SAVED_LIST_PATH`).
    pub saved_list_path: Option<std::path::PathBuf>,
    /// The oldest saved copy arks starts from (`TAKEDOWN_SAVED_LIST_MAX_AGE_SECS`).
    pub saved_list_max_age_secs: u64,
}

pub const DEFAULT_TAKEDOWN_REFRESH_SECS: u64 = 30;
pub const DEFAULT_TAKEDOWN_STALE_ALARM_SECS: u64 = 300;
pub const DEFAULT_TAKEDOWN_SAVED_LIST_MAX_AGE_SECS: u64 = 86_400;

pub const DEFAULT_STATUS_INDEX: &str = "status-received_at-index";

/// `Ok(None)` when the intake is off (the default).
pub fn settings_from(get: impl Fn(&str) -> Option<String>) -> Result<Option<Settings>, String> {
    let get = |k: &str| get(k).filter(|v| !v.trim().is_empty());
    match get("MODERATION_INTAKE").map(|v| v.to_ascii_lowercase()) {
        None => return Ok(None),
        Some(v) if v == "off" => return Ok(None),
        Some(v) if v == "on" => {}
        Some(other) => return Err(format!("MODERATION_INTAKE must be off or on, got {other}")),
    }
    let table = get("MODERATION_REPORTS_TABLE")
        .ok_or("MODERATION_INTAKE=on requires MODERATION_REPORTS_TABLE")?;
    let issuer = get("OIDC_ISSUER").unwrap_or_else(|| "https://identity.arkavo.net".into());
    let cose_keys_url = get("MODERATION_COSE_KEYS_URL")
        .unwrap_or_else(|| format!("{}/.well-known/cose-keys", issuer.trim_end_matches('/')));
    let number = |k: &str, default: i64| -> Result<i64, String> {
        match get(k) {
            None => Ok(default),
            Some(v) => v
                .trim()
                .parse::<i64>()
                .ok()
                .filter(|n| *n >= 0)
                .ok_or(format!("{k} must be a non-negative integer, got {v}")),
        }
    };
    // Moderators are a role at identity now (arkavo-rs#180): refuse to start
    // on a leftover list rather than let it look as if it still applied.
    if get("MODERATION_MODERATORS").is_some() {
        return Err(
            "MODERATION_MODERATORS was removed: moderators are accounts \
             holding the `moderator` role at identity (arkavo-rs#180); unset it"
                .into(),
        );
    }
    let retention_days = number("MODERATION_RETENTION_DAYS", 365)?;
    if retention_days == 0 {
        return Err("MODERATION_RETENTION_DAYS must be at least 1".into());
    }
    let takedowns = match get("MODERATION_TAKEDOWNS_TABLE") {
        None => None,
        Some(table) => {
            let positive = |k: &str, default: u64| -> Result<u64, String> {
                let n = number(k, default as i64)?;
                if n == 0 {
                    return Err(format!("{k} must be at least 1"));
                }
                Ok(n as u64)
            };
            let saved_list_path = match get("TAKEDOWN_SAVED_LIST_PATH") {
                None => None,
                Some(p) => {
                    let p = std::path::PathBuf::from(p.trim());
                    if !p.is_absolute() || p.file_name().is_none() {
                        return Err(format!(
                            "TAKEDOWN_SAVED_LIST_PATH must be an absolute file path, got {}",
                            p.display()
                        ));
                    }
                    Some(p)
                }
            };
            Some(TakedownSettings {
                table,
                refresh_secs: positive("TAKEDOWN_REFRESH_SECS", DEFAULT_TAKEDOWN_REFRESH_SECS)?,
                stale_alarm_secs: positive(
                    "TAKEDOWN_STALE_ALARM_SECS",
                    DEFAULT_TAKEDOWN_STALE_ALARM_SECS,
                )?,
                saved_list_path,
                saved_list_max_age_secs: positive(
                    "TAKEDOWN_SAVED_LIST_MAX_AGE_SECS",
                    DEFAULT_TAKEDOWN_SAVED_LIST_MAX_AGE_SECS,
                )?,
            })
        }
    };
    let alerts = match get("MODERATION_ALERTS").map(|v| v.trim().to_ascii_lowercase()) {
        None => None,
        Some(v) if v == "off" => None,
        Some(v) if v == "on" => Some(AlertSettings {
            apns: apns_settings_from(get)?.ok_or(
                "MODERATION_ALERTS=on requires APNS_KEY_PATH, APNS_KEY_ID and APNS_TEAM_ID",
            )?,
            client: relay_client_from(get, &issuer)
                .ok_or("MODERATION_ALERTS=on requires OWNER_KAS_RELAY_CLIENT_SECRET")?,
            push_url: format!("{}/moderators/push", issuer.trim_end_matches('/')),
        }),
        Some(other) => return Err(format!("MODERATION_ALERTS must be off or on, got {other}")),
    };
    let approvals = match get("MODERATION_PUBLISHING_APPROVALS")
        .map(|v| v.trim().to_ascii_lowercase())
        .as_deref()
    {
        None | Some("off") => None,
        Some("on") => Some(RelayClientConfig {
            token_url: format!("{}/oauth/token", issuer.trim_end_matches('/')),
            client_id: get("ARKS_MODERATION_CLIENT_ID")
                .map_or_else(|| "arkavo-moderation".into(), |v| v.trim().into()),
            client_secret: get("ARKS_MODERATION_CLIENT_SECRET")
                .map(|v| v.trim().into())
                .ok_or(
                    "MODERATION_PUBLISHING_APPROVALS=on requires ARKS_MODERATION_CLIENT_SECRET",
                )?,
            audience: None,
        }),
        Some(other) => {
            return Err(format!(
                "MODERATION_PUBLISHING_APPROVALS must be off or on, got {other}"
            ));
        }
    };
    let accounts_table = get("MODERATION_ACCOUNTS_TABLE")
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty());
    if approvals.is_some() && accounts_table.is_none() {
        return Err(
            "MODERATION_PUBLISHING_APPROVALS=on requires MODERATION_ACCOUNTS_TABLE: \
             approval records are removed when the account is deleted"
                .into(),
        );
    }
    let recording_takedowns = match get("MODERATION_RECORDING_TAKEDOWNS")
        .map(|v| v.trim().to_ascii_lowercase())
        .as_deref()
    {
        None | Some("off") => false,
        Some("on") if takedowns.is_some() => true,
        Some("on") => {
            return Err(
                "MODERATION_RECORDING_TAKEDOWNS=on requires MODERATION_TAKEDOWNS_TABLE".into(),
            );
        }
        Some(other) => {
            return Err(format!(
                "MODERATION_RECORDING_TAKEDOWNS must be off or on, got {other}"
            ));
        }
    };
    let kas_urls = get("MEDIA_KAS_URLS")
        .unwrap_or_else(|| "https://platform.arkavo.net".into())
        .split(',')
        .filter(|s| !s.trim().is_empty())
        .map(|s| {
            crate::modules::license::tdf_policy::normalize_kas_url(s)
                .ok_or_else(|| format!("invalid MEDIA_KAS_URLS entry: {s}"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Some(Settings {
        table,
        recording_takedowns,
        kas_urls,
        suspension_readers: get("MODERATION_SUSPENSION_READER_IDS")
            .map(|v| auth::parse_client_ids(&v))
            .unwrap_or_default(),
        takedown_readers: get("MODERATION_TAKEDOWN_READER_IDS")
            .map(|v| auth::parse_client_ids(&v))
            .unwrap_or_default(),
        suspension_reader_audience: get("MEDIA_PLATFORM_AUDIENCE")
            .unwrap_or_else(|| crate::modules::license::config::DEFAULT_PLATFORM_AUDIENCE.into()),
        status_index: get("MODERATION_STATUS_INDEX").unwrap_or_else(|| DEFAULT_STATUS_INDEX.into()),
        issuer,
        cose_keys_url,
        audience: get("MODERATION_EXPECTED_AUD").unwrap_or_else(|| "arkavo".into()),
        retention_days,
        hourly_limit: number("MODERATION_RATE_LIMIT_HOURLY", 10)? as u64,
        daily_limit: number("MODERATION_RATE_LIMIT_DAILY", 50)? as u64,
        subject_prefix: get("MODERATION_NATS_PREFIX").unwrap_or_else(|| "moderation".into()),
        dynamodb_endpoint: get("MODERATION_DYNAMODB_ENDPOINT"),
        takedowns,
        alerts,
        approvals,
        accounts_table,
    }))
}

pub fn settings_from_env() -> Result<Option<Settings>, String> {
    settings_from(|k| std::env::var(k).ok())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn settings(pairs: &[(&str, &str)]) -> Result<Option<Settings>, String> {
        let m: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        settings_from(|k| m.get(k).cloned())
    }

    #[test]
    fn publishing_approvals_need_the_moderation_client() {
        let mut p = vec![
            ("MODERATION_INTAKE", "on"),
            ("MODERATION_REPORTS_TABLE", "t"),
        ];
        assert_eq!(settings(&p).unwrap().unwrap().approvals, None);
        p.push(("MODERATION_PUBLISHING_APPROVALS", "on"));
        assert!(
            settings(&p)
                .unwrap_err()
                .contains("ARKS_MODERATION_CLIENT_SECRET")
        );
        p.push(("ARKS_MODERATION_CLIENT_SECRET", "s3cret"));
        assert!(
            settings(&p)
                .unwrap_err()
                .contains("MODERATION_ACCOUNTS_TABLE")
        );
        p.push(("MODERATION_ACCOUNTS_TABLE", " "));
        assert!(settings(&p).is_err());
        p.pop();
        p.push(("MODERATION_ACCOUNTS_TABLE", "credentials"));
        let s = settings(&p).unwrap().unwrap();
        assert_eq!(s.accounts_table.as_deref(), Some("credentials"));
        let client = s.approvals.unwrap();
        assert_eq!(client.client_id, "arkavo-moderation");
        assert_eq!(client.client_secret, "s3cret");
        assert_eq!(client.token_url, "https://identity.arkavo.net/oauth/token");
        p[2].1 = "yes";
        assert!(settings(&p).is_err());
        // Switched off, the records already there are still removed.
        p[2].1 = "off";
        let s = settings(&p).unwrap().unwrap();
        assert!(s.approvals.is_none() && s.accounts_table.is_some());
    }

    #[test]
    fn off_unless_enabled() {
        assert_eq!(settings(&[]), Ok(None));
        assert_eq!(settings(&[("MODERATION_INTAKE", "off")]), Ok(None));
        assert!(settings(&[("MODERATION_INTAKE", "yes")]).is_err());
    }

    #[test]
    fn a_leftover_moderator_list_stops_startup() {
        let err = settings(&[
            ("MODERATION_INTAKE", "on"),
            ("MODERATION_REPORTS_TABLE", "t"),
            ("MODERATION_MODERATORS", "arkavo:m1"),
        ])
        .unwrap_err();
        assert!(err.contains("MODERATION_MODERATORS was removed"), "{err}");
        // An empty value is the same as unset.
        assert!(
            settings(&[
                ("MODERATION_INTAKE", "on"),
                ("MODERATION_REPORTS_TABLE", "t"),
                ("MODERATION_MODERATORS", ""),
            ])
            .is_ok()
        );
    }

    #[test]
    fn on_requires_a_table_and_has_defaults() {
        assert!(settings(&[("MODERATION_INTAKE", "on")]).is_err());
        let s = settings(&[
            ("MODERATION_INTAKE", "ON"),
            ("MODERATION_REPORTS_TABLE", "prod-moderation-reports"),
        ])
        .unwrap()
        .unwrap();
        assert_eq!(s.table, "prod-moderation-reports");
        assert!(s.suspension_readers.is_empty());
        assert!(s.takedown_readers.is_empty());
        assert_eq!(s.suspension_reader_audience, "https://platform.arkavo.net");
        assert_eq!(s.status_index, DEFAULT_STATUS_INDEX);
        assert_eq!(s.issuer, "https://identity.arkavo.net");
        assert_eq!(
            s.cose_keys_url,
            "https://identity.arkavo.net/.well-known/cose-keys"
        );
        assert_eq!(s.audience, "arkavo");
        assert_eq!(s.retention_days, 365);
        assert_eq!((s.hourly_limit, s.daily_limit), (10, 50));
        assert_eq!(s.subject_prefix, "moderation");
        assert_eq!(s.dynamodb_endpoint, None);
        assert_eq!(s.takedowns, None);
        assert_eq!(s.alerts, None);
        assert!(!s.recording_takedowns);
        assert_eq!(s.kas_urls, ["https://platform.arkavo.net"]);
    }

    #[test]
    fn recording_takedowns_are_a_switch() {
        let mut p = vec![
            ("MODERATION_INTAKE", "on"),
            ("MODERATION_REPORTS_TABLE", "t"),
            ("MODERATION_RECORDING_TAKEDOWNS", "on"),
        ];
        assert!(settings(&p).is_err(), "needs the takedown table");
        p.push(("MODERATION_TAKEDOWNS_TABLE", "t2"));
        assert!(settings(&p).unwrap().unwrap().recording_takedowns);
        p[2].1 = "yes";
        assert!(settings(&p).is_err());
    }

    #[test]
    fn alerts_need_the_apns_key_and_the_relay_client() {
        let mut p = vec![
            ("MODERATION_INTAKE", "on"),
            ("MODERATION_REPORTS_TABLE", "t"),
            ("MODERATION_ALERTS", "on"),
        ];
        assert!(settings(&p).unwrap_err().contains("APNS_KEY_PATH"));
        p.push(("APNS_KEY_PATH", "/k.p8"));
        assert!(settings(&p).is_err(), "all three or none");
        p.extend([("APNS_KEY_ID", "K"), ("APNS_TEAM_ID", "T")]);
        assert!(
            settings(&p)
                .unwrap_err()
                .contains("OWNER_KAS_RELAY_CLIENT_SECRET")
        );
        // The relay itself (OWNER_KAS) need not be on.
        p.push(("OWNER_KAS_RELAY_CLIENT_SECRET", "s3cret"));
        let a = settings(&p).unwrap().unwrap().alerts.unwrap();
        assert!(!format!("{a:?}").contains("s3cret"));
        assert_eq!(a.apns.topic, "com.arkavo.Arkavo");
        assert_eq!(a.push_url, "https://identity.arkavo.net/moderators/push");
        assert_eq!(a.client.client_id, "owner-kas-relay");
        assert_eq!(
            a.client.token_url,
            "https://identity.arkavo.net/oauth/token"
        );
        p[2].1 = "off";
        assert_eq!(settings(&p).unwrap().unwrap().alerts, None);
        p[2].1 = "yes";
        assert!(settings(&p).is_err());
        // Without the intake there are no reports to alert about.
        assert_eq!(settings(&p[2..]), Ok(None));
    }

    #[test]
    fn takedowns_are_on_with_their_table() {
        let base = [
            ("MODERATION_INTAKE", "on"),
            ("MODERATION_REPORTS_TABLE", "t"),
        ];
        let mut p = base.to_vec();
        p.push(("MODERATION_TAKEDOWNS_TABLE", "prod-moderation-takedowns"));
        let t = settings(&p).unwrap().unwrap().takedowns.unwrap();
        assert_eq!(t.table, "prod-moderation-takedowns");
        assert_eq!(
            (t.refresh_secs, t.stale_alarm_secs),
            (
                DEFAULT_TAKEDOWN_REFRESH_SECS,
                DEFAULT_TAKEDOWN_STALE_ALARM_SECS
            )
        );
        let mut q = p.clone();
        q.push(("TAKEDOWN_REFRESH_SECS", "5"));
        q.push(("TAKEDOWN_STALE_ALARM_SECS", "60"));
        let t = settings(&q).unwrap().unwrap().takedowns.unwrap();
        assert_eq!((t.refresh_secs, t.stale_alarm_secs), (5, 60));
        // No saved copy unless a path is set; 24 h limit by default.
        assert_eq!(t.saved_list_path, None);
        assert_eq!(
            t.saved_list_max_age_secs,
            DEFAULT_TAKEDOWN_SAVED_LIST_MAX_AGE_SECS
        );
        let mut r = p.clone();
        r.push(("TAKEDOWN_SAVED_LIST_PATH", "/var/db/arks/takedowns.saved"));
        r.push(("TAKEDOWN_SAVED_LIST_MAX_AGE_SECS", "3600"));
        let t = settings(&r).unwrap().unwrap().takedowns.unwrap();
        assert_eq!(
            t.saved_list_path.as_deref(),
            Some(std::path::Path::new("/var/db/arks/takedowns.saved"))
        );
        assert_eq!(t.saved_list_max_age_secs, 3600);
        for (k, v) in [
            ("TAKEDOWN_SAVED_LIST_PATH", "relative/takedowns.saved"),
            ("TAKEDOWN_SAVED_LIST_PATH", "/"),
            ("TAKEDOWN_SAVED_LIST_MAX_AGE_SECS", "0"),
        ] {
            let mut r = p.clone();
            r.push((k, v));
            assert!(settings(&r).is_err(), "{k}={v}");
        }
        for (k, v) in [
            ("TAKEDOWN_REFRESH_SECS", "0"),
            ("TAKEDOWN_STALE_ALARM_SECS", "0"),
            ("TAKEDOWN_REFRESH_SECS", "soon"),
        ] {
            let mut q = p.clone();
            q.push((k, v));
            assert!(settings(&q).is_err(), "{k}={v}");
        }
        // Without the intake there are no takedowns, whatever the table says.
        assert_eq!(settings(&[("MODERATION_TAKEDOWNS_TABLE", "x")]), Ok(None));
    }

    #[test]
    fn a_local_dynamodb_endpoint_can_be_set() {
        let s = settings(&[
            ("MODERATION_INTAKE", "on"),
            ("MODERATION_REPORTS_TABLE", "prod-moderation-reports"),
            ("MODERATION_DYNAMODB_ENDPOINT", "http://127.0.0.1:8000"),
            ("MODERATION_SUSPENSION_READER_IDS", "opentdf-platform"),
            ("MODERATION_TAKEDOWN_READER_IDS", " catalog-node ,"),
        ])
        .unwrap()
        .unwrap();
        assert_eq!(
            s.takedown_readers,
            HashSet::from(["catalog-node".to_string()])
        );
        assert_eq!(
            s.dynamodb_endpoint.as_deref(),
            Some("http://127.0.0.1:8000")
        );
        assert_eq!(
            s.suspension_readers,
            HashSet::from(["opentdf-platform".to_string()])
        );
    }

    #[test]
    fn numbers_are_checked() {
        let base = [
            ("MODERATION_INTAKE", "on"),
            ("MODERATION_REPORTS_TABLE", "t"),
        ];
        for (k, v) in [
            ("MODERATION_RETENTION_DAYS", "0"),
            ("MODERATION_RETENTION_DAYS", "-1"),
            ("MODERATION_RATE_LIMIT_HOURLY", "many"),
        ] {
            let mut p = base.to_vec();
            p.push((k, v));
            assert!(settings(&p).is_err(), "{k}={v}");
        }
    }
}
