//! `arks --preflight` checks that run before any configuration is loaded.

/// Settings that fall back to a file in the working directory when unset (or, for
/// FairPlay, to the SDK's sample credentials). Under launchd the working directory
/// is `/`, so a release must set them.
const REQUIRED_PATHS: &[&str] = &[
    "TLS_CERT_PATH",
    "TLS_KEY_PATH",
    "KAS_KEY_PATH",
    "APPLE_APP_SITE_ASSOCIATION_PATH",
    #[cfg(feature = "fairplay")]
    "FAIRPLAY_CREDENTIALS_PATH",
];

/// Refuses a configuration that would read a file relative to the working
/// directory: each required path must be set, and every `*_PATH` (or comma list
/// in `*_PATHS`) that is set must be absolute.
pub fn check_paths(vars: impl Iterator<Item = (String, String)>) -> Result<(), String> {
    let vars: std::collections::BTreeMap<String, String> = vars.collect();
    let mut problems = Vec::new();
    for name in REQUIRED_PATHS {
        if vars.get(*name).is_none_or(|v| v.is_empty()) {
            problems.push(format!(
                "{name} is not set (it would fall back to the working directory)"
            ));
        }
    }
    for (name, value) in &vars {
        let paths: Vec<&str> = if name.ends_with("_PATH") {
            vec![value.as_str()]
        } else if name.ends_with("_PATHS") {
            value
                .split(',')
                .map(str::trim)
                .filter(|p| !p.is_empty())
                .collect()
        } else {
            continue;
        };
        for p in paths {
            if !std::path::Path::new(p).is_absolute() {
                problems.push(format!("{name} is not an absolute path: {p:?}"));
            }
        }
    }
    if problems.is_empty() {
        Ok(())
    } else {
        Err(format!("preflight: {}", problems.join("; ")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vars(pairs: &[(&str, &str)]) -> impl Iterator<Item = (String, String)> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect::<Vec<_>>()
            .into_iter()
    }

    fn required() -> Vec<(&'static str, &'static str)> {
        REQUIRED_PATHS
            .iter()
            .map(|n| (*n, "/srv/arks-test/x"))
            .collect()
    }

    #[test]
    fn absolute_required_paths_pass() {
        let mut v = required();
        v.push(("PATH", "/usr/bin:/bin"));
        v.push(("MEDIA_ENVELOPE_RSA_RETIRED_KEY_PATHS", "/a.pem, /b.pem"));
        assert_eq!(check_paths(vars(&v)), Ok(()));
    }

    #[test]
    fn a_missing_required_path_is_refused() {
        let v: Vec<_> = required()
            .into_iter()
            .filter(|(k, _)| *k != "KAS_KEY_PATH")
            .collect();
        let err = check_paths(vars(&v)).unwrap_err();
        assert!(err.contains("KAS_KEY_PATH is not set"), "{err}");
    }

    #[test]
    fn a_relative_path_is_refused() {
        let mut v = required();
        v.push(("APNS_KEY_PATH", "AuthKey.p8"));
        v.push(("MEDIA_ENVELOPE_RSA_RETIRED_KEY_PATHS", "/a.pem,old.pem"));
        let err = check_paths(vars(&v)).unwrap_err();
        assert!(
            err.contains("APNS_KEY_PATH is not an absolute path"),
            "{err}"
        );
        assert!(err.contains("\"old.pem\""), "{err}");
    }
}
