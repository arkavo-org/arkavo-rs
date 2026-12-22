//! `arks --preflight` checks that run before any configuration is loaded.

/// Settings that fall back to a file in the working directory when unset (or, for
/// FairPlay, to the SDK's sample credentials). Under launchd the working directory
/// is `/`, so a release must set them.
const REQUIRED_PATHS: &[&str] = &[
    "KAS_KEY_PATH",
    "APPLE_APP_SITE_ASSOCIATION_PATH",
    #[cfg(feature = "fairplay")]
    "FAIRPLAY_CREDENTIALS_PATH",
];

/// Every file setting arks reads. Only these are checked: other `*_PATH`
/// variables in the environment are not arks's. A test keeps the list complete.
const PATH_SETTINGS: &[&str] = &[
    "APNS_KEY_PATH",
    "APPLE_APP_SITE_ASSOCIATION_PATH",
    "ASSESSMENT_CONFIGS_PATH",
    "C2PA_SIGNING_CERT_PATH",
    "C2PA_SIGNING_KEY_PATH",
    "C2PA_TRUST_ANCHORS_PATH",
    "C2PA_TSA_TRUST_ANCHORS_PATH",
    "FAIRPLAY_CREDENTIALS_PATH",
    "FPS_CERT_PATH",
    "JWT_PUBLIC_KEY_PATH",
    "KAS_KEY_PATH",
    "KAS_RSA_KEY_PATH",
    "MEDIA_ENVELOPE_RSA_KEY_PATH",
    "MEDIA_ENVELOPE_RSA_RETIRED_KEY_PATHS",
    "OAUTH_PUBLIC_KEY_PATH",
    "TAKEDOWN_SAVED_LIST_PATH",
    "TLS_CERT_PATH",
    "TLS_KEY_PATH",
    "TLS_MTC_CERT_PATH",
    "TLS_MTC_KEY_PATH",
];

/// Refuses a configuration that would read a file relative to the working
/// directory: each required path must be set, and every arks file setting (a
/// comma list for `*_PATHS`) that is set must be absolute.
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
    // TLS is on when TLS_CERT_PATH is set (unset runs plain HTTP); then the key
    // is needed too.
    if vars.get("TLS_CERT_PATH").is_some_and(|v| !v.is_empty())
        && vars.get("TLS_KEY_PATH").is_none_or(|v| v.is_empty())
    {
        problems.push("TLS_KEY_PATH is not set (TLS is enabled by TLS_CERT_PATH)".to_string());
    }
    // The additional Merkle Tree Certificate: both or neither, and only with TLS.
    let get = |name: &str| vars.get(name).map(String::as_str);
    match crate::modules::tls_mtc::MtcPaths::from_values(
        get("TLS_MTC_CERT_PATH"),
        get("TLS_MTC_KEY_PATH"),
        get("TLS_MTC_KEY_TYPES"),
    ) {
        Err(e) => problems.push(e),
        Ok(Some(_)) if vars.get("TLS_CERT_PATH").is_none_or(|v| v.is_empty()) => {
            problems.push("TLS_MTC_CERT_PATH is set but TLS is off (TLS_CERT_PATH)".to_string());
        }
        Ok(_) => {}
    }
    for (name, value) in &vars {
        if !PATH_SETTINGS.contains(&name.as_str()) {
            continue;
        }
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

    /// Every `"…_PATH"` / `"…_PATHS"` string literal in the sources is listed.
    #[test]
    fn every_path_setting_in_the_sources_is_checked() {
        fn walk(dir: &std::path::Path, found: &mut std::collections::BTreeSet<String>) {
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    walk(&path, found);
                } else if path.extension().is_some_and(|e| e == "rs") {
                    let text = std::fs::read_to_string(&path).unwrap();
                    for piece in text.split('"').skip(1).step_by(2) {
                        let name_like = !piece.is_empty()
                            && piece.starts_with(|c: char| c.is_ascii_uppercase())
                            && piece
                                .chars()
                                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_');
                        if name_like && (piece.ends_with("_PATH") || piece.ends_with("_PATHS")) {
                            found.insert(piece.to_string());
                        }
                    }
                }
            }
        }
        let mut found = std::collections::BTreeSet::new();
        walk(
            &std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
            &mut found,
        );
        let missing: Vec<_> = found
            .iter()
            .filter(|n| !PATH_SETTINGS.contains(&n.as_str()))
            .collect();
        assert!(missing.is_empty(), "add to PATH_SETTINGS: {missing:?}");
    }

    #[test]
    fn tls_settings_are_needed_only_together() {
        let base: Vec<(&str, &str)> = REQUIRED_PATHS
            .iter()
            .map(|n| (*n, "/srv/arks-test/x"))
            .collect();
        // No TLS: plain HTTP is a valid configuration.
        assert_eq!(check_paths(vars(&base)), Ok(()));
        let mut cert_only = base.clone();
        cert_only.push(("TLS_CERT_PATH", "/srv/arks-test/cert.pem"));
        assert!(
            check_paths(vars(&cert_only))
                .unwrap_err()
                .contains("TLS_KEY_PATH is not set")
        );
        let mut both = cert_only.clone();
        both.push(("TLS_KEY_PATH", "/srv/arks-test/key.pem"));
        assert_eq!(check_paths(vars(&both)), Ok(()));
    }

    #[test]
    fn mtc_settings_are_needed_together_and_only_with_tls() {
        let mut tls: Vec<(&str, &str)> = REQUIRED_PATHS
            .iter()
            .map(|n| (*n, "/srv/arks-test/x"))
            .collect();
        let no_tls = tls.clone();
        tls.push(("TLS_CERT_PATH", "/srv/arks-test/cert.pem"));
        tls.push(("TLS_KEY_PATH", "/srv/arks-test/key.pem"));

        let mut cert_only = tls.clone();
        cert_only.push(("TLS_MTC_CERT_PATH", "/srv/arks-test/mtc.pem"));
        assert!(
            check_paths(vars(&cert_only))
                .unwrap_err()
                .contains("TLS_MTC_CERT_PATH is set but TLS_MTC_KEY_PATH is not")
        );
        let mut key_only = tls.clone();
        key_only.push(("TLS_MTC_KEY_PATH", "/srv/arks-test/mtc.key"));
        assert!(
            check_paths(vars(&key_only))
                .unwrap_err()
                .contains("TLS_MTC_KEY_PATH is set but TLS_MTC_CERT_PATH is not")
        );

        let mut key_types = tls.clone();
        key_types.push(("TLS_MTC_KEY_TYPES", "ml-dsa-44"));
        assert_eq!(check_paths(vars(&key_types)), Ok(()));
        key_types.pop();
        key_types.push(("TLS_MTC_KEY_TYPES", "any"));
        assert!(
            check_paths(vars(&key_types))
                .unwrap_err()
                .contains("TLS_MTC_KEY_TYPES")
        );

        let mtc = [
            ("TLS_MTC_CERT_PATH", "/srv/arks-test/mtc.pem"),
            ("TLS_MTC_KEY_PATH", "/srv/arks-test/mtc.key"),
        ];
        let mut both = tls.clone();
        both.extend(mtc);
        assert_eq!(check_paths(vars(&both)), Ok(()));
        let mut without_tls = no_tls;
        without_tls.extend(mtc);
        assert!(
            check_paths(vars(&without_tls))
                .unwrap_err()
                .contains("TLS is off")
        );
        let mut relative = tls;
        relative.extend([
            ("TLS_MTC_CERT_PATH", "mtc.pem"),
            ("TLS_MTC_KEY_PATH", "/srv/arks-test/mtc.key"),
        ]);
        assert!(
            check_paths(vars(&relative))
                .unwrap_err()
                .contains("TLS_MTC_CERT_PATH is not an absolute path")
        );
    }

    #[test]
    fn other_path_variables_are_not_arks_settings() {
        let mut pairs: Vec<(&str, &str)> = REQUIRED_PATHS
            .iter()
            .map(|n| (*n, "/srv/arks-test/x"))
            .collect();
        pairs.push(("NODE_PATH", "node_modules"));
        assert_eq!(check_paths(vars(&pairs)), Ok(()));
    }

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
