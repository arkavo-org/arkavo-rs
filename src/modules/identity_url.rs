//! Identity is reached over https only. arks posts its client secrets to
//! `{OIDC_ISSUER}/oauth/token` and takes the keys that verify every token from
//! identity, so a plain-http address stops startup and `--preflight` of a release build.

/// Every setting that names an identity address.
const IDENTITY_URLS: &[&str] = &[
    "AUTHZEN_COSE_KEYS_URL",
    "MODERATION_COSE_KEYS_URL",
    "OIDC_ISSUER",
    "OWNER_KAS_PUSH_URL",
    "OWNER_KAS_RELAY_URL",
];

/// Refuses an identity address that is set and is not https. Unset or blank
/// settings are not checked: their defaults are https. The value is left out of
/// the error, as an address can carry a credential.
///
/// A debug build also takes plain http on loopback, for a local or fake
/// identity. A release build has no exception and no setting that adds one.
pub fn check(get: impl Fn(&str) -> Option<String>) -> Result<(), String> {
    check_with(get, cfg!(debug_assertions))
}

fn check_with(get: impl Fn(&str) -> Option<String>, loopback_http: bool) -> Result<(), String> {
    for name in IDENTITY_URLS {
        let Some(value) = get(name).filter(|v| !v.trim().is_empty()) else {
            continue;
        };
        let https = url::Url::parse(&value).is_ok_and(|u| u.scheme() == "https");
        if !https && !(loopback_http && is_loopback_http(&value)) {
            return Err(format!("{name} must be an https address"));
        }
    }
    Ok(())
}

/// Whether a client for `url` must refuse plain http: always, but for a
/// loopback http address in a debug build.
pub fn https_only(url: &str) -> bool {
    !(cfg!(debug_assertions) && is_loopback_http(url))
}

fn is_loopback_http(url: &str) -> bool {
    let Ok(url) = url::Url::parse(url) else {
        return false;
    };
    if url.scheme() != "http" {
        return false;
    }
    match url.host() {
        Some(url::Host::Domain(d)) => d == "localhost",
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn release(get: impl Fn(&str) -> Option<String>) -> Result<(), String> {
        check_with(get, false)
    }

    fn debug(get: impl Fn(&str) -> Option<String>) -> Result<(), String> {
        check_with(get, true)
    }

    fn with(name: &'static str, value: &'static str) -> impl Fn(&str) -> Option<String> {
        move |k| (k == name).then(|| value.to_string())
    }

    #[test]
    fn a_plain_http_address_is_refused_for_every_setting() {
        for name in IDENTITY_URLS {
            let err = release(with(name, "http://user:hunter2@identity.example/x")).unwrap_err();
            assert_eq!(err, format!("{name} must be an https address"));
        }
    }

    #[test]
    fn anything_that_is_not_an_https_address_is_refused() {
        for v in [
            "http://127.0.0.1:8080",
            "HTTP://identity.example",
            "identity.example",
            "ftp://identity.example",
            "https://",
        ] {
            assert!(release(with("OIDC_ISSUER", v)).is_err(), "{v}");
        }
    }

    #[test]
    fn https_and_unset_addresses_pass() {
        assert_eq!(release(|_| None), Ok(()));
        for v in ["https://identity.example", "HTTPS://identity.example/", " "] {
            assert_eq!(release(with("OIDC_ISSUER", v)), Ok(()), "{v}");
        }
        let relay = "https://identity.example/owner-kas/routes/{route_id}/relay";
        assert_eq!(release(with("OWNER_KAS_RELAY_URL", relay)), Ok(()));
    }

    #[test]
    fn a_debug_build_also_takes_plain_http_on_loopback() {
        for v in [
            "http://127.0.0.1:8080",
            "http://localhost:8080/",
            "http://[::1]:8080",
        ] {
            assert_eq!(debug(with("OIDC_ISSUER", v)), Ok(()), "{v}");
            assert!(release(with("OIDC_ISSUER", v)).is_err(), "{v}");
        }
        for v in [
            "http://identity.example",
            "http://192.168.1.10:8080",
            "http://localhost.identity.example",
            "http://127.0.0.1@identity.example",
            "ftp://127.0.0.1",
        ] {
            assert!(debug(with("OIDC_ISSUER", v)).is_err(), "{v}");
        }
    }

    #[test]
    fn only_a_debug_build_and_loopback_http_leave_https() {
        assert!(!https_only("http://127.0.0.1:8080/oauth/token"));
        for url in [
            "https://identity.example",
            "http://identity.example",
            "",
            "x",
        ] {
            assert!(https_only(url), "{url}");
        }
    }
}
