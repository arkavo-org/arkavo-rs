//! FairPlay license authorization: who may receive a content key, and for
//! which TDF policy. See docs/superpowers/specs/2026-09-28-fairplay-license-authorization-design.md.

pub mod assessment;
pub mod config;
pub mod envelope_mlkem;
#[cfg(test)]
pub mod fixtures;
pub mod issuer;
pub mod key_envelope;
pub mod pdp;
pub mod person_token;
pub mod strict_json;
pub mod tdf_policy;

use axum::http::StatusCode;

/// A refusal, carrying only a sanitized reason (never token or key material).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LicenseError {
    /// 401: the app deletes its token and prompts sign-in (ARK-110).
    Unauthenticated(&'static str),
    /// 403: valid caller, but not allowed (non-person, deny, bad manifest).
    Forbidden(&'static str),
    /// 503: the platform, identity or service credential is unavailable.
    Unavailable(&'static str),
    /// 400: the request is malformed before any authorization step.
    BadRequest(&'static str),
}

/// Key release (and the session-start hint) for a policy uuid a moderator
/// took down. The usual 403, with `reason: "content_removed"` added to the body.
pub const CONTENT_REMOVED: LicenseError = LicenseError::Forbidden("content removed");

/// A package that fails the required assessment, whichever check failed. The
/// viewer must not blame the person's own access for it.
pub const ASSESSMENT_REFUSED: LicenseError = LicenseError::Forbidden("assessment refused");

impl LicenseError {
    /// A machine-readable reason added to the error body, for the refusals a
    /// viewer acts on differently. Every other refusal has none.
    pub fn machine_reason(&self) -> Option<&'static str> {
        if *self == CONTENT_REMOVED {
            Some("content_removed")
        } else if *self == ASSESSMENT_REFUSED {
            Some("assessment_refused")
        } else {
            None
        }
    }

    pub fn status(&self) -> StatusCode {
        match self {
            LicenseError::Unauthenticated(_) => StatusCode::UNAUTHORIZED,
            LicenseError::Forbidden(_) => StatusCode::FORBIDDEN,
            LicenseError::Unavailable(_) => StatusCode::SERVICE_UNAVAILABLE,
            LicenseError::BadRequest(_) => StatusCode::BAD_REQUEST,
        }
    }

    pub fn error_code(&self) -> &'static str {
        match self {
            LicenseError::Unauthenticated(_) => "authentication_failed",
            LicenseError::Forbidden(_) => "forbidden",
            LicenseError::Unavailable(_) => "service_unavailable",
            LicenseError::BadRequest(_) => "invalid_request",
        }
    }

    pub fn reason(&self) -> &'static str {
        match self {
            LicenseError::Unauthenticated(r)
            | LicenseError::Forbidden(r)
            | LicenseError::Unavailable(r)
            | LicenseError::BadRequest(r) => r,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_and_code_mapping() {
        assert_eq!(
            LicenseError::Unauthenticated("x").status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(LicenseError::Forbidden("x").status(), StatusCode::FORBIDDEN);
        assert_eq!(
            LicenseError::Unavailable("x").status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(
            LicenseError::BadRequest("x").status(),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(LicenseError::Forbidden("x").error_code(), "forbidden");
        assert_eq!(LicenseError::Unavailable("why").reason(), "why");
    }

    #[test]
    fn only_a_takedown_and_a_refused_assessment_have_a_machine_reason() {
        assert_eq!(
            ASSESSMENT_REFUSED.machine_reason(),
            Some("assessment_refused")
        );
        assert_eq!(ASSESSMENT_REFUSED.status(), StatusCode::FORBIDDEN);
        assert_eq!(ASSESSMENT_REFUSED.error_code(), "forbidden");
        assert_eq!(CONTENT_REMOVED.machine_reason(), Some("content_removed"));
        assert_eq!(CONTENT_REMOVED.status(), StatusCode::FORBIDDEN);
        assert_eq!(CONTENT_REMOVED.error_code(), "forbidden");
        for e in [
            LicenseError::Forbidden("manifest refused"),
            LicenseError::Forbidden("platform refused"),
            LicenseError::Unauthenticated("x"),
            LicenseError::Unavailable("x"),
            LicenseError::BadRequest("x"),
        ] {
            assert_eq!(e.machine_reason(), None, "{e:?}");
        }
    }
}
