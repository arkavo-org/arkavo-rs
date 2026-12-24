//! Who is calling: a signed-in Arkavo account, from its `identity.arkavo.net`
//! session CWT (`Authorization: Bearer <base64url CWT>`), or a service client
//! from its `client_credentials` CWT.

use crate::modules::authzen::cose_keys::CoseKeyCache;
use crate::modules::authzen::cwt_subject::{DecodedClaims, service_client_id, subject_id_bind};
use crate::modules::authzen::cwt_verify::{
    VerifyError, VerifyOpts, header_kid, verify_header_token,
};
use axum::http::HeaderMap;
use axum::http::header::AUTHORIZATION;
use std::collections::HashSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthError {
    /// No credential, or one that does not verify, or not a person's session.
    Unauthenticated,
    /// A valid session that is not allowed here.
    Forbidden,
    /// The issuer's key set could not be fetched.
    KeySet,
}

pub struct SessionVerifier {
    pub issuer: String,
    /// Required in the token's `aud`; the passkey auth CWT carries `arkavo`.
    pub audience: String,
    /// This server, also required in the token's `aud`. Identity's
    /// registration token names only `arkavo` and lives for decades, so it is
    /// refused here as on every other person route.
    pub platform_audience: String,
    pub keys: CoseKeyCache,
}

impl SessionVerifier {
    /// The account behind a person's session token. Service accounts, agents
    /// and OIDC access tokens are refused: a report comes from a person who
    /// signed in to the app.
    pub async fn person(&self, headers: &HeaderMap) -> Result<String, AuthError> {
        let claims = self.session(headers).await?;
        person_subject(&claims).ok_or(AuthError::Unauthenticated)
    }

    /// The account behind a moderator's session: a person's session token
    /// (as [`Self::person`]) whose `arkavo_roles` holds [`MODERATOR_ROLE`].
    /// identity grants the role (authnz-rs#182); arks keeps no list of its
    /// own. Any other person is `Forbidden`.
    pub async fn moderator(&self, headers: &HeaderMap) -> Result<String, AuthError> {
        let claims = self.session(headers).await?;
        let sub = person_subject(&claims).ok_or(AuthError::Unauthenticated)?;
        if is_moderator(&claims) {
            Ok(sub)
        } else {
            Err(AuthError::Forbidden)
        }
    }

    /// The service client behind a `client_credentials` token, if it is one of
    /// `allowed`. The same rules as the AuthZEN facade's PEP check: `sub`
    /// `client:<id>`, role `service-account`, `<id>` in `aud`, and `aud` also
    /// naming `audience` (this server), so a token minted for another
    /// resource server is refused.
    pub async fn service_client(
        &self,
        headers: &HeaderMap,
        allowed: &HashSet<String>,
        audience: &str,
    ) -> Result<String, AuthError> {
        let claims = self.verified(headers, Some(audience)).await?;
        let id = service_client_id(&claims).ok_or(AuthError::Unauthenticated)?;
        if allowed.contains(id) {
            Ok(id.to_string())
        } else {
            Err(AuthError::Forbidden)
        }
    }

    /// A verified token whose `aud` names both [`Self::audience`] and
    /// [`Self::platform_audience`], as a session token's does.
    async fn session(&self, headers: &HeaderMap) -> Result<DecodedClaims, AuthError> {
        let claims = self.verified(headers, Some(&self.audience)).await?;
        if claims.aud.contains(&self.platform_audience) {
            Ok(claims)
        } else {
            Err(AuthError::Unauthenticated)
        }
    }

    async fn verified(
        &self,
        headers: &HeaderMap,
        audience: Option<&str>,
    ) -> Result<DecodedClaims, AuthError> {
        let token = headers
            .get(AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|a| {
                a.strip_prefix("Bearer ")
                    .or_else(|| a.strip_prefix("bearer "))
            })
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .ok_or(AuthError::Unauthenticated)?;
        let kid = header_kid(token).map_err(|_| AuthError::Unauthenticated)?;
        let key = match self.keys.resolve(&kid).await {
            Ok(k) => k,
            Err(VerifyError::KeySet) => return Err(AuthError::KeySet),
            Err(_) => return Err(AuthError::Unauthenticated),
        };
        verify_header_token(
            token,
            &key,
            VerifyOpts {
                expected_iss: Some(&self.issuer),
                expected_aud: audience,
                expected_kid: Some(kid.as_slice()),
                now: chrono::Utc::now().timestamp(),
            },
        )
        .map_err(|_| AuthError::Unauthenticated)
    }
}

pub use crate::modules::authzen::cwt_subject::parse_client_ids;

/// The account ID of a person's passkey session, or `None` for any other
/// kind of token. The `arkavo:` prefix is dropped so both subject forms
/// name the same account.
pub fn person_subject(claims: &DecodedClaims) -> Option<String> {
    if claims.sub.starts_with("client:") || claims.client_id.is_some() {
        return None;
    }
    // Every OIDC access token for a person carries `scope`; a passkey auth
    // CWT never does. `auth_time` doesn't tell them apart: a passkey CWT
    // renewed through identity's `POST /session/refresh` (authnz-rs 0.23.0)
    // carries it too, as the time of the passkey assertion.
    if claims.scope.is_some() {
        return None;
    }
    // Any agent marker (`arkavo_npe`, `arkavo_swarm`, `arkavo_state_version`
    // or the `agent` role) means the token acts for an agent, not a person.
    if claims.agent_marker {
        return None;
    }
    let non_person = claims
        .arkavo_roles
        .as_ref()
        .is_some_and(|r| r.iter().any(|x| x == "service-account" || x == "agent"));
    if non_person {
        return None;
    }
    let sub = subject_id_bind(&claims.sub);
    (!sub.is_empty()).then(|| sub.to_string())
}

/// The `arkavo_roles` value identity mints for a moderator (authnz-rs#182).
pub const MODERATOR_ROLE: &str = "moderator";

/// Whether the token carries the moderator role. Exact match: no case folding
/// or prefixes.
pub fn is_moderator(claims: &DecodedClaims) -> bool {
    claims
        .arkavo_roles
        .as_ref()
        .is_some_and(|r| r.iter().any(|x| x == MODERATOR_ROLE))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::modules::authzen::cwt_subject::Aud;

    fn person() -> DecodedClaims {
        DecodedClaims {
            iss: "https://identity.arkavo.net".into(),
            sub: "550e8400-e29b-41d4-a716-446655440000".into(),
            aud: Aud::Many(vec!["arkavo".into(), "https://platform.arkavo.net".into()]),
            exp: 2,
            iat: 1,
            nbf: None,
            cti: vec![1; 16],
            email: None,
            email_verified: None,
            idp: None,
            arkavo_account_id: None,
            arkavo_roles: None,
            arkavo_entitlements: None,
            client_id: None,
            arkavo_patreon: None,
            scope: None,
            auth_time: None,
            agent_marker: false,
            non_device_agent_marker: false,
            arkavo_npe: None,
            cnf: false,
        }
    }

    #[test]
    fn a_passkey_session_is_a_person() {
        assert_eq!(
            person_subject(&person()).as_deref(),
            Some("550e8400-e29b-41d4-a716-446655440000")
        );
        let mut prefixed = person();
        prefixed.sub = "arkavo:550e8400-e29b-41d4-a716-446655440000".into();
        assert_eq!(person_subject(&prefixed), person_subject(&person()));
    }

    #[test]
    fn a_renewed_passkey_session_is_a_person() {
        let mut c = person();
        c.auth_time = Some(1);
        assert_eq!(person_subject(&c), person_subject(&person()));
    }

    #[test]
    fn other_tokens_are_not_people() {
        let mut c = person();
        c.sub = "client:catalog-node".into();
        assert_eq!(person_subject(&c), None);
        let mut c = person();
        c.client_id = Some("mcp-edge".into());
        assert_eq!(person_subject(&c), None);
        let mut c = person();
        c.scope = Some("openid".into());
        assert_eq!(person_subject(&c), None);
        let mut c = person();
        c.agent_marker = true;
        assert_eq!(person_subject(&c), None);
        for role in ["service-account", "agent"] {
            let mut c = person();
            c.arkavo_roles = Some(vec!["member".into(), role.into()]);
            assert_eq!(person_subject(&c), None, "{role}");
        }
    }

    fn service(id: &str) -> DecodedClaims {
        let mut c = person();
        c.sub = format!("client:{id}");
        c.aud = Aud::Many(vec![id.into()]);
        c.arkavo_roles = Some(vec!["service-account".into()]);
        c
    }

    #[test]
    fn a_service_token_names_its_client() {
        assert_eq!(
            service_client_id(&service("opentdf-platform")),
            Some("opentdf-platform")
        );
        let mut one = service("opentdf-platform");
        one.aud = Aud::One("opentdf-platform".into());
        assert_eq!(service_client_id(&one), Some("opentdf-platform"));
    }

    #[test]
    fn other_tokens_are_not_service_clients() {
        assert_eq!(service_client_id(&person()), None);
        let mut c = service("opentdf-platform");
        c.arkavo_roles = None;
        assert_eq!(service_client_id(&c), None, "no service-account role");
        let mut c = service("opentdf-platform");
        c.aud = Aud::Many(vec!["catalog-node".into()]);
        assert_eq!(service_client_id(&c), None, "aud not bound to the client");
        let mut c = service("opentdf-platform");
        c.sub = "client:".into();
        assert_eq!(service_client_id(&c), None, "empty client id");
    }

    #[test]
    fn client_ids_list_is_trimmed() {
        assert_eq!(
            parse_client_ids(" opentdf-platform , ,b"),
            HashSet::from(["opentdf-platform".to_string(), "b".to_string()])
        );
    }

    #[test]
    fn the_moderator_role_is_matched_exactly() {
        assert!(!is_moderator(&person()));
        for (roles, want) in [
            (vec!["user", "moderator"], true),
            (vec!["moderator"], true),
            (vec!["Moderator"], false),
            (vec!["moderators"], false),
            (vec!["arkavo:moderator"], false),
            (vec![], false),
        ] {
            let mut c = person();
            c.arkavo_roles = Some(roles.iter().map(|s| s.to_string()).collect());
            assert_eq!(is_moderator(&c), want, "{roles:?}");
        }
    }

    #[test]
    fn an_agent_with_the_moderator_role_is_not_a_person() {
        let mut c = person();
        c.arkavo_roles = Some(vec!["moderator".into(), "agent".into()]);
        assert_eq!(person_subject(&c), None);
        let mut c = person();
        c.arkavo_roles = Some(vec!["moderator".into()]);
        c.agent_marker = true;
        assert_eq!(person_subject(&c), None);
    }
}
