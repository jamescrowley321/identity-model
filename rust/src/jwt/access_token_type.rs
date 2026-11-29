//! The access-token `typ` rule (RFC 9701 §8.1, JWT-016).
//!
//! A resource server "MUST therefore check the typ JWT header value of
//! received JWT-encoded access tokens", so that a signed introspection
//! response, a Logout Token or another JWT the same issuer signed for the same
//! audience is not accepted as an access token. [`validate_token`] and
//! [`validate_token_with_jwks`] apply the rule; ID Token validation does not.
//!
//! [`validate_token`]: crate::validate_token
//! [`validate_token_with_jwks`]: crate::validate_token_with_jwks

use std::fmt;

use serde_json::Value;

use crate::IdentityError;

/// The JWT kind a `typ` header names that is not an access token, carried by
/// [`IdentityError::AccessTokenType`]. [`as_str`](Self::as_str) is the `typ`
/// value without the `application/` prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum AccessTokenTypeKind {
    /// `token-introspection+jwt`: a signed token introspection response (RFC
    /// 9701 §5).
    TokenIntrospection,
    /// `logout+jwt`: a Logout Token (OpenID Connect Back-Channel Logout 1.0
    /// §2.4).
    Logout,
    /// `secevent+jwt`: a Security Event Token (RFC 8417 §2.3).
    SecurityEvent,
    /// `dpop+jwt`: a DPoP proof (RFC 9449 §4.2).
    DpopProof,
    /// `oauth-authz-req+jwt`: a request object (RFC 9101 §10.8).
    AuthorizationRequest,
    /// `client-authentication+jwt`: a client authentication assertion
    /// (draft-ietf-oauth-rfc7523bis).
    ClientAuthentication,
}

/// Every kind, in declaration order.
const KINDS: [AccessTokenTypeKind; 6] = [
    AccessTokenTypeKind::TokenIntrospection,
    AccessTokenTypeKind::Logout,
    AccessTokenTypeKind::SecurityEvent,
    AccessTokenTypeKind::DpopProof,
    AccessTokenTypeKind::AuthorizationRequest,
    AccessTokenTypeKind::ClientAuthentication,
];

/// The optional prefix of a `typ` value (RFC 7515 §4.1.9).
const MEDIA_TYPE_PREFIX: &str = "application/";

impl AccessTokenTypeKind {
    /// The `typ` value of this kind, lowercase, without `application/`.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::TokenIntrospection => "token-introspection+jwt",
            Self::Logout => "logout+jwt",
            Self::SecurityEvent => "secevent+jwt",
            Self::DpopProof => "dpop+jwt",
            Self::AuthorizationRequest => "oauth-authz-req+jwt",
            Self::ClientAuthentication => "client-authentication+jwt",
        }
    }
}

impl fmt::Display for AccessTokenTypeKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Which kind of JWT a validation call is for. Only the access-token entry
/// points apply the `typ` rule; the ID Token profile passes
/// [`TokenKind::NotAccessToken`]. Crate-private: no caller can turn the rule
/// off for an access token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TokenKind {
    /// [`crate::validate_token`] / [`crate::validate_token_with_jwks`].
    AccessToken,
    /// A JWT of another kind that runs through base validation (an ID Token).
    NotAccessToken,
}

/// Rejects a `typ` header that names another JWT kind, compared
/// case-insensitively and with or without the `application/` prefix. Any
/// other `typ`, such as `at+jwt` or `JWT`, or none passes. A `typ` that is
/// not a string is not read as a kind here, as in the Python reference, but
/// the signature decode that follows refuses it as a malformed token.
pub(crate) fn check_access_token_type(typ: Option<&Value>) -> Result<(), IdentityError> {
    let Some(typ) = typ.and_then(Value::as_str) else {
        return Ok(());
    };
    let lowered = typ.to_lowercase();
    let media_type = lowered.strip_prefix(MEDIA_TYPE_PREFIX).unwrap_or(&lowered);
    match KINDS.into_iter().find(|kind| kind.as_str() == media_type) {
        Some(kind) => Err(IdentityError::AccessTokenType(kind)),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn rejects_each_kind_in_any_case_with_or_without_prefix() {
        let cases = [
            (
                "token-introspection+jwt",
                AccessTokenTypeKind::TokenIntrospection,
            ),
            ("logout+jwt", AccessTokenTypeKind::Logout),
            ("secevent+jwt", AccessTokenTypeKind::SecurityEvent),
            ("dpop+jwt", AccessTokenTypeKind::DpopProof),
            (
                "oauth-authz-req+jwt",
                AccessTokenTypeKind::AuthorizationRequest,
            ),
            (
                "client-authentication+jwt",
                AccessTokenTypeKind::ClientAuthentication,
            ),
            ("Application/Logout+JWT", AccessTokenTypeKind::Logout),
            (
                "application/token-introspection+jwt",
                AccessTokenTypeKind::TokenIntrospection,
            ),
            ("DPoP+JWT", AccessTokenTypeKind::DpopProof),
            (
                "APPLICATION/CLIENT-AUTHENTICATION+JWT",
                AccessTokenTypeKind::ClientAuthentication,
            ),
        ];
        for (typ, kind) in cases {
            assert_eq!(
                check_access_token_type(Some(&json!(typ))),
                Err(IdentityError::AccessTokenType(kind)),
                "typ {typ:?}"
            );
        }
    }

    #[test]
    fn passes_other_typ_values() {
        let cases = [
            json!("at+jwt"),
            json!("application/at+jwt"),
            json!("JWT"),
            json!(""),
            json!("application/"),
            json!("xlogout+jwt"),
            json!(" logout+jwt"),
            json!("application/application/logout+jwt"),
            json!("text/logout+jwt"),
            json!(7),
            json!(null),
            json!(["logout+jwt"]),
        ];
        for typ in &cases {
            assert_eq!(check_access_token_type(Some(typ)), Ok(()), "typ {typ}");
        }
        assert_eq!(check_access_token_type(None), Ok(()));
    }

    #[test]
    fn kind_strings_and_display() {
        let cases = [
            (
                AccessTokenTypeKind::TokenIntrospection,
                "token-introspection+jwt",
            ),
            (AccessTokenTypeKind::Logout, "logout+jwt"),
            (AccessTokenTypeKind::SecurityEvent, "secevent+jwt"),
            (AccessTokenTypeKind::DpopProof, "dpop+jwt"),
            (
                AccessTokenTypeKind::AuthorizationRequest,
                "oauth-authz-req+jwt",
            ),
            (
                AccessTokenTypeKind::ClientAuthentication,
                "client-authentication+jwt",
            ),
        ];
        for (kind, want) in cases {
            assert_eq!(kind.as_str(), want);
            assert_eq!(kind.to_string(), want);
        }
        assert_eq!(
            KINDS.to_vec(),
            cases.iter().map(|(kind, _)| *kind).collect::<Vec<_>>()
        );
    }
}
