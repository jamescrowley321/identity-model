//! The authorization request URL (RFC 6749 §4.1.1, OIDC Core 1.0 §3.1.2.1,
//! RFC 7636 §4.3) and the constant-time callback `state` check
//! (RFC 6749 §10.12).

use std::fmt;

use reqwest::Url;
use subtle::ConstantTimeEq;

use super::pkce::{CHALLENGE_METHOD_PLAIN, CHALLENGE_METHOD_S256, PkceChallenge};
use crate::{IdentityError, Result};

/// The `scope` sent when none is set (OIDC Core 1.0 §3.1.2.1).
const DEFAULT_SCOPE: &str = "openid";
/// The `response_type` sent when none is set (RFC 6749 §4.1.1).
const DEFAULT_RESPONSE_TYPE: &str = "code";

/// Parameters the builder sets itself; an extra parameter may not name them.
const RESERVED_PARAMS: [&str; 8] = [
    "client_id",
    "redirect_uri",
    "scope",
    "response_type",
    "state",
    "nonce",
    "code_challenge",
    "code_challenge_method",
];

/// The request-parameter rule an [`IdentityError::ProtocolParameter`] reports.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProtocolParameterReason {
    /// The value has no RFC 3986 §3.1 scheme, so it is not an absolute URI
    /// (RFC 6749 §3.1.2, RFC 8707 §2).
    NotAbsoluteUri,
    /// The value has a fragment component, even an empty one (RFC 6749 §3.1.2,
    /// RFC 8707 §2).
    UriHasFragment,
}

impl ProtocolParameterReason {
    /// The rule as a sentence about `parameter`.
    pub(crate) fn describe(self, parameter: &str) -> String {
        match self {
            ProtocolParameterReason::NotAbsoluteUri => {
                format!("{parameter} must be an absolute URI ({self})")
            }
            ProtocolParameterReason::UriHasFragment => {
                format!("{parameter} must not include a fragment component ({self})")
            }
        }
    }
}

/// The canonical reason code: `not_absolute_uri` or `uri_has_fragment`.
impl fmt::Display for ProtocolParameterReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            ProtocolParameterReason::NotAbsoluteUri => "not_absolute_uri",
            ProtocolParameterReason::UriHasFragment => "uri_has_fragment",
        })
    }
}

/// Why a callback `state` did not pass [`validate_state`]. Carried by
/// [`IdentityError::State`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum StateError {
    /// The callback carried no state, or the client has no stored state for
    /// the request (an expired session). An empty expected state never matches.
    Missing,
    /// The callback's state differs from the stored one, a possible CSRF
    /// attempt (RFC 6749 §10.12).
    Mismatch,
}

impl fmt::Display for StateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            StateError::Missing => {
                "state is missing from the callback or the client's stored request"
            }
            StateError::Mismatch => "state does not match the expected value",
        })
    }
}

/// Starts an authorization request URL for `authorization_endpoint` (typically
/// [`crate::ProviderMetadata::authorization_endpoint`]), `client_id` and
/// `redirect_uri`. Set the optional parameters on the returned builder and call
/// [`AuthorizationUrlBuilder::build`].
///
/// ```
/// use rs_identity_model::{PkceChallenge, authorization_url};
///
/// let pkce = PkceChallenge::generate()?;
/// let url = authorization_url(
///     "https://issuer.example.com/authorize",
///     "my-client",
///     "https://app.example.com/cb",
/// )
/// .scope("openid profile")
/// .state("af0ifjsldkj")
/// .nonce("n-0S6_WzA2Mj")
/// .pkce(&pkce)
/// .build()?;
/// assert!(url.starts_with("https://issuer.example.com/authorize?client_id=my-client&"));
/// # Ok::<(), rs_identity_model::IdentityError>(())
/// ```
pub fn authorization_url(
    authorization_endpoint: &str,
    client_id: &str,
    redirect_uri: &str,
) -> AuthorizationUrlBuilder {
    AuthorizationUrlBuilder::new(authorization_endpoint, client_id, redirect_uri)
}

/// Builds the authorization endpoint URL of an authorization code request
/// (RFC 6749 §4.1.1, OIDC Core 1.0 §3.1.2.1, RFC 7636 §4.3). Start one with
/// [`authorization_url`].
///
/// The URL carries `client_id`, `redirect_uri`, `scope` (default `openid`) and
/// `response_type` (default `code`); `state`, `nonce` and the PKCE parameters
/// only when set; and every [`extra_param`](Self::extra_param).
#[derive(Clone, Debug)]
#[must_use]
pub struct AuthorizationUrlBuilder {
    authorization_endpoint: String,
    client_id: String,
    redirect_uri: String,
    scope: String,
    response_type: String,
    state: Option<String>,
    nonce: Option<String>,
    /// The PKCE `(code_challenge, code_challenge_method)`; `None` until
    /// [`code_challenge`](Self::code_challenge) is called.
    pkce: Option<(String, String)>,
    extra: Vec<(String, String)>,
}

impl AuthorizationUrlBuilder {
    /// Same as [`authorization_url`].
    pub fn new(authorization_endpoint: &str, client_id: &str, redirect_uri: &str) -> Self {
        Self {
            authorization_endpoint: authorization_endpoint.to_string(),
            client_id: client_id.to_string(),
            redirect_uri: redirect_uri.to_string(),
            scope: DEFAULT_SCOPE.to_string(),
            response_type: DEFAULT_RESPONSE_TYPE.to_string(),
            state: None,
            nonce: None,
            pkce: None,
            extra: Vec::new(),
        }
    }

    /// Sets the space-delimited `scope` (default `openid`).
    pub fn scope(mut self, scope: &str) -> Self {
        self.scope = scope.to_string();
        self
    }

    /// Sets the `response_type` (default `code`).
    pub fn response_type(mut self, response_type: &str) -> Self {
        self.response_type = response_type.to_string();
        self
    }

    /// Sets the `state` the callback must echo (RFC 6749 §4.1.1). Without it
    /// no state is sent. Check the callback's state with [`validate_state`].
    pub fn state(mut self, state: &str) -> Self {
        self.state = Some(state.to_string());
        self
    }

    /// Sets the OIDC `nonce` the ID Token must carry (OIDC Core 1.0
    /// §3.1.2.1). Without it no nonce is sent. Pass the same nonce to
    /// [`crate::IdTokenValidationOptions`].
    pub fn nonce(mut self, nonce: &str) -> Self {
        self.nonce = Some(nonce.to_string());
        self
    }

    /// Sets the PKCE `code_challenge` and `code_challenge_method`
    /// (RFC 7636 §4.3). Both must be non-empty and the method `S256` or
    /// `plain`; [`build`](Self::build) refuses anything else, so an empty pair
    /// is an error, never "no PKCE".
    pub fn code_challenge(mut self, challenge: &str, method: &str) -> Self {
        self.pkce = Some((challenge.to_string(), method.to_string()));
        self
    }

    /// Sets the PKCE parameters from a generated [`PkceChallenge`].
    pub fn pkce(self, pkce: &PkceChallenge) -> Self {
        self.code_challenge(&pkce.code_challenge, &pkce.code_challenge_method)
    }

    /// Adds an extra query parameter, e.g. `prompt` or a `resource` indicator
    /// (RFC 8707 §2, which must be an absolute URI without a fragment). A later
    /// value for the same name replaces an earlier one. A name the builder
    /// sets itself (`client_id`, `redirect_uri`, `scope`, `response_type`,
    /// `state`, `nonce`, `code_challenge`, `code_challenge_method`) is refused
    /// by [`build`](Self::build).
    pub fn extra_param(mut self, name: &str, value: &str) -> Self {
        match self.extra.iter_mut().find(|(n, _)| n == name) {
            Some(entry) => entry.1 = value.to_string(),
            None => self.extra.push((name.to_string(), value.to_string())),
        }
        self
    }

    /// Whether the request sets `name` itself: a reserved parameter (whether
    /// or not its option is set) or an extra parameter.
    fn sets_param(&self, name: &str) -> bool {
        RESERVED_PARAMS.contains(&name) || self.extra.iter().any(|(n, _)| n == name)
    }

    /// Builds the URL. The endpoint's fragment is dropped and its other query
    /// parameters kept.
    ///
    /// # Errors
    ///
    /// Before anything is built:
    /// - [`IdentityError::Configuration`] for a blank or unparseable endpoint,
    ///   a reserved extra parameter, an endpoint query that already names a
    ///   reserved or extra parameter (compared after percent-decoding; RFC 6749
    ///   §3.1: a parameter MUST NOT be sent more than once), a
    ///   [`code_challenge`](Self::code_challenge) whose challenge or method is
    ///   empty, or a method other than `S256` or `plain`;
    /// - [`IdentityError::ProtocolParameter`] when `redirect_uri`, or a
    ///   `resource` extra parameter, is not an absolute URI without a fragment
    ///   (RFC 6749 §3.1.2, RFC 8707 §2).
    pub fn build(&self) -> Result<String> {
        if self.authorization_endpoint.trim().is_empty() {
            return Err(IdentityError::Configuration(
                "the authorization endpoint is required".to_string(),
            ));
        }
        let mut reserved: Vec<&str> = self
            .extra
            .iter()
            .map(|(name, _)| name.as_str())
            .filter(|name| RESERVED_PARAMS.contains(name))
            .collect();
        reserved.sort_unstable();
        if let Some(name) = reserved.first() {
            return Err(IdentityError::Configuration(format!(
                "extra parameter {name:?} is reserved"
            )));
        }
        if let Some((challenge, method)) = &self.pkce {
            if challenge.is_empty() || method.is_empty() {
                return Err(IdentityError::Configuration(
                    "code_challenge and code_challenge_method must both be non-empty (RFC 7636 §4.3)"
                        .to_string(),
                ));
            }
            if method != CHALLENGE_METHOD_S256 && method != CHALLENGE_METHOD_PLAIN {
                return Err(IdentityError::Configuration(format!(
                    "code_challenge_method must be \"S256\" or \"plain\", got {method:?}"
                )));
            }
        }
        check_absolute_uri_without_fragment(&self.redirect_uri, "redirect_uri")?;
        if let Some((_, resource)) = self.extra.iter().find(|(name, _)| name == "resource") {
            check_absolute_uri_without_fragment(resource, "resource")?;
        }

        let mut url = Url::parse(&self.authorization_endpoint).map_err(|e| {
            IdentityError::Configuration(format!(
                "authorization endpoint {:?}: {e}",
                self.authorization_endpoint
            ))
        })?;
        url.set_fragment(None);
        if let Some(name) = url
            .query_pairs()
            .map(|(name, _)| name)
            .find(|name| self.sets_param(name))
        {
            return Err(IdentityError::Configuration(format!(
                "the authorization endpoint query already carries {name:?} (RFC 6749 §3.1)"
            )));
        }
        {
            let mut query = url.query_pairs_mut();
            query
                .append_pair("client_id", &self.client_id)
                .append_pair("redirect_uri", &self.redirect_uri)
                .append_pair("scope", &self.scope)
                .append_pair("response_type", &self.response_type);
            if let Some(state) = &self.state {
                query.append_pair("state", state);
            }
            if let Some(nonce) = &self.nonce {
                query.append_pair("nonce", nonce);
            }
            if let Some((challenge, method)) = &self.pkce {
                query
                    .append_pair("code_challenge", challenge)
                    .append_pair("code_challenge_method", method);
            }
            for (name, value) in &self.extra {
                query.append_pair(name, value);
            }
        }
        Ok(url.to_string())
    }
}

/// Refuses a value with no RFC 3986 §3.1 scheme
/// (`ALPHA *( ALPHA / DIGIT / "+" / "-" / "." ) ":"`) or with a fragment.
fn check_absolute_uri_without_fragment(value: &str, parameter: &str) -> Result<()> {
    let reason = if !has_scheme(value) {
        ProtocolParameterReason::NotAbsoluteUri
    } else if value.contains('#') {
        ProtocolParameterReason::UriHasFragment
    } else {
        return Ok(());
    };
    Err(IdentityError::ProtocolParameter {
        reason,
        parameter: parameter.to_string(),
    })
}

fn has_scheme(value: &str) -> bool {
    let Some((scheme, _)) = value.split_once(':') else {
        return false;
    };
    let mut bytes = scheme.bytes();
    bytes.next().is_some_and(|c| c.is_ascii_alphabetic())
        && bytes.all(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'-' | b'.'))
}

/// Checks the `state` received on the authorization callback against the
/// state the client sent with the request (see
/// [`AuthorizationUrlBuilder::state`]), in constant time with respect to where
/// the values differ (RFC 6749 §10.12, RFC 9700 §4.7.1).
///
/// # Errors
///
/// [`IdentityError::State`] with [`StateError::Missing`] when either value is
/// empty, or [`StateError::Mismatch`] when they differ.
pub fn validate_state(received: &str, expected: &str) -> Result<()> {
    if expected.is_empty() || received.is_empty() {
        return Err(IdentityError::State(StateError::Missing));
    }
    if !bool::from(received.as_bytes().ct_eq(expected.as_bytes())) {
        return Err(IdentityError::State(StateError::Mismatch));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    const ENDPOINT: &str = "https://op.example.com/authorize";
    const REDIRECT: &str = "https://rp.example.com/cb";
    const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

    /// The URL without its query, and every query parameter by name.
    fn split(url: &str) -> (String, BTreeMap<String, String>) {
        let mut parsed = Url::parse(url).expect("parse url");
        let pairs: Vec<(String, String)> = parsed.query_pairs().into_owned().collect();
        let params: BTreeMap<String, String> = pairs.iter().cloned().collect();
        assert_eq!(params.len(), pairs.len(), "repeated parameter in {url}");
        parsed.set_query(None);
        (parsed.to_string(), params)
    }

    fn params(extra: &[(&str, &str)]) -> BTreeMap<String, String> {
        let mut p: BTreeMap<String, String> = [
            ("client_id", "client-1"),
            ("redirect_uri", REDIRECT),
            ("scope", "openid"),
            ("response_type", "code"),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
        for (k, v) in extra {
            p.insert((*k).to_string(), (*v).to_string());
        }
        p
    }

    fn builder() -> AuthorizationUrlBuilder {
        authorization_url(ENDPOINT, "client-1", REDIRECT)
    }

    // ACG-007: defaults.
    #[test]
    fn builds_with_defaults() {
        let url = builder().build().expect("build");
        assert_eq!(
            url,
            "https://op.example.com/authorize?client_id=client-1&redirect_uri=https%3A%2F%2Frp.example.com%2Fcb&scope=openid&response_type=code"
        );
    }

    // ACG-007: every parameter, in Python's order.
    #[test]
    fn builds_with_every_parameter() {
        let url = builder()
            .scope("openid profile")
            .response_type("code id_token")
            .state("xyz-state")
            .nonce("n-0S6_WzA2Mj")
            .code_challenge(CHALLENGE, "S256")
            .extra_param("prompt", "login")
            .extra_param("resource", "https://api.example.com/v1?tenant=a")
            .build()
            .expect("build");
        let names: Vec<String> = Url::parse(&url)
            .expect("parse")
            .query_pairs()
            .map(|(k, _)| k.into_owned())
            .collect();
        assert_eq!(
            names,
            [
                "client_id",
                "redirect_uri",
                "scope",
                "response_type",
                "state",
                "nonce",
                "code_challenge",
                "code_challenge_method",
                "prompt",
                "resource",
            ]
        );
        assert_eq!(
            split(&url),
            (
                ENDPOINT.to_string(),
                params(&[
                    ("scope", "openid profile"),
                    ("response_type", "code id_token"),
                    ("state", "xyz-state"),
                    ("nonce", "n-0S6_WzA2Mj"),
                    ("code_challenge", CHALLENGE),
                    ("code_challenge_method", "S256"),
                    ("prompt", "login"),
                    ("resource", "https://api.example.com/v1?tenant=a"),
                ])
            )
        );
    }

    #[test]
    fn pkce_sets_the_challenge_pair() {
        let pkce = PkceChallenge::generate().expect("generate");
        let url = builder().pkce(&pkce).build().expect("build");
        assert_eq!(
            split(&url).1,
            params(&[
                ("code_challenge", pkce.code_challenge.as_str()),
                ("code_challenge_method", "S256"),
            ])
        );
    }

    #[test]
    fn plain_method_is_accepted() {
        let url = builder()
            .code_challenge("verifier", "plain")
            .build()
            .expect("build");
        assert_eq!(
            split(&url).1,
            params(&[
                ("code_challenge", "verifier"),
                ("code_challenge_method", "plain")
            ])
        );
    }

    #[test]
    fn endpoint_query_is_kept_and_fragment_dropped() {
        let url = authorization_url(
            &format!("{ENDPOINT}?tenant=a#section"),
            "client-1",
            REDIRECT,
        )
        .build()
        .expect("build");
        assert_eq!(
            url,
            "https://op.example.com/authorize?tenant=a&client_id=client-1&redirect_uri=https%3A%2F%2Frp.example.com%2Fcb&scope=openid&response_type=code"
        );
    }

    #[test]
    fn redirect_uri_may_have_a_query_or_custom_scheme() {
        for redirect in [
            "https://rp.example.com/cb?flow=login",
            "com.example.app:/oauth2redirect",
        ] {
            let url = authorization_url(ENDPOINT, "client-1", redirect)
                .build()
                .expect("build");
            assert_eq!(
                split(&url).1.get("redirect_uri").map(String::as_str),
                Some(redirect)
            );
        }
    }

    #[test]
    fn empty_state_is_sent() {
        let url = builder().state("").build().expect("build");
        assert_eq!(split(&url).1, params(&[("state", "")]));
    }

    #[test]
    fn later_extra_param_replaces_earlier() {
        let url = builder()
            .extra_param("prompt", "login")
            .extra_param("max_age", "60")
            .extra_param("prompt", "none")
            .build()
            .expect("build");
        let names: Vec<String> = Url::parse(&url)
            .expect("parse")
            .query_pairs()
            .map(|(k, _)| k.into_owned())
            .collect();
        assert_eq!(
            names,
            [
                "client_id",
                "redirect_uri",
                "scope",
                "response_type",
                "prompt",
                "max_age"
            ]
        );
        assert_eq!(
            split(&url).1,
            params(&[("prompt", "none"), ("max_age", "60")])
        );
    }

    fn protocol(reason: ProtocolParameterReason, parameter: &str) -> IdentityError {
        IdentityError::ProtocolParameter {
            reason,
            parameter: parameter.to_string(),
        }
    }

    // ACG-008: URI rules.
    #[test]
    fn refuses_bad_redirect_uri_and_resource() {
        use ProtocolParameterReason::{NotAbsoluteUri, UriHasFragment};
        let cases = [
            ("", None, protocol(NotAbsoluteUri, "redirect_uri")),
            ("/cb", None, protocol(NotAbsoluteUri, "redirect_uri")),
            (
                "//rp.example.com/cb",
                None,
                protocol(NotAbsoluteUri, "redirect_uri"),
            ),
            (
                "1http://rp.example.com/cb",
                None,
                protocol(NotAbsoluteUri, "redirect_uri"),
            ),
            (
                "ht_tp://rp.example.com/cb",
                None,
                protocol(NotAbsoluteUri, "redirect_uri"),
            ),
            (":rp", None, protocol(NotAbsoluteUri, "redirect_uri")),
            (
                "rp.example.com",
                None,
                protocol(NotAbsoluteUri, "redirect_uri"),
            ),
            ("/cb#x", None, protocol(NotAbsoluteUri, "redirect_uri")),
            (
                "https://rp.example.com/cb#top",
                None,
                protocol(UriHasFragment, "redirect_uri"),
            ),
            (
                "https://rp.example.com/cb#",
                None,
                protocol(UriHasFragment, "redirect_uri"),
            ),
            (
                REDIRECT,
                Some("api/v1"),
                protocol(NotAbsoluteUri, "resource"),
            ),
            (
                REDIRECT,
                Some("https://api.example.com/v1#x"),
                protocol(UriHasFragment, "resource"),
            ),
        ];
        for (redirect, resource, want) in cases {
            let mut b = authorization_url(ENDPOINT, "client-1", redirect);
            if let Some(resource) = resource {
                b = b.extra_param("resource", resource);
            }
            assert_eq!(b.build(), Err(want), "{redirect:?} {resource:?}");
        }
    }

    // ACG-008: invalid arguments, including an endpoint query that already
    // names a parameter the request sets (RFC 6749 §3.1), with their exact
    // messages.
    #[test]
    fn refuses_invalid_arguments() {
        let config = |m: &str| Err(IdentityError::Configuration(m.to_string()));
        let required = "the authorization endpoint is required";
        let unpaired =
            "code_challenge and code_challenge_method must both be non-empty (RFC 7636 §4.3)";
        let cases = [
            (authorization_url("", "c", REDIRECT), config(required)),
            (authorization_url(" \t", "c", REDIRECT), config(required)),
            (
                authorization_url("not a url", "c", REDIRECT),
                config(r#"authorization endpoint "not a url": relative URL without a base"#),
            ),
            (
                builder().extra_param("state", "x"),
                config(r#"extra parameter "state" is reserved"#),
            ),
            (
                builder()
                    .extra_param("scope", "x")
                    .extra_param("client_id", "y"),
                config(r#"extra parameter "client_id" is reserved"#),
            ),
            (
                authorization_url(&format!("{ENDPOINT}?client_id=old"), "c", REDIRECT),
                config(
                    r#"the authorization endpoint query already carries "client_id" (RFC 6749 §3.1)"#,
                ),
            ),
            (
                authorization_url(&format!("{ENDPOINT}?a=1&state=s1"), "c", REDIRECT),
                config(
                    r#"the authorization endpoint query already carries "state" (RFC 6749 §3.1)"#,
                ),
            ),
            (
                authorization_url(&format!("{ENDPOINT}?nonce"), "c", REDIRECT),
                config(
                    r#"the authorization endpoint query already carries "nonce" (RFC 6749 §3.1)"#,
                ),
            ),
            (
                authorization_url(&format!("{ENDPOINT}?response%5ftype=code"), "c", REDIRECT),
                config(
                    r#"the authorization endpoint query already carries "response_type" (RFC 6749 §3.1)"#,
                ),
            ),
            (
                authorization_url(&format!("{ENDPOINT}?prompt=none"), "c", REDIRECT)
                    .extra_param("prompt", "login"),
                config(
                    r#"the authorization endpoint query already carries "prompt" (RFC 6749 §3.1)"#,
                ),
            ),
            (builder().code_challenge(CHALLENGE, ""), config(unpaired)),
            (builder().code_challenge("", "S256"), config(unpaired)),
            (builder().code_challenge("", ""), config(unpaired)),
            (
                builder().code_challenge(CHALLENGE, "S512"),
                config(r#"code_challenge_method must be "S256" or "plain", got "S512""#),
            ),
        ];
        for (b, want) in cases {
            assert_eq!(b.build(), want, "{b:?}");
        }
    }

    // Python's check order: endpoint, reserved names, PKCE, then the URI rules.
    #[test]
    fn check_order_matches_python() {
        let reserved = authorization_url(ENDPOINT, "c", "").extra_param("state", "x");
        assert_eq!(
            reserved.build(),
            Err(IdentityError::Configuration(
                r#"extra parameter "state" is reserved"#.to_string()
            ))
        );
        let blank = authorization_url("", "c", "").extra_param("state", "x");
        assert_eq!(
            blank.build(),
            Err(IdentityError::Configuration(
                "the authorization endpoint is required".to_string()
            ))
        );
        let pkce = authorization_url(ENDPOINT, "c", "").code_challenge("x", "");
        assert!(matches!(pkce.build(), Err(IdentityError::Configuration(_))));
        let redirect = authorization_url(ENDPOINT, "c", "/cb").extra_param("resource", "r");
        assert_eq!(
            redirect.build(),
            Err(protocol(
                ProtocolParameterReason::NotAbsoluteUri,
                "redirect_uri"
            ))
        );
        let uri_before_endpoint_parse = authorization_url("not a url", "c", "/cb");
        assert_eq!(
            uri_before_endpoint_parse.build(),
            Err(protocol(
                ProtocolParameterReason::NotAbsoluteUri,
                "redirect_uri"
            ))
        );
    }

    #[test]
    fn reason_and_error_display() {
        assert_eq!(
            ProtocolParameterReason::NotAbsoluteUri.to_string(),
            "not_absolute_uri"
        );
        assert_eq!(
            ProtocolParameterReason::UriHasFragment.to_string(),
            "uri_has_fragment"
        );
        assert_eq!(
            protocol(ProtocolParameterReason::NotAbsoluteUri, "redirect_uri").to_string(),
            "protocol parameter error: redirect_uri must be an absolute URI (not_absolute_uri)"
        );
        assert_eq!(
            protocol(ProtocolParameterReason::UriHasFragment, "resource").to_string(),
            "protocol parameter error: resource must not include a fragment component (uri_has_fragment)"
        );
        assert_eq!(
            StateError::Missing.to_string(),
            "state is missing from the callback or the client's stored request"
        );
        assert_eq!(
            StateError::Mismatch.to_string(),
            "state does not match the expected value"
        );
        assert_eq!(
            IdentityError::State(StateError::Mismatch).to_string(),
            "state error: state does not match the expected value"
        );
    }

    // ACG-009: the state check.
    #[test]
    fn validate_state_cases() {
        let missing = Err(IdentityError::State(StateError::Missing));
        let mismatch = Err(IdentityError::State(StateError::Mismatch));
        let cases = [
            ("af0ifjsldkj", "af0ifjsldkj", Ok(())),
            ("af0ifjsldkX", "af0ifjsldkj", mismatch.clone()),
            ("af0ifjsldk", "af0ifjsldkj", mismatch.clone()),
            ("af0ifjsldkjj", "af0ifjsldkj", mismatch.clone()),
            ("AF0IFJSLDKJ", "af0ifjsldkj", mismatch),
            ("", "af0ifjsldkj", missing.clone()),
            ("af0ifjsldkj", "", missing.clone()),
            ("", "", missing),
        ];
        for (received, expected, want) in cases {
            assert_eq!(
                validate_state(received, expected),
                want,
                "{received:?} vs {expected:?}"
            );
        }
    }
}
