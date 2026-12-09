//! UserInfo endpoint client: fetch profile claims, verify the `sub`.
//!
//! [`UserInfoClient`] GETs the OIDC UserInfo endpoint (OIDC Core 1.0 §5.3) with
//! an `Authorization: Bearer {access_token}` header (RFC 6750 §2.1) and decodes
//! the JSON reply into a typed [`UserInfoResponse`] (§5.1), preserving any
//! non-standard claims in the response's overflow map. A non-2xx reply becomes
//! an [`IdentityError::UserInfo`] carrying the status and any `WWW-Authenticate`
//! challenge.
//!
//! [`UserInfoClient::fetch`] always requires the `sub` of the ID Token the
//! access token was issued alongside: OIDC Core 1.0 §5.3.2 says the UserInfo
//! `sub` MUST exactly match it, or the response MUST NOT be used. A response
//! with no `sub`, a different `sub`, or a signed/encrypted body whose `sub`
//! cannot be checked is an [`IdentityError::UserInfoSubject`].
//!
//! Behavioural contract: `spec/vectors/userinfo.json` (`UI-001`..`UI-007`);
//! see also `spec/capabilities.md`.
//!
//! ```no_run
//! # async fn run(id_token_sub: String) -> rs_identity_model::Result<()> {
//! use rs_identity_model::UserInfoClient;
//!
//! let client = UserInfoClient::builder()
//!     .userinfo_endpoint("https://issuer.example.com/userinfo")
//!     .build()?;
//! // `id_token_sub` is the `sub` of the validated ID Token.
//! let claims = client.fetch("the-access-token", &id_token_sub).await?;
//! assert_eq!(claims.sub, id_token_sub);
//! # Ok(())
//! # }
//! ```
//!
//! # Signed or encrypted responses
//!
//! An OP may serve UserInfo as an `application/jwt` (§5.3.2). This client does
//! not verify that JWT, so it cannot vouch for its `sub`; it returns
//! [`UserInfoSubjectError::Unverifiable`] carrying the body as received. To use
//! such a response, verify the JWT yourself — signature against the issuer's
//! JWKS, `iss` = the OP issuer, `aud` = your `client_id` — and compare its `sub`
//! with the ID Token `sub` before trusting any claim. (An encrypted response
//! must be decrypted first; this crate has no JWE support.) The access-token
//! validator used below requires `exp` and `iat` (RFC 9068 §2.2), which a
//! signed UserInfo response need not carry (§5.3.2); such a response fails
//! this recipe until a UserInfo-specific verifier lands (identity-model#1246).
//!
//! ```no_run
//! # async fn run(id_token_sub: String) -> rs_identity_model::Result<()> {
//! use rs_identity_model::{
//!     IdentityError, JwksClient, UserInfoClient, UserInfoSubjectError, ValidationOptions,
//!     validate_token_with_jwks,
//! };
//!
//! let client = UserInfoClient::builder()
//!     .userinfo_endpoint("https://issuer.example.com/userinfo")
//!     .build()?;
//! match client.fetch("the-access-token", &id_token_sub).await {
//!     Ok(claims) => println!("verified sub = {}", claims.sub),
//!     Err(IdentityError::UserInfoSubject(UserInfoSubjectError::Unverifiable {
//!         unverified_jwt,
//!     })) => {
//!         let options = ValidationOptions::builder()
//!             .issuer("https://issuer.example.com")
//!             .audience("my-client-id")
//!             .build();
//!         let jwks = JwksClient::builder().build();
//!         let claims = validate_token_with_jwks(
//!             &unverified_jwt,
//!             &jwks,
//!             "https://issuer.example.com/jwks",
//!             &options,
//!         )
//!         .await?;
//!         if claims.subject.as_deref() != Some(id_token_sub.as_str()) {
//!             return Err(IdentityError::UserInfoSubject(UserInfoSubjectError::Mismatch {
//!                 expected: id_token_sub,
//!                 actual: claims.subject.unwrap_or_default(),
//!             }));
//!         }
//!         // Only now are the JWT's claims safe to use.
//!     }
//!     Err(other) => return Err(other),
//! }
//! # Ok(())
//! # }
//! ```

mod error;
mod response;

use std::time::Duration;

use reqwest::Client as HttpClient;
use reqwest::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE, WWW_AUTHENTICATE};

use crate::{IdentityError, Result};

pub use error::UserInfoSubjectError;
pub use response::{Address, UserInfoResponse};

/// Default per-request timeout so a hung endpoint cannot block indefinitely.
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);

/// Caps the UserInfo response read into memory (memory-exhaustion DoS guard).
/// UserInfo responses are small.
const MAX_BODY_BYTES: usize = 1 << 20; // 1 MiB

/// An async OIDC UserInfo endpoint client.
///
/// Construct one with [`UserInfoClient::builder`]. A single client should be
/// reused across calls so the underlying connection pool is shared.
pub struct UserInfoClient {
    http: HttpClient,
    userinfo_endpoint: String,
    timeout: Duration,
    allow_http: bool,
}

impl UserInfoClient {
    /// Returns a builder for configuring a [`UserInfoClient`].
    pub fn builder() -> UserInfoClientBuilder {
        UserInfoClientBuilder::new()
    }

    /// Fetches the end-user's claims from the UserInfo endpoint (UI-001) and
    /// verifies that their `sub` equals `expected_sub` (OIDC Core 1.0 §5.3.2,
    /// UI-002/UI-003): GETs the endpoint with an
    /// `Authorization: Bearer {access_token}` header and returns the typed
    /// [`UserInfoResponse`], including any custom claims in its overflow map
    /// (UI-007).
    ///
    /// `expected_sub` is the `sub` of the validated ID Token the access token
    /// was issued alongside. It is required: §5.3.2 forbids using a UserInfo
    /// response whose `sub` has not been checked against it.
    ///
    /// # Errors
    ///
    /// - [`IdentityError::Configuration`] — an empty `access_token` or
    ///   `expected_sub`, or a non-https endpoint; no request is sent.
    /// - [`IdentityError::UserInfo`] — a non-2xx response (UI-004/005/006).
    /// - [`IdentityError::Http`] — a transport failure or over-large body.
    /// - [`IdentityError::Deserialization`] — a 2xx body that is not valid JSON.
    /// - [`IdentityError::UserInfoSubject`] — the `sub` could not be verified:
    ///   [`UserInfoSubjectError::Missing`] (no non-empty `sub`),
    ///   [`UserInfoSubjectError::Mismatch`] (a different `sub`, a token
    ///   substitution risk), or [`UserInfoSubjectError::Unverifiable`] (a signed
    ///   or encrypted `application/jwt` response; see the
    ///   [module docs](self#signed-or-encrypted-responses)).
    pub async fn fetch(&self, access_token: &str, expected_sub: &str) -> Result<UserInfoResponse> {
        // Require an https endpoint unless http was explicitly allowed.
        let scheme = self.userinfo_endpoint.to_ascii_lowercase();
        let scheme_ok =
            scheme.starts_with("https://") || (self.allow_http && scheme.starts_with("http://"));
        if !scheme_ok {
            return Err(IdentityError::Configuration(format!(
                "userinfo endpoint {:?} must use https (enable allow_http for development)",
                self.userinfo_endpoint
            )));
        }
        if access_token.is_empty() {
            return Err(IdentityError::Configuration(
                "access token is required".to_string(),
            ));
        }
        if expected_sub.is_empty() {
            return Err(IdentityError::Configuration(
                "expected_sub (the ID Token sub) is required".to_string(),
            ));
        }

        let response = self
            .http
            .get(&self.userinfo_endpoint)
            .timeout(self.timeout)
            .header(AUTHORIZATION, format!("Bearer {access_token}"))
            .header(ACCEPT, "application/json")
            .send()
            .await
            .map_err(|e| IdentityError::Http(format!("get {}: {e}", self.userinfo_endpoint)))?;

        // Capture status and headers before the body read consumes the response.
        let status = response.status();
        let www_authenticate = response
            .headers()
            .get(WWW_AUTHENTICATE)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let content_type = response
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let body = read_capped_body(response).await?;

        // Status before decode: a non-2xx response is an error. A
        // Bearer-protected resource describes the failure in WWW-Authenticate
        // (RFC 6750 §3, UI-004/005/006).
        if !status.is_success() {
            return Err(IdentityError::UserInfo {
                status: status.as_u16(),
                www_authenticate,
                body: body_snippet(&body),
            });
        }

        // A signed or encrypted UserInfo response is served as application/jwt
        // (§5.3.2). This client does not verify it, so its sub cannot be
        // checked: hand the body back, as received, for the caller to verify.
        if let Some(ct) = content_type.as_deref()
            && media_type_is_jwt(ct)
        {
            return Err(IdentityError::UserInfoSubject(
                UserInfoSubjectError::Unverifiable {
                    unverified_jwt: String::from_utf8_lossy(&body).into_owned(),
                },
            ));
        }

        let parse_error = |e: serde_json::Error| {
            IdentityError::Deserialization(format!(
                "parse userinfo response from {}: {e}",
                self.userinfo_endpoint
            ))
        };
        // The sub check runs on the raw claim, before the typed decode: an
        // absent, null, non-string or empty sub is Missing (§5.3.2), never a
        // Deserialization error, and a numeric sub is never coerced to a match.
        let claims: serde_json::Map<String, serde_json::Value> =
            serde_json::from_slice(&body).map_err(parse_error)?;
        if !matches!(claims.get("sub"), Some(serde_json::Value::String(sub)) if !sub.is_empty()) {
            return Err(IdentityError::UserInfoSubject(
                UserInfoSubjectError::Missing,
            ));
        }
        let userinfo: UserInfoResponse =
            serde_json::from_value(serde_json::Value::Object(claims)).map_err(parse_error)?;

        // Subject consistency (OIDC Core 1.0 §5.3.2): the UserInfo sub MUST
        // match the ID token sub to defend against token substitution.
        if userinfo.sub != expected_sub {
            return Err(IdentityError::UserInfoSubject(
                UserInfoSubjectError::Mismatch {
                    expected: expected_sub.to_string(),
                    actual: userinfo.sub,
                },
            ));
        }

        Ok(userinfo)
    }
}

/// Reports whether a `Content-Type` header value has the `application/jwt`
/// media type, ignoring any parameters (e.g. `application/jwt; charset=utf-8`)
/// and surrounding whitespace.
fn media_type_is_jwt(content_type: &str) -> bool {
    content_type
        .split(';')
        .next()
        .map(|mt| mt.trim().eq_ignore_ascii_case("application/jwt"))
        .unwrap_or(false)
}

/// Reads a response body in chunks, rejecting one that exceeds
/// [`MAX_BODY_BYTES`] before it is fully buffered.
async fn read_capped_body(mut response: reqwest::Response) -> Result<Vec<u8>> {
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|e| IdentityError::Http(format!("read userinfo response: {e}")))?
    {
        if body.len() + chunk.len() > MAX_BODY_BYTES {
            return Err(IdentityError::Http(format!(
                "userinfo response exceeds {MAX_BODY_BYTES} bytes"
            )));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// Returns a short, single-line view of an unexpected response body for error
/// messages.
fn body_snippet(body: &[u8]) -> String {
    const MAX: usize = 200;
    let text = String::from_utf8_lossy(body);
    let text = text.trim().replace('\n', " ");
    if text.chars().count() > MAX {
        format!("{}…", text.chars().take(MAX).collect::<String>())
    } else {
        text
    }
}

/// Builder for [`UserInfoClient`]. Obtain one via [`UserInfoClient::builder`].
#[derive(Default)]
pub struct UserInfoClientBuilder {
    http: Option<HttpClient>,
    userinfo_endpoint: Option<String>,
    timeout: Duration,
    allow_http: bool,
}

impl UserInfoClientBuilder {
    fn new() -> Self {
        Self::default()
    }

    /// Sets the UserInfo endpoint URL (required), typically the
    /// `userinfo_endpoint` from discovery metadata.
    pub fn userinfo_endpoint(mut self, endpoint: impl Into<String>) -> Self {
        self.userinfo_endpoint = Some(endpoint.into());
        self
    }

    /// Uses `client` for the request instead of a default [`reqwest::Client`],
    /// letting callers share a connection pool or supply custom transport
    /// configuration (see the UserInfo section of `spec/capabilities.md`).
    pub fn http_client(mut self, client: HttpClient) -> Self {
        self.http = Some(client);
        self
    }

    /// Bounds each request with a per-request timeout. A non-positive duration
    /// is ignored and the default (30s) is retained (see the UserInfo section
    /// of `spec/capabilities.md`).
    pub fn timeout(mut self, timeout: Duration) -> Self {
        if !timeout.is_zero() {
            self.timeout = timeout;
        }
        self
    }

    /// Permits an `http://` UserInfo endpoint, which is otherwise rejected.
    /// Intended for local development and integration tests against non-TLS
    /// providers; do not enable in production.
    pub fn allow_http(mut self, allow: bool) -> Self {
        self.allow_http = allow;
        self
    }

    /// Builds the [`UserInfoClient`].
    ///
    /// # Errors
    ///
    /// [`IdentityError::Configuration`] if `userinfo_endpoint` is missing or
    /// empty.
    pub fn build(self) -> Result<UserInfoClient> {
        let userinfo_endpoint = self.userinfo_endpoint.unwrap_or_default();
        if userinfo_endpoint.is_empty() {
            return Err(IdentityError::Configuration(
                "userinfo_endpoint is required".to_string(),
            ));
        }
        Ok(UserInfoClient {
            http: self.http.unwrap_or_else(crate::http::secure_client),
            userinfo_endpoint,
            timeout: if self.timeout.is_zero() {
                DEFAULT_TIMEOUT
            } else {
                self.timeout
            },
            allow_http: self.allow_http,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const STANDARD_CLAIMS: &str =
        include_str!("../../../spec/test-fixtures/userinfo/standard-claims.json");

    fn client(endpoint: &str) -> UserInfoClient {
        UserInfoClient::builder()
            .userinfo_endpoint(endpoint)
            .allow_http(true)
            .build()
            .unwrap()
    }

    // UI-001: fetch carries an Authorization: Bearer header and returns typed
    // standard claims.
    #[tokio::test]
    async fn fetch_sends_bearer_and_returns_typed_claims() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/userinfo"))
            .and(header("authorization", "Bearer at-xyz"))
            .and(header("accept", "application/json"))
            .respond_with(ResponseTemplate::new(200).set_body_string(STANDARD_CLAIMS))
            .mount(&server)
            .await;

        let resp = client(&format!("{}/userinfo", server.uri()))
            .fetch("at-xyz", "248289761001")
            .await
            .expect("fetch succeeds");

        assert_eq!(resp.sub, "248289761001");
        assert_eq!(resp.name.as_deref(), Some("Jane Doe"));
        assert_eq!(resp.email.as_deref(), Some("janedoe@example.com"));
        assert_eq!(resp.email_verified, Some(true));
        assert!(resp.address.is_some());
        assert_eq!(resp.updated_at, Some(1_700_000_000));
    }

    // UI-007: custom claims are reachable via claims(); standard stay typed.
    #[tokio::test]
    async fn fetch_preserves_custom_claims() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/userinfo"))
            .respond_with(ResponseTemplate::new(200).set_body_string(STANDARD_CLAIMS))
            .mount(&server)
            .await;

        let resp = client(&format!("{}/userinfo", server.uri()))
            .fetch("tok", "248289761001")
            .await
            .expect("fetch succeeds");

        assert_eq!(
            resp.claims().get("department").and_then(|v| v.as_str()),
            Some("Engineering")
        );
        assert!(!resp.claims().contains_key("email"));
    }

    // UI-002: subject validation passes when the sub matches.
    #[tokio::test]
    async fn matching_subject_succeeds() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/userinfo"))
            .respond_with(ResponseTemplate::new(200).set_body_string(STANDARD_CLAIMS))
            .mount(&server)
            .await;

        let resp = client(&format!("{}/userinfo", server.uri()))
            .fetch("tok", "248289761001")
            .await
            .expect("matching sub succeeds");
        assert_eq!(resp.sub, "248289761001");
    }

    // UI-003: a subject mismatch is a typed Mismatch carrying both subs.
    #[tokio::test]
    async fn mismatched_subject_errors() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/userinfo"))
            .respond_with(ResponseTemplate::new(200).set_body_string(STANDARD_CLAIMS))
            .mount(&server)
            .await;

        let err = client(&format!("{}/userinfo", server.uri()))
            .fetch("tok", "someone-else")
            .await
            .expect_err("mismatch must error");
        assert_eq!(
            err,
            IdentityError::UserInfoSubject(UserInfoSubjectError::Mismatch {
                expected: "someone-else".to_string(),
                actual: "248289761001".to_string(),
            })
        );
    }

    // UI-004: a 401 with a WWW-Authenticate challenge maps to a typed error
    // carrying the status and challenge.
    #[tokio::test]
    async fn handles_401_with_challenge() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/userinfo"))
            .respond_with(
                ResponseTemplate::new(401)
                    .insert_header("WWW-Authenticate", "Bearer error=\"invalid_token\"")
                    .set_body_string("unauthorized"),
            )
            .mount(&server)
            .await;

        let err = client(&format!("{}/userinfo", server.uri()))
            .fetch("bogus", "248289761001")
            .await
            .expect_err("401 must fail");
        match err {
            IdentityError::UserInfo {
                status,
                www_authenticate,
                ..
            } => {
                assert_eq!(status, 401);
                assert_eq!(
                    www_authenticate.as_deref(),
                    Some("Bearer error=\"invalid_token\"")
                );
            }
            other => panic!("expected UserInfo, got {other:?}"),
        }
    }

    // UI-005: a 403 maps to a typed error carrying the 403 status.
    #[tokio::test]
    async fn handles_403() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/userinfo"))
            .respond_with(ResponseTemplate::new(403).set_body_string("forbidden"))
            .mount(&server)
            .await;

        let err = client(&format!("{}/userinfo", server.uri()))
            .fetch("tok", "248289761001")
            .await
            .expect_err("403 must fail");
        match err {
            IdentityError::UserInfo { status, .. } => assert_eq!(status, 403),
            other => panic!("expected UserInfo, got {other:?}"),
        }
    }

    // UI-006: a 500 with a non-JSON body maps to a typed error carrying the
    // 500 status and a body snippet.
    #[tokio::test]
    async fn handles_500_non_json() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/userinfo"))
            .respond_with(ResponseTemplate::new(500).set_body_string("upstream boom"))
            .mount(&server)
            .await;

        let err = client(&format!("{}/userinfo", server.uri()))
            .fetch("tok", "248289761001")
            .await
            .expect_err("500 must fail");
        match err {
            IdentityError::UserInfo { status, body, .. } => {
                assert_eq!(status, 500);
                assert!(body.contains("upstream boom"), "body snippet: {body}");
            }
            other => panic!("expected UserInfo, got {other:?}"),
        }
    }

    // A 200 body without a non-empty string sub (absent, empty, null or any
    // non-string) is a typed Missing, never a Deserialization error. The number
    // is the expected sub's digits: it must not be coerced into a match.
    #[tokio::test]
    async fn missing_or_non_string_sub_is_missing() {
        for body in [
            r#"{"name":"No Sub"}"#,
            r#"{"sub":"","name":"Empty Sub"}"#,
            r#"{"sub":null,"name":"Null Sub"}"#,
            r#"{"sub":248289761001,"name":"Number Sub"}"#,
            r#"{"sub":true,"name":"Bool Sub"}"#,
            r#"{"sub":["248289761001"],"name":"Array Sub"}"#,
            r#"{"sub":{"id":"248289761001"},"name":"Object Sub"}"#,
        ] {
            let server = MockServer::start().await;
            Mock::given(method("GET"))
                .and(path("/userinfo"))
                .respond_with(ResponseTemplate::new(200).set_body_string(body))
                .mount(&server)
                .await;

            let err = client(&format!("{}/userinfo", server.uri()))
                .fetch("tok", "248289761001")
                .await
                .expect_err("missing sub must fail");
            assert_eq!(
                err,
                IdentityError::UserInfoSubject(UserInfoSubjectError::Missing),
                "body {body}"
            );
        }
    }

    // A signed (application/jwt) UserInfo response is Unverifiable: the body is
    // handed back exactly as received, and never printed by Debug or Display.
    #[tokio::test]
    async fn application_jwt_response_is_unverifiable() {
        const JWT: &str = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIyNDgyODk3NjEwMDEifQ.c2lnbmF0dXJl";
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/userinfo"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_raw(JWT.as_bytes(), "application/jwt; charset=utf-8"),
            )
            .mount(&server)
            .await;

        let err = client(&format!("{}/userinfo", server.uri()))
            .fetch("tok", "248289761001")
            .await
            .expect_err("application/jwt must be refused");
        assert_eq!(
            err,
            IdentityError::UserInfoSubject(UserInfoSubjectError::Unverifiable {
                unverified_jwt: JWT.to_string(),
            })
        );
        let IdentityError::UserInfoSubject(subject) = &err else {
            panic!("expected UserInfoSubject, got {err:?}");
        };
        assert_eq!(subject.unverified_jwt(), Some(JWT));
        for rendered in [
            format!("{err:?}"),
            format!("{err}"),
            format!("{subject:?}"),
            format!("{subject}"),
        ] {
            assert!(!rendered.contains(JWT), "JWT leaked: {rendered}");
            assert!(!rendered.contains("eyJ"), "JWT leaked: {rendered}");
        }
        assert_eq!(
            format!("{subject:?}"),
            r#"Unverifiable { unverified_jwt: "<redacted>" }"#
        );
    }

    // Only Unverifiable carries a JWT.
    #[test]
    fn unverified_jwt_is_none_for_other_variants() {
        assert_eq!(UserInfoSubjectError::Missing.unverified_jwt(), None);
        let mismatch = UserInfoSubjectError::Mismatch {
            expected: "a".to_string(),
            actual: "b".to_string(),
        };
        assert_eq!(mismatch.unverified_jwt(), None);
    }

    // Each variant's Display text is pinned exactly, both bare and wrapped in
    // IdentityError; the Unverifiable text never carries the JWT.
    #[test]
    fn subject_error_display_text_per_variant() {
        let cases = [
            (
                UserInfoSubjectError::Missing,
                "UserInfo response has no sub claim",
            ),
            (
                UserInfoSubjectError::Mismatch {
                    expected: "victim".to_string(),
                    actual: "attacker".to_string(),
                },
                r#"UserInfo sub mismatch: expected "victim", got "attacker""#,
            ),
            (
                UserInfoSubjectError::Unverifiable {
                    unverified_jwt: "eyJhbGciOiJub25lIn0.eyJzdWIiOiJ4In0.".to_string(),
                },
                "UserInfo sub cannot be verified: the response is a signed or encrypted JWT (application/jwt)",
            ),
        ];
        for (subject, want) in cases {
            assert_eq!(subject.to_string(), want);
            assert_eq!(
                IdentityError::UserInfoSubject(subject).to_string(),
                format!("userinfo subject error: {want}")
            );
        }
    }

    // An empty expected_sub is refused before any request is sent.
    #[tokio::test]
    async fn empty_expected_sub_is_rejected_before_request() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/userinfo"))
            .respond_with(ResponseTemplate::new(200).set_body_string(STANDARD_CLAIMS))
            .mount(&server)
            .await;

        let err = client(&format!("{}/userinfo", server.uri()))
            .fetch("tok", "")
            .await
            .expect_err("empty expected_sub must fail");
        assert!(matches!(err, IdentityError::Configuration(_)), "{err:?}");
        let received = server.received_requests().await.unwrap_or_default();
        assert_eq!(received.len(), 0, "no request may be sent");
    }

    // spec/capabilities.md (UserInfo): a custom http client is used and a
    // short timeout bounds a slow endpoint.
    #[tokio::test]
    async fn timeout_bounds_slow_endpoint() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/userinfo"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_string(STANDARD_CLAIMS)
                    .set_delay(Duration::from_secs(2)),
            )
            .mount(&server)
            .await;

        let custom = reqwest::Client::builder().build().unwrap();
        let client = UserInfoClient::builder()
            .userinfo_endpoint(format!("{}/userinfo", server.uri()))
            .http_client(custom)
            .timeout(Duration::from_millis(50))
            .allow_http(true)
            .build()
            .unwrap();

        let err = client
            .fetch("tok", "248289761001")
            .await
            .expect_err("slow endpoint times out");
        assert!(matches!(err, IdentityError::Http(_)), "{err:?}");
    }

    // The builder requires a userinfo endpoint.
    #[test]
    fn builder_requires_endpoint() {
        assert!(matches!(
            UserInfoClient::builder().build(),
            Err(IdentityError::Configuration(_))
        ));
    }

    // An empty access token is rejected before any request is sent.
    #[tokio::test]
    async fn empty_access_token_is_rejected() {
        let err = UserInfoClient::builder()
            .userinfo_endpoint("https://issuer.example/userinfo")
            .build()
            .unwrap()
            .fetch("", "248289761001")
            .await
            .expect_err("empty token must fail");
        assert!(matches!(err, IdentityError::Configuration(_)), "{err:?}");
    }

    // The default (https-only) gate rejects an http endpoint.
    #[tokio::test]
    async fn https_required_by_default() {
        let err = UserInfoClient::builder()
            .userinfo_endpoint("http://insecure.example/userinfo")
            .build()
            .unwrap()
            .fetch("tok", "248289761001")
            .await
            .expect_err("http endpoint must be rejected");
        assert!(matches!(err, IdentityError::Configuration(_)), "{err:?}");
    }
}
