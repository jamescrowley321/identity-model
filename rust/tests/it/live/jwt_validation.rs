//! Integration test for JWT validation against a real provider.
//!
//! `#[ignore]`-gated so a bare `cargo test` (no provider up) stays green. The
//! `integration-tests-rust` CI job boots the local `infra/` node-oidc-provider
//! (`:9010`), runs the unit suite, then runs these with
//! `cargo test -- --ignored` via `make test-integration-rust` (a missing prerequisite fails).
//!
//! Run locally:
//!
//! ```text
//! make infra-up
//! make test-integration-rust      # or: cd rust && cargo test -- --ignored
//! make infra-down
//! ```
//!
//! Provider selection follows the shared `TEST_*` convention (the
//! `.env.node-oidc` profile the Makefile sources). `TEST_DISCO_ADDRESS` is the
//! full discovery-document URL; the issuer is that URL minus the
//! `/.well-known/openid-configuration` suffix, and `jwks_uri` is resolved from
//! the fetched discovery document. If `TEST_DISCO_ADDRESS` is unset the test
//! fails.
//!
//! What it proves:
//!
//! * `client_credentials_validate_and_tamper` (AC-9, JWT-001/009):
//!   acquires a real access token via the client-credentials grant (raw
//!   `client_secret_basic` POST — the `TokenClient` builder lands in R4.5),
//!   validates it end-to-end (discovery → JWKS → `validate_token_with_jwks`),
//!   then confirms a tampered copy is rejected. The local provider issues the
//!   client-credentials access token as an RS256 JWT signed by its published
//!   JWKS (see `infra/node-oidc-provider/provider.js`: the `urn:test:api`
//!   resource sets `accessTokenFormat: "jwt"`), so happy-path validation
//!   genuinely verifies against the live key set.
//! * `forced_refresh_against_live_jwks` (JWT-001/010): signs a token
//!   with the shared fixture key whose `kid` the provider does not publish, so
//!   key resolution must force one JWKS refresh and ultimately surface
//!   [`IdentityError::KeyNotFound`], mirroring the Go reference
//!   (`go/pkg/jwt/jwt_integration_test.go`).
//! * `access_token_typ_against_live_provider` (JWT-016, RFC 9701 §8.1): the
//!   provider's real client-credentials access token carries `typ` `at+jwt`
//!   and validates, while a token whose `typ` names a Logout Token is refused
//!   with [`IdentityError::AccessTokenType`] before its unpublished `kid`
//!   drives a live JWKS refresh (it would otherwise surface `KeyNotFound`).
//!   The provider cannot mint a token with a foreign `typ`, so that one is
//!   signed with the fixture key.

use jsonwebtoken::{Algorithm, Header};
use rs_identity_model::{AccessTokenTypeKind, IdentityError, JwksClient, ValidationOptions};
use serde_json::json;
use std::time::Duration;

use crate::common::env::{
    access_token_audience, env_nonempty, fail_live_prerequisite, issuer_from_env,
};
use crate::common::fixtures::{FIXTURE_KID, signing_key};
use crate::common::live::{client_credentials_token, discover_or_fail};

// AC-9 / JWT-001 / JWT-009: acquire a real client-credentials token, validate it
// end-to-end against the live JWKS, then confirm a tampered copy is rejected.
#[tokio::test]
#[ignore = "requires a running OIDC provider (make infra-up); run via cargo test -- --ignored"]
async fn client_credentials_validate_and_tamper() {
    let Some(issuer) = issuer_from_env() else {
        fail_live_prerequisite(
            "TEST_DISCO_ADDRESS unset; run `make infra-up` and source .env.node-oidc",
        );
        return;
    };
    let (Some(client_id), Some(client_secret)) = (
        env_nonempty("TEST_CLIENT_ID"),
        env_nonempty("TEST_CLIENT_SECRET"),
    ) else {
        fail_live_prerequisite("TEST_CLIENT_ID/TEST_CLIENT_SECRET unset for this provider profile");
        return;
    };

    let allow_http = issuer.starts_with("http://");
    let Some(meta) = discover_or_fail(&issuer, allow_http).await else {
        return;
    };
    assert!(
        !meta.token_endpoint.is_empty(),
        "discovery returned empty token_endpoint"
    );
    assert!(
        !meta.jwks_uri.is_empty(),
        "discovery returned empty jwks_uri"
    );

    let token = client_credentials_token(&meta.token_endpoint, &client_id, &client_secret).await;

    let jwks = JwksClient::builder()
        .allow_http(allow_http)
        .timeout(Duration::from_secs(5))
        .build();

    // Happy path: the provider-signed access token verifies against the live
    // JWKS and passes issuer/aud/exp/iat validation. The audience is the
    // provider's resource indicator (access_token_audience); base validation
    // rejects a token naming an audience when none is expected (JWT-019).
    let options = ValidationOptions::builder()
        .issuer(meta.issuer.as_str())
        .audience(access_token_audience())
        .build();
    let claims =
        rs_identity_model::validate_token_with_jwks(&token, &jwks, &meta.jwks_uri, &options)
            .await
            .unwrap_or_else(|e| panic!("validate live client-credentials token: {e}"));
    assert!(claims.expiry.is_some(), "validated token missing exp");

    // Tamper path (JWT-009): flipping the final signature character must fail
    // verification against the same live key set.
    let (head, sig) = token.rsplit_once('.').expect("three segments");
    let last = sig.chars().last().expect("non-empty signature");
    let swapped = if last == 'A' { 'B' } else { 'A' };
    let tampered = format!("{head}.{}{swapped}", &sig[..sig.len() - 1]);
    let err =
        rs_identity_model::validate_token_with_jwks(&tampered, &jwks, &meta.jwks_uri, &options)
            .await
            .expect_err("tampered token must be rejected");
    assert_eq!(err, IdentityError::SignatureInvalid);
}

// JWT-001 / JWKS-004: discover the live provider, fetch its real JWKS, then
// validate a token whose kid the provider does not publish. Key resolution must
// force one JWKS refresh and surface KeyNotFound against the live endpoint.
#[tokio::test]
#[ignore = "requires a running OIDC provider (make infra-up); run via cargo test -- --ignored"]
async fn forced_refresh_against_live_jwks() {
    let Some(issuer) = issuer_from_env() else {
        fail_live_prerequisite(
            "TEST_DISCO_ADDRESS unset; run `make infra-up` and source .env.node-oidc",
        );
        return;
    };

    // Local fixtures serve plain HTTP; allow it for http:// issuers only.
    let allow_http = issuer.starts_with("http://");

    let Some(meta) = discover_or_fail(&issuer, allow_http).await else {
        return;
    };
    assert!(
        !meta.jwks_uri.is_empty(),
        "discovery returned empty jwks_uri"
    );

    let jwks = JwksClient::builder()
        .allow_http(allow_http)
        .timeout(Duration::from_secs(5))
        .build();

    // Prime the cache with the provider's real key set so resolution of our
    // unknown kid genuinely exercises the forced-refresh path (JWKS-004).
    let set = jwks
        .fetch(&meta.jwks_uri)
        .await
        .unwrap_or_else(|e| panic!("fetch({}): {e}", meta.jwks_uri));
    assert!(!set.keys().is_empty(), "provider returned no keys");
    assert!(
        set.resolve_key(FIXTURE_KID).is_err(),
        "provider unexpectedly publishes the fixture kid; test premise invalid"
    );

    // Sign a well-formed RS256 token with the fixture key (kid=test-key-1).
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock before epoch")
        .as_secs() as i64;
    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some(FIXTURE_KID.to_string());
    let claims = json!({
        "iss": issuer.clone(),
        "sub": "integration-subject",
        "aud": "integration-client",
        "exp": now + 3600,
        "iat": now,
    });
    let token = jsonwebtoken::encode(&header, &claims, &signing_key()).expect("sign token");

    // The unknown kid drives a forced JWKS refresh; the key is still absent, so
    // validation surfaces KeyNotFound before any claim check runs.
    let options = ValidationOptions::builder().issuer(issuer.as_str()).build();
    let err = validate_expecting_err(&token, &jwks, &meta.jwks_uri, &options).await;
    match err {
        IdentityError::KeyNotFound(_) => {}
        other => panic!("err = {other:?}, want KeyNotFound after live forced refresh"),
    }
}

async fn validate_expecting_err(
    token: &str,
    jwks: &JwksClient,
    jwks_uri: &str,
    options: &ValidationOptions,
) -> IdentityError {
    rs_identity_model::validate_token_with_jwks(token, jwks, jwks_uri, options)
        .await
        .expect_err("validation must fail for an unpublished kid")
}

// JWT-016 (RFC 9701 §8.1): the live at+jwt access token validates; a token
// whose typ names a Logout Token is refused before any live JWKS refresh.
#[tokio::test]
#[ignore = "requires a running OIDC provider (make infra-up); run via cargo test -- --ignored"]
async fn access_token_typ_against_live_provider() {
    let Some(issuer) = issuer_from_env() else {
        fail_live_prerequisite(
            "TEST_DISCO_ADDRESS unset; run `make infra-up` and source .env.node-oidc",
        );
        return;
    };
    let (Some(client_id), Some(client_secret)) = (
        env_nonempty("TEST_CLIENT_ID"),
        env_nonempty("TEST_CLIENT_SECRET"),
    ) else {
        fail_live_prerequisite("TEST_CLIENT_ID/TEST_CLIENT_SECRET unset for this provider profile");
        return;
    };
    let allow_http = issuer.starts_with("http://");
    let Some(meta) = discover_or_fail(&issuer, allow_http).await else {
        return;
    };
    let jwks = JwksClient::builder()
        .allow_http(allow_http)
        .timeout(Duration::from_secs(5))
        .build();
    let options = ValidationOptions::builder()
        .issuer(meta.issuer.as_str())
        .audience(access_token_audience())
        .build();

    let token = client_credentials_token(&meta.token_endpoint, &client_id, &client_secret).await;
    let header = jsonwebtoken::decode_header(&token).expect("live access token header");
    assert_eq!(header.typ.as_deref(), Some("at+jwt"));
    rs_identity_model::validate_token_with_jwks(&token, &jwks, &meta.jwks_uri, &options)
        .await
        .unwrap_or_else(|e| panic!("validate live at+jwt access token: {e}"));

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock before epoch")
        .as_secs() as i64;
    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some(FIXTURE_KID.to_string());
    header.typ = Some("logout+jwt".to_string());
    let claims = json!({
        "iss": meta.issuer.clone(),
        "sub": "integration-subject",
        "aud": access_token_audience(),
        "exp": now + 3600,
        "iat": now,
    });
    let logout_typed = jsonwebtoken::encode(&header, &claims, &signing_key()).expect("sign token");
    let err =
        rs_identity_model::validate_token_with_jwks(&logout_typed, &jwks, &meta.jwks_uri, &options)
            .await
            .expect_err("logout+jwt is not an access token");
    assert_eq!(
        err,
        IdentityError::AccessTokenType(AccessTokenTypeKind::Logout)
    );
}
