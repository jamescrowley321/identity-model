//! Integration test for the ID-Token profile (`validate_id_token`) against a
//! real provider.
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
//! `.env.node-oidc` profile the Makefile sources). If `TEST_DISCO_ADDRESS` is
//! unset the test fails.
//!
//! What it proves (`validate_id_token_end_to_end`, OIDC Core §3.1.3.7):
//! a genuine ID Token is minted through a real authorization-code + PKCE flow
//! (headless devInteractions, no browser), requesting a `nonce` and a
//! `max_age`, then [`validate_id_token`] enforces the full profile end-to-end:
//!
//! * base profile — signature (live discovery → JWKS), `iss`, `aud`, `exp` and
//!   the required `sub` — validate on the real claim set;
//! * the same real ID Token is rejected when validated for a different
//!   `client_id` ([`IdentityError::AudienceMismatch`]);
//! * the profile check on the real claim set without a `client_id` is
//!   [`IdentityError::IdTokenClientIdRequired`], even when every `aud` value
//!   is trusted (§3.1.3.7 step 3);
//! * the `nonce` binds in its three cases: the nonce sent, a refresh with the
//!   original nonce, and (rejected with [`IdentityError::NonceMismatch`]) a
//!   wrong nonce, no nonce sent, or a refresh with another nonce; an empty
//!   nonce is [`IdentityError::IdTokenNonceRequired`];
//! * `max_age`/`auth_time` freshness holds on the real `auth_time`;
//! * the code-flow (token-endpoint) ID Token is accepted with the issued
//!   access token whether or not it carries `at_hash` (§3.1.3.6). A present
//!   `at_hash` binds (a tampered access token is rejected); an absent one is
//!   rejected only when the access token is marked as issued with the ID Token.

use std::collections::HashMap;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rs_identity_model::{
    DiscoveryClient, IdTokenNonce, IdTokenValidationOptions, IdentityError, JwksClient,
    PkceChallenge, StateError, TokenClient, ValidationOptions, authorization_url,
    validate_id_token, validate_id_token_claims, validate_state, validate_token_with_jwks,
};
use serde_json::Value;

use crate::common::authcode::follow_to_callback;
use crate::common::env::{env_nonempty, fail_live_prerequisite, issuer_from_env};

/// A fixed nonce/max_age sent on the authorization request so the OP echoes a
/// `nonce` and an `auth_time` into the minted ID Token, exercising the
/// §3.1.3.7 nonce (step 11) and max_age/auth_time (step 12) bindings on a real
/// token.
const LIVE_NONCE: &str = "live-rs-id-token-nonce-4d1f7a";
const LIVE_MAX_AGE: i64 = 3600;

/// Reads an ID Token's JOSE-header `alg` WITHOUT verifying — the token has
/// already been validated by [`validate_id_token`] when this is called.
fn header_alg(id_token: &str) -> Option<String> {
    let header = id_token.split('.').next()?;
    let bytes = URL_SAFE_NO_PAD.decode(header).ok()?;
    let value: Value = serde_json::from_slice(&bytes).ok()?;
    value.get("alg")?.as_str().map(str::to_owned)
}

/// Decodes an ID Token's payload claims WITHOUT verifying — only to branch on
/// the presence of `nonce`/`auth_time`/`at_hash`.
fn decode_payload(id_token: &str) -> Value {
    let payload = id_token
        .split('.')
        .nth(1)
        .expect("compact JWS has a payload segment");
    let bytes = URL_SAFE_NO_PAD
        .decode(payload)
        .expect("decode ID Token payload");
    serde_json::from_slice(&bytes).expect("parse ID Token payload JSON")
}

// ── Headless devInteractions auth-code + PKCE flow ──────────────────────────
//
// The cookie jar and redirect follower live in `common::authcode`; this file
// adds the login/consent legs with the `nonce` + `max_age` this test needs.

/// Runs the full headless auth-code + PKCE flow and returns the callback URL
/// carrying the authorization `code`. A provider without headless
/// devInteractions fails the test (the `None` arm is unreachable).
async fn drive_auth_code_flow(
    http: &reqwest::Client,
    authorization_endpoint: &str,
    client_id: &str,
    redirect_uri: &str,
    pkce: &PkceChallenge,
    state: &str,
) -> Option<String> {
    let mut cookies = HashMap::new();
    // The authorize request is the library's own builder (ACG-007).
    let auth_url = authorization_url(authorization_endpoint, client_id, redirect_uri)
        .scope("openid profile email")
        .state(state)
        .pkce(pkce)
        .nonce(LIVE_NONCE)
        .extra_param("max_age", &LIVE_MAX_AGE.to_string())
        .build()
        .expect("build authorize URL");

    let (landed, status, mut callback) =
        follow_to_callback(http, &mut cookies, http.get(auth_url), redirect_uri)
            .await
            .expect("authorize leg");

    if callback.is_none() {
        let auth_path = url::Url::parse(authorization_endpoint)
            .map(|u| u.path().to_string())
            .unwrap_or_default();
        // A >=400 rendered AT the authorization endpoint itself is a real
        // regression (unknown client_id, redirect mismatch), never a skip.
        assert!(
            !((status.is_client_error() || status.is_server_error()) && landed.path() == auth_path),
            "authorization endpoint rejected the request: {status} at {landed}"
        );
        // Providers without node-oidc's devInteractions redirect to a real
        // browser login UI; the node-oidc make target always has them, so fail.
        if status.is_client_error()
            || status.is_server_error()
            || !landed.path().contains("/interaction/")
        {
            fail_live_prerequisite(&format!(
                "provider has no devInteractions (landed on {landed} with {status}); headless flow unavailable"
            ));
            return None;
        }
        // devInteractions login: one endpoint dispatches on `prompt`.
        let login = http.post(landed.clone()).form(&[
            ("prompt", "login"),
            ("login", "test-user"),
            ("password", "test"),
        ]);
        let (after_login, status, cb) = follow_to_callback(http, &mut cookies, login, redirect_uri)
            .await
            .expect("login leg");
        assert!(
            cb.is_some() || !(status.is_client_error() || status.is_server_error()),
            "login failed: {status} at {after_login}"
        );
        callback = cb;
        if callback.is_none() && after_login.path().contains("/interaction/") {
            let consent = http
                .post(after_login.clone())
                .form(&[("prompt", "consent")]);
            let (after_consent, status, cb) =
                follow_to_callback(http, &mut cookies, consent, redirect_uri)
                    .await
                    .expect("consent leg");
            assert!(
                cb.is_some() || !(status.is_client_error() || status.is_server_error()),
                "consent failed: {status} at {after_consent}"
            );
            callback = cb;
        }
    }
    callback
}

// OIDC Core §3.1.3.7 end-to-end: mint a real ID Token via a headless auth-code +
// PKCE flow, then validate it (and its nonce/aud/max_age bindings) through the
// public `validate_id_token` entry point against the live provider.
#[tokio::test]
#[ignore = "requires a running OIDC provider (make infra-up); run via cargo test -- --ignored"]
async fn validate_id_token_end_to_end() {
    let Some(issuer) = issuer_from_env() else {
        fail_live_prerequisite(
            "TEST_DISCO_ADDRESS unset; run `make infra-up` and source .env.node-oidc",
        );
        return;
    };
    let Some(client_id) = env_nonempty("TEST_PKCE_PUBLIC_CLIENT_ID") else {
        fail_live_prerequisite("TEST_PKCE_PUBLIC_CLIENT_ID unset for this provider profile");
        return;
    };
    let Some(redirect_uri) = env_nonempty("TEST_REDIRECT_URI") else {
        fail_live_prerequisite("TEST_REDIRECT_URI unset for this provider profile");
        return;
    };

    let allow_http = issuer.starts_with("http://");
    let discovery = DiscoveryClient::builder()
        .allow_http(allow_http)
        .timeout(Duration::from_secs(5))
        .build();
    let meta = match discovery.discover(&issuer).await {
        Ok(meta) => meta,
        Err(e) => {
            fail_live_prerequisite(&format!(
                "provider not reachable at {issuer} (run `make infra-up`): {e}"
            ));
            return;
        }
    };
    assert!(
        !meta.authorization_endpoint.is_empty(),
        "discovery returned empty authorization_endpoint"
    );
    assert!(
        !meta.jwks_uri.is_empty(),
        "discovery returned empty jwks_uri"
    );
    assert!(
        !meta.token_endpoint.is_empty(),
        "discovery returned empty token_endpoint"
    );

    // --- Mint a real ID Token through the headless auth-code + PKCE flow. ---
    let pkce = PkceChallenge::generate().expect("generate PKCE challenge");
    let state = PkceChallenge::generate()
        .expect("generate state entropy")
        .code_verifier;
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(10))
        .build()
        .expect("build flow http client");

    let Some(callback) = drive_auth_code_flow(
        &http,
        &meta.authorization_endpoint,
        &client_id,
        &redirect_uri,
        &pkce,
        &state,
    )
    .await
    else {
        return; // unreachable: fail_live_prerequisite panicked
    };

    let callback = url::Url::parse(&callback).expect("parse callback URL");
    let params: HashMap<_, _> = callback.query_pairs().collect();
    assert!(
        !params.contains_key("error"),
        "authorization error at callback: {callback}"
    );
    // The library's constant-time state check (ACG-009).
    let received_state = params.get("state").map(AsRef::as_ref).unwrap_or_default();
    validate_state(received_state, &state).expect("callback state matches the request");
    assert_eq!(
        validate_state(received_state, &format!("{state}x")),
        Err(IdentityError::State(StateError::Mismatch)),
        "another request's state must not match"
    );
    let code = params.get("code").expect("callback carried no code");

    let token = TokenClient::builder()
        .client_id(client_id.clone())
        .token_endpoint(meta.token_endpoint.clone())
        .allow_http(allow_http)
        .timeout(Duration::from_secs(5))
        .build()
        .expect("build public token client")
        .exchange_code(code, &redirect_uri, Some(&pkce.code_verifier))
        .await
        .expect("authorization-code exchange with PKCE verifier");

    let id_token = token
        .id_token
        .as_deref()
        .filter(|t| !t.is_empty())
        .expect("openid-scoped code exchange returned no id_token");
    let payload = decode_payload(id_token);

    let jwks = JwksClient::builder()
        .allow_http(allow_http)
        .timeout(Duration::from_secs(5))
        .build();

    // The nonce argument matching the minted token: the nonce sent, or none
    // when the OP did not echo it (the nonce block below then skips).
    let live_nonce = if payload.get("nonce").is_some() {
        IdTokenNonce::Sent(LIVE_NONCE.into())
    } else {
        IdTokenNonce::NotSent
    };

    // --- Base profile: signature + iss/aud/exp + required sub. ---
    let base = ValidationOptions::builder()
        .issuer(meta.issuer.as_str())
        .audience(client_id.as_str())
        .build();
    let profile = IdTokenValidationOptions::builder()
        .client_id(client_id.as_str())
        .build();
    let claims = validate_id_token(
        id_token,
        &jwks,
        &meta.jwks_uri,
        &base,
        &profile,
        &live_nonce,
    )
    .await
    .unwrap_or_else(|e| panic!("validate live ID Token: {e}"));
    assert!(
        claims.subject.as_deref().is_some_and(|s| !s.is_empty()),
        "validated ID Token is missing the required sub claim"
    );
    assert_eq!(
        claims.issuer.as_deref(),
        Some(meta.issuer.as_str()),
        "validated ID Token issuer mismatch"
    );
    assert!(
        claims.audience.contains(&client_id),
        "validated ID Token aud does not contain the client_id"
    );

    // --- §3.1.3.7 step 2: no OP issuer (unset, empty or blank) is a typed
    // configuration error, never "accept any iss"; a different issuer is
    // rejected by the iss check. ---
    for (what, no_issuer) in [
        ("omitted", ValidationOptions::builder()),
        ("empty", ValidationOptions::builder().issuer("")),
        ("blank", ValidationOptions::builder().issuer("  ")),
    ] {
        let base = no_issuer.audience(client_id.as_str()).build();
        let err = validate_id_token(
            id_token,
            &jwks,
            &meta.jwks_uri,
            &base,
            &profile,
            &live_nonce,
        )
        .await
        .expect_err("ID Token validation without an OP issuer must be refused");
        assert_eq!(err, IdentityError::IdTokenIssuerRequired, "{what} issuer");
    }
    let other_issuer = format!("{}/other", meta.issuer);
    let wrong_iss_base = ValidationOptions::builder()
        .issuer(other_issuer.as_str())
        .audience(client_id.as_str())
        .build();
    let err = validate_id_token(
        id_token,
        &jwks,
        &meta.jwks_uri,
        &wrong_iss_base,
        &profile,
        &live_nonce,
    )
    .await
    .expect_err("ID Token must be rejected for a different issuer");
    assert!(
        matches!(&err, IdentityError::IssuerMismatch { expected, .. } if *expected == other_issuer),
        "err = {err:?}, want IssuerMismatch"
    );

    // --- The same real ID Token is rejected for a different client_id. ---
    let wrong_aud_base = ValidationOptions::builder()
        .issuer(meta.issuer.as_str())
        .audience("some-other-audience")
        .build();
    let err = validate_id_token(
        id_token,
        &jwks,
        &meta.jwks_uri,
        &wrong_aud_base,
        &profile,
        &live_nonce,
    )
    .await
    .expect_err("ID Token must be rejected for a different audience");
    assert!(
        matches!(&err, IdentityError::AudienceMismatch { expected: Some(expected), .. } if expected == "some-other-audience"),
        "err = {err:?}, want AudienceMismatch"
    );

    // --- RFC 7519 §4.1.3 (JWT-019): base validation with no expected
    //     audience rejects the real token, whose aud names the RP, instead of
    //     skipping the check; it passes once the audience is named. ID Token
    //     validation with the client_id on the profile only still passes: the
    //     client_id becomes the base audience. ---
    let no_aud_base = ValidationOptions::builder()
        .issuer(meta.issuer.as_str())
        .build();
    let err = validate_token_with_jwks(id_token, &jwks, &meta.jwks_uri, &no_aud_base)
        .await
        .expect_err("a token naming an audience is rejected when none is expected");
    assert_eq!(
        err,
        IdentityError::AudienceMismatch {
            expected: None,
            actual: claims.audience.values().to_vec(),
        }
    );
    validate_token_with_jwks(id_token, &jwks, &meta.jwks_uri, &base)
        .await
        .unwrap_or_else(|e| panic!("validate with the RP as audience: {e}"));
    validate_id_token(
        id_token,
        &jwks,
        &meta.jwks_uri,
        &no_aud_base,
        &profile,
        &live_nonce,
    )
    .await
    .unwrap_or_else(|e| panic!("validate live ID Token, client_id on the profile only: {e}"));

    // --- §3.1.3.7 step 3 (IDT-020, #1210): the profile check on the real
    //     claim set needs a client_id. Trusting every real aud value without
    //     one is a typed configuration error, never an accept; with the
    //     client_id the same claims validate. ---
    let header_alg = header_alg(id_token);
    let trusted_only = IdTokenValidationOptions::builder()
        .trusted_audiences(claims.audience.values().to_vec())
        .build();
    assert_eq!(
        validate_id_token_claims(&claims, header_alg.as_deref(), &trusted_only, &live_nonce),
        Err(IdentityError::IdTokenClientIdRequired),
        "trusted audiences without a client_id must be refused"
    );
    validate_id_token_claims(&claims, header_alg.as_deref(), &profile, &live_nonce)
        .unwrap_or_else(|e| panic!("profile check on the live claims with the client_id: {e}"));

    // --- nonce binding, the three cases (only if the OP echoed the
    //     requested nonce): sent (§3.1.3.7 step 11), none sent (§2) and a
    //     refresh with the original (§12.2); an empty nonce is refused. ---
    if payload.get("nonce").and_then(Value::as_str).is_some() {
        let bound = validate_id_token(
            id_token,
            &jwks,
            &meta.jwks_uri,
            &base,
            &profile,
            &IdTokenNonce::Sent(LIVE_NONCE.into()),
        )
        .await
        .expect("matching nonce validates on the real ID Token");
        assert_eq!(
            bound.nonce.as_deref(),
            Some(LIVE_NONCE),
            "validated ID Token nonce mismatch"
        );
        validate_id_token(
            id_token,
            &jwks,
            &meta.jwks_uri,
            &base,
            &profile,
            &IdTokenNonce::Refresh(LIVE_NONCE.into()),
        )
        .await
        .expect("a refresh with the original nonce validates on the real ID Token");

        for (what, nonce, want) in [
            (
                "a wrong nonce",
                IdTokenNonce::Sent("not-the-nonce-we-sent".into()),
                IdentityError::NonceMismatch,
            ),
            (
                "no nonce sent",
                IdTokenNonce::NotSent,
                IdentityError::NonceMismatch,
            ),
            (
                "a refresh with another nonce",
                IdTokenNonce::Refresh("not-the-original".into()),
                IdentityError::NonceMismatch,
            ),
            (
                "an empty nonce",
                IdTokenNonce::Sent(String::new()),
                IdentityError::IdTokenNonceRequired,
            ),
            (
                "an empty refresh original",
                IdTokenNonce::Refresh(String::new()),
                IdentityError::IdTokenNonceRequired,
            ),
        ] {
            let err = validate_id_token(id_token, &jwks, &meta.jwks_uri, &base, &profile, &nonce)
                .await
                .expect_err(what);
            assert_eq!(err, want, "{what}");
        }
    } else {
        eprintln!("SKIP(nonce): OP did not echo the requested nonce into the ID Token");
    }

    // --- max_age/auth_time freshness (only if the OP included auth_time). ---
    if payload.get("auth_time").is_some() {
        let with_max_age = IdTokenValidationOptions::builder()
            .client_id(client_id.as_str())
            .max_age(LIVE_MAX_AGE)
            .build();
        let fresh = validate_id_token(
            id_token,
            &jwks,
            &meta.jwks_uri,
            &base,
            &with_max_age,
            &live_nonce,
        )
        .await
        .expect("a just-minted auth_time is within max_age");
        assert!(
            fresh.get("auth_time").is_some(),
            "validated ID Token missing auth_time under a max_age check"
        );
    } else {
        eprintln!("SKIP(max_age): OP did not include auth_time in the ID Token");
    }

    // --- at_hash for a token-endpoint ID Token: OPTIONAL (§3.1.3.6), so the
    //     access token is marked as not issued with the ID Token and at_hash
    //     binds only when present. Marked as issued with it (the default),
    //     at_hash is required (§3.2.2.10, §3.3.2.11). ---
    let access_token = token.access_token.as_str();
    assert!(
        !access_token.is_empty(),
        "the code flow returned no access_token"
    );
    let at_hash_opts = |access_token: String, issued_with_id_token: bool| {
        IdTokenValidationOptions::builder()
            .client_id(client_id.as_str())
            .access_token(access_token)
            .access_token_issued_with_id_token(issued_with_id_token)
            .build()
    };
    validate_id_token(
        id_token,
        &jwks,
        &meta.jwks_uri,
        &base,
        &at_hash_opts(access_token.to_string(), false),
        &live_nonce,
    )
    .await
    .expect("the issued access token validates with or without an at_hash");

    let required = at_hash_opts(access_token.to_string(), true);
    if payload.get("at_hash").is_some() {
        let err = validate_id_token(
            id_token,
            &jwks,
            &meta.jwks_uri,
            &base,
            &at_hash_opts(format!("{access_token}tampered"), false),
            &live_nonce,
        )
        .await
        .expect_err("a tampered access token must fail the at_hash check");
        assert_eq!(
            err,
            IdentityError::TokenHashMismatch {
                claim: "at_hash".into()
            }
        );
        validate_id_token(
            id_token,
            &jwks,
            &meta.jwks_uri,
            &base,
            &required,
            &live_nonce,
        )
        .await
        .expect("a present, correct at_hash satisfies the presence requirement");
    } else {
        let err = validate_id_token(
            id_token,
            &jwks,
            &meta.jwks_uri,
            &base,
            &required,
            &live_nonce,
        )
        .await
        .expect_err("an absent at_hash must fail when it is required");
        assert_eq!(
            err,
            IdentityError::MissingClaim {
                claim: "at_hash".into()
            }
        );
    }
}
