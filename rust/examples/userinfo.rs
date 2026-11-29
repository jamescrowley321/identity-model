//! Example: acquire a token, then fetch and validate the UserInfo response.
//!
//! The issuer is taken from `ISSUER`, or derived from `TEST_DISCO_ADDRESS`
//! (the `.env.node-oidc` profile) by trimming the
//! `/.well-known/openid-configuration` suffix. The `userinfo_endpoint` is
//! resolved from the discovery document. Credentials come from `TEST_CLIENT_ID`
//! / `TEST_CLIENT_SECRET` and the optional scope from `TEST_SCOPE`. Plain
//! `http://` endpoints enable `allow_http` automatically for local development.
//!
//! `fetch` always takes the expected `sub` (OIDC Core 1.0 §5.3.2): in a real
//! flow it is the `sub` of the validated ID Token. This example has no ID Token,
//! so it reads it from `EXPECTED_SUB` (default `test-user`, the node-oidc
//! fixture account). A signed `application/jwt` response is verified with
//! [`validate_token_with_jwks`] against the issuer's JWKS before its `sub` is
//! compared and any claim is used.
//!
//! Note: a `client_credentials` access token has no end-user subject, so the
//! provider may reject it at the UserInfo endpoint. The example prints whatever
//! the endpoint returns — claims or a typed error — to demonstrate the flow.
//!
//! ```text
//! make infra-up
//! set -a && . ./.env.node-oidc && set +a
//! cd rust && cargo run --example userinfo
//! ```

use rs_identity_model::{
    DiscoveryClient, IdentityError, JwksClient, TokenClient, UserInfoClient, UserInfoSubjectError,
    ValidationOptions, validate_token_with_jwks,
};

const WELL_KNOWN_SUFFIX: &str = "/.well-known/openid-configuration";

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let issuer = std::env::var("ISSUER")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            std::env::var("TEST_DISCO_ADDRESS")
                .ok()
                .filter(|d| !d.trim().is_empty())
                .map(|d| {
                    let base = d.strip_suffix(WELL_KNOWN_SUFFIX).unwrap_or(&d);
                    base.trim_end_matches('/').to_string()
                })
        })
        .unwrap_or_else(|| "https://accounts.example.com".to_string());

    let (client_id, client_secret) = match (
        std::env::var("TEST_CLIENT_ID"),
        std::env::var("TEST_CLIENT_SECRET"),
    ) {
        (Ok(id), Ok(secret)) if !id.is_empty() && !secret.is_empty() => (id, secret),
        _ => {
            eprintln!("set TEST_CLIENT_ID and TEST_CLIENT_SECRET to run against {issuer}");
            return Ok(());
        }
    };
    let scope = std::env::var("TEST_SCOPE").ok().filter(|s| !s.is_empty());
    let allow_http = issuer.starts_with("http://");
    // In a real flow: the `sub` of the validated ID Token.
    let expected_sub = std::env::var("EXPECTED_SUB")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "test-user".to_string());

    // Resolve the userinfo endpoint from discovery.
    let discovery = DiscoveryClient::builder().allow_http(allow_http).build();
    let metadata = discovery.discover(&issuer).await?;
    let userinfo_endpoint = match metadata.userinfo_endpoint {
        Some(endpoint) => endpoint,
        None => {
            eprintln!("provider does not advertise a userinfo_endpoint");
            return Ok(());
        }
    };
    println!("userinfo_endpoint = {userinfo_endpoint}");

    // Acquire an access token.
    let token = TokenClient::builder()
        .client_id(client_id.clone())
        .client_secret(client_secret)
        .token_endpoint(metadata.token_endpoint)
        .allow_http(allow_http)
        .build()?
        .client_credentials(scope.as_deref())
        .await?;
    println!("acquired access_token ({} bytes)", token.access_token.len());

    // Fetch the UserInfo claims and print the standard ones.
    let userinfo_client = UserInfoClient::builder()
        .userinfo_endpoint(userinfo_endpoint)
        .allow_http(allow_http)
        .build()?;

    match userinfo_client
        .fetch(&token.access_token, &expected_sub)
        .await
    {
        Ok(claims) => {
            // `fetch` already checked claims.sub == expected_sub (§5.3.2).
            println!("sub               = {}", claims.sub);
            println!("name              = {:?}", claims.name);
            println!("email             = {:?}", claims.email);
            println!("email_verified    = {:?}", claims.email_verified);
            println!("preferred_username= {:?}", claims.preferred_username);
            println!(
                "additional claims = {:?}",
                claims.claims().keys().collect::<Vec<_>>()
            );
        }
        Err(IdentityError::UserInfoSubject(UserInfoSubjectError::Unverifiable {
            unverified_jwt,
        })) => {
            // A signed UserInfo response (application/jwt): verify it against
            // the issuer's JWKS (iss = OP issuer, aud = client_id), then compare
            // its sub with the ID Token sub before using any claim. The
            // access-token validator requires exp and iat (RFC 9068 §2.2), so a
            // signed response without them fails here until identity-model#1246.
            let options = ValidationOptions::builder()
                .issuer(metadata.issuer.as_str())
                .audience(client_id.as_str())
                .build();
            let jwks = JwksClient::builder().allow_http(allow_http).build();
            let claims =
                validate_token_with_jwks(&unverified_jwt, &jwks, &metadata.jwks_uri, &options)
                    .await?;
            if claims.subject.as_deref() != Some(expected_sub.as_str()) {
                return Err(
                    IdentityError::UserInfoSubject(UserInfoSubjectError::Mismatch {
                        expected: expected_sub,
                        actual: claims.subject.unwrap_or_default(),
                    })
                    .into(),
                );
            }
            println!("signed userinfo   = verified, sub = {expected_sub}");
        }
        Err(IdentityError::UserInfoSubject(e)) => {
            // Missing or mismatched sub: the response MUST NOT be used.
            println!("userinfo sub      = rejected ({e})");
        }
        Err(e) => {
            // A client_credentials token has no end-user subject; the provider
            // may reject it here. That is expected for this demo.
            println!("userinfo error    = {e}");
        }
    }

    Ok(())
}
