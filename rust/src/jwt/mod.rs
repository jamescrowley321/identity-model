//! JWT validation: verify JWS signatures and registered claims.
//!
//! [`validate_token`] verifies a compact-serialized JWT against an
//! already-resolved [`JsonWebKey`]; [`validate_token_with_jwks`] resolves the
//! signing key from a [`JwksClient`] by the token's `kid` — forcing one JWKS
//! refresh on a miss (JWKS-004), or narrowing the set to a single key when
//! there is no `kid` (JWKS-009), never using a `use` `enc` key (JWKS-011) —
//! before delegating to it. Both reject the
//! unsecured `none` algorithm before any cryptographic work (JWT-003) and
//! restrict acceptance to an asymmetric algorithm allowlist to defeat
//! algorithm-confusion attacks. Behaviour is proven against the cross-language
//! spec-vector IDs `JWT-001`..`JWT-013` in `spec/vectors/validation.json`.
//!
//! RFC / spec references: RFC 7519 (JWT), RFC 7515 (JWS), OIDC Core 1.0
//! §3.1.3.7.
//!
//! ```no_run
//! # async fn run() -> rs_identity_model::Result<()> {
//! use rs_identity_model::{JwksClient, ValidationOptions, validate_token_with_jwks};
//!
//! let jwks = JwksClient::new();
//! let opts = ValidationOptions::builder()
//!     .issuer("https://accounts.example.com")
//!     .audience("my-client-id")
//!     .build();
//! let claims = validate_token_with_jwks(
//!     "eyJ...",
//!     &jwks,
//!     "https://accounts.example.com/jwks",
//!     &opts,
//! )
//! .await?;
//! println!("subject = {:?}", claims.subject);
//! # Ok(())
//! # }
//! ```

mod access_token_type;
mod claims;
mod claims_validation;
mod id_token;
mod key_strength;
mod options;

use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::alphabet::URL_SAFE;
use base64::engine::DecodePaddingMode;
use base64::engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig, URL_SAFE_NO_PAD};
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode};
use serde::Deserialize;
use serde_json::Value;

use crate::jwks::{JsonWebKey, JwksClient};
use crate::{IdentityError, Result};

pub use access_token_type::AccessTokenTypeKind;
pub(crate) use access_token_type::TokenKind;
use access_token_type::check_access_token_type;
pub use claims::{Audience, Claims};
pub use claims_validation::{
    BoxedClaimsValidator, ClaimsValidationError, ClaimsValidator, CombineMode, CombinedValidator,
    boxed, combine_claims_validators, from_fn, require_claim_value, require_claims, require_scopes,
};
pub use id_token::{
    IdTokenNonce, IdTokenValidationOptions, IdTokenValidationOptionsBuilder, validate_id_token,
    validate_id_token_claims,
};
use key_strength::check_key_strength;
pub use key_strength::{MIN_EC_KEY_BITS, MIN_RSA_KEY_BITS};
pub use options::{DEFAULT_ALLOWED_ALGORITHMS, ValidationOptions, ValidationOptionsBuilder};

/// The subset of the JWS protected header inspected before any cryptographic
/// work (RFC 7515 §4.1).
#[derive(Debug, Deserialize)]
struct JoseHeader {
    #[serde(default)]
    alg: String,
    #[serde(default)]
    kid: String,
    /// Any JSON value: only a string `typ` names a JWT kind (RFC 7515
    /// §4.1.9), so a `typ` of another JSON type is not read as one.
    #[serde(default)]
    typ: Option<Value>,
}

impl JoseHeader {
    /// JWT-016: an access token's `typ` must not name another JWT kind (RFC
    /// 9701 §8.1); a JWT of another kind skips the rule.
    fn check_token_kind(&self, kind: TokenKind) -> Result<()> {
        match kind {
            TokenKind::AccessToken => check_access_token_type(self.typ.as_ref()),
            TokenKind::NotAccessToken => Ok(()),
        }
    }
}

/// Validates a compact-serialized JWT against an already-resolved signing key
/// and returns its typed [`Claims`].
///
/// Use this when the verification key is already in hand (e.g. resolved from a
/// [`crate::JsonWebKeySet`]). To resolve the key from a [`JwksClient`] by the
/// token's `kid` — with a forced JWKS refresh on a miss — use
/// [`validate_token_with_jwks`].
///
/// The flow is: parse the protected header, reject the `none` algorithm before
/// any crypto (JWT-003), confirm the header `alg` is in the allowlist (defeating
/// algorithm confusion), verify the signature against `key` (JWT-001/009), then
/// validate the registered and configured claims
/// (JWT-002/004/005/006/007/008/011/012/013).
///
/// # Errors
///
/// - [`IdentityError::MalformedToken`] for a token that is not a well-formed
///   compact JWS, or whose payload is not a JSON object;
/// - [`IdentityError::AlgorithmNone`] / [`IdentityError::AlgorithmNotAllowed`]
///   for an unsecured or disallowed header `alg`;
/// - [`IdentityError::WeakKey`] for an RSA key under 2048 bits or an EC key
///   under 224 bits; [`IdentityError::KeyConversion`] for an unusable key;
/// - [`IdentityError::SignatureInvalid`] for a signature that does not verify;
/// - [`IdentityError::MissingClaim`], [`IdentityError::MalformedClaim`],
///   [`IdentityError::Expired`], [`IdentityError::NotYetValid`],
///   [`IdentityError::IssuerMismatch`], [`IdentityError::AudienceMismatch`] or
///   [`IdentityError::NonceMismatch`] for a claim that fails its rule;
/// - [`IdentityError::AccessTokenType`] for a `typ` header naming another JWT
///   kind (`token-introspection+jwt`, `logout+jwt`, `secevent+jwt`,
///   `dpop+jwt`, `oauth-authz-req+jwt` or `client-authentication+jwt`, in any
///   case, with or without `application/`): this validates access tokens
///   (RFC 9701 §8.1, JWT-016). [`validate_id_token`] does not apply the rule.
pub fn validate_token(
    token: &str,
    key: &JsonWebKey,
    options: &ValidationOptions,
) -> Result<Claims> {
    validate_with_key(token, key, options, TokenKind::AccessToken)
}

/// [`validate_token`] for a JWT of `kind`: only an access token gets the
/// `typ` rule (JWT-016).
fn validate_with_key(
    token: &str,
    key: &JsonWebKey,
    options: &ValidationOptions,
    kind: TokenKind,
) -> Result<Claims> {
    let token = token.trim();
    let header = parse_header(token)?;
    header.check_token_kind(kind)?;
    let alg = check_algorithm(&header, options)?;

    // RFC 7518 §3.3 / FAPI 2.0 SP §5.4.1: a weak RSA or EC key never verifies
    // (JWT-014).
    check_key_strength(key)?;
    let decoding_key = decoding_key_for(key)?;

    // Disable jsonwebtoken's built-in claim checks: we verify only the signature
    // here and enforce every claim rule ourselves in `Claims::validate`, for
    // full control over required claims, clock skew, nonce, and error messages
    // (message parity with `go/pkg/jwt`).
    let mut validation = Validation::new(alg);
    validation.validate_exp = false;
    validation.validate_nbf = false;
    validation.validate_aud = false;
    validation.required_spec_claims.clear();
    validation.algorithms = vec![alg];

    check_body_segments(token)?;
    let token_data = decode::<Value>(token, &decoding_key, &validation)
        .map_err(|e| map_verify_err(e, &key.kid))?;

    let claims = Claims::from_value(token_data.claims)?;
    claims.validate(options, now_unix())?;

    // Injectable, composable claims validator (#603): the application-policy
    // hook runs only after the signature, algorithm allowlist, and
    // registered/configured claim checks pass — parity with the Python
    // pipeline's `validate_claims`, which runs after `decode_with_config`. A
    // clean rejection surfaces as `IdentityError::ClaimsValidation` carrying the
    // structured reason/claim; any other error the validator returns propagates
    // unchanged. (The Python layer additionally logs the rejection server-side;
    // this crate has no logging facility, so the structured error is the
    // observability channel — the caller decides how to record it.)
    if let Some(validator) = &options.claims_validator {
        validator.validate(&claims)?;
    }

    Ok(claims)
}

/// Validates a compact-serialized JWT, resolving its signing key from `jwks` by
/// the token's `kid`, and returns its typed [`Claims`].
///
/// The `none` algorithm is rejected and the header `alg` is checked against the
/// allowlist before the key is resolved, so a `none`/disallowed token never
/// triggers a JWKS fetch. Only signing keys (`use` `sig` or absent, RFC 7517
/// §4.2) verify; a `use` `enc` key never does (JWKS-011). Key resolution forces
/// one JWKS refresh and retries if no cached signing key has the `kid`
/// (JWKS-004), supporting key rotation, before delegating to
/// [`validate_token`]. A token with no `kid` is verified by the single signing
/// key left after narrowing by `alg` and `kty`, with no refresh (JWKS-009, see
/// [`JwksClient::resolve_signing_key`]).
///
/// # Errors
///
/// [`IdentityError::KeyNotFound`] when no signing key matches the token's `kid`
/// even after a refresh, or the token has no `kid` and the set holds no signing
/// key; [`IdentityError::AmbiguousKey`] when the token has no `kid`
/// and more than one key could verify it; [`IdentityError::KeyAlgorithmMismatch`]
/// when the resolved key declares an `alg` other than the token's (JWKS-010),
/// or, with `bound` set, when it declares none and an earlier token it
/// validated used another `alg` (RFC 8725 §3.1, JWKS-013: a key with no `alg`
/// is bound to the first algorithm it validates, for the life of the cached
/// set, so [`JwksClient::force_refresh`] resets it); otherwise the errors of
/// [`validate_token`] and [`JwksClient::resolve_signing_key`].
pub async fn validate_token_with_jwks(
    token: &str,
    jwks: &JwksClient,
    jwks_uri: &str,
    options: &ValidationOptions,
) -> Result<Claims> {
    let (claims, binding) =
        validate_with_jwks_unbound(token, jwks, jwks_uri, options, TokenKind::AccessToken).await?;
    binding.commit(jwks, jwks_uri).await?;
    Ok(claims)
}

/// The RFC 8725 §3.1 key/algorithm binding a validated token would make,
/// committed by the public entry point after its last check so a token any
/// check refuses binds nothing.
pub(super) struct PendingBinding {
    key: JsonWebKey,
    alg: String,
}

impl PendingBinding {
    /// Binds the key to the algorithm in the set cached for `jwks_uri`.
    ///
    /// # Errors
    ///
    /// [`IdentityError::KeyAlgorithmMismatch`] with `bound` set.
    pub(super) async fn commit(&self, jwks: &JwksClient, jwks_uri: &str) -> Result<()> {
        jwks.bind_algorithm(jwks_uri, &self.key, &self.alg).await
    }
}

/// [`validate_token_with_jwks`] for a JWT of `kind`, without committing the
/// key/algorithm binding: only an access token gets the `typ` rule (JWT-016).
/// The ID Token profile calls it with [`TokenKind::NotAccessToken`] and
/// commits the binding after its own checks.
pub(super) async fn validate_with_jwks_unbound(
    token: &str,
    jwks: &JwksClient,
    jwks_uri: &str,
    options: &ValidationOptions,
    kind: TokenKind,
) -> Result<(Claims, PendingBinding)> {
    let token = token.trim();
    let header = parse_header(token)?;
    // JWT-016 is checked before any network work, like the allowlist below.
    header.check_token_kind(kind)?;
    // JWT-003 and the allowlist are enforced before any network work so an
    // untrusted `none`/disallowed token cannot drive an outbound JWKS fetch.
    check_algorithm(&header, options)?;

    // JWT-001/010: resolve the verification key among the signing keys (a
    // `use` `enc` key never verifies, RFC 7517 §4.2) by kid, forcing one JWKS
    // refresh and retry if no cached signing key has the kid (RFC 7517 §4.5).
    // With no kid, the single signing key left after narrowing by alg and kty
    // is used, with no refresh; more than one is `AmbiguousKey` (JWKS-009).
    let key = jwks
        .resolve_signing_key(jwks_uri, &header.kid, &header.alg)
        .await?;
    let claims = validate_with_key(token, &key, options, kind)?;
    // RFC 8725 §3.1: a key with no alg is bound to the algorithm of the first
    // token it validates; only a validated token binds.
    Ok((
        claims,
        PendingBinding {
            key,
            alg: header.alg,
        },
    ))
}

/// Decodes the protected header of a compact JWS without verifying it, so the
/// algorithm and `kid` can be inspected first (JWT-003).
///
/// A manual base64url decode is used rather than [`jsonwebtoken::decode_header`]
/// because the latter cannot distinguish the `none` algorithm from any other
/// unsupported one.
fn parse_header(token: &str) -> Result<JoseHeader> {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return Err(IdentityError::MalformedToken(format!(
            "compact JWS must have 3 segments, got {}",
            parts.len()
        )));
    }
    if parts[0].is_empty() {
        return Err(IdentityError::MalformedToken(
            "empty header segment".to_string(),
        ));
    }
    let raw = URL_SAFE_NO_PAD
        .decode(parts[0])
        .map_err(|e| IdentityError::MalformedToken(format!("decode header: {e}")))?;
    serde_json::from_slice(&raw)
        .map_err(|e| IdentityError::MalformedToken(format!("parse header JSON: {e}")))
}

/// Unpadded base64url that accepts non-zero trailing bits, as the Go and Python
/// libraries do: a tampered final signature character is a signature failure,
/// not a malformed token.
const LENIENT_URL_SAFE_NO_PAD: GeneralPurpose = GeneralPurpose::new(
    &URL_SAFE,
    GeneralPurposeConfig::new()
        .with_encode_padding(false)
        .with_decode_allow_trailing_bits(true)
        .with_decode_padding_mode(DecodePaddingMode::RequireNone),
);

/// Rejects a payload or signature segment that is not base64url (RFC 7515
/// §7.1) as a malformed token, before signature verification would report it
/// as a signature failure. [`parse_header`] has already checked the segment
/// count and the header.
fn check_body_segments(token: &str) -> Result<()> {
    let mut segments = token.split('.').skip(1);
    for name in ["payload", "signature"] {
        let segment = segments.next().unwrap_or_default();
        LENIENT_URL_SAFE_NO_PAD
            .decode(segment)
            .map_err(|e| IdentityError::MalformedToken(format!("decode {name}: {e}")))?;
    }
    Ok(())
}

/// Returns the `alg` from a compact JWS protected header, or `None` when the
/// header carries no (or an empty) `alg`.
///
/// Used by the ID-Token profile after base validation to select the
/// `at_hash`/`c_hash` hash: because [`validate_token`] verifies the signature
/// under exactly this header `alg` (and rejects any `alg` outside the
/// allowlist), the value returned here for an already-validated token is the
/// *signature-verified* algorithm, not an unauthenticated header read.
///
/// # Errors
///
/// [`IdentityError::MalformedToken`] when the token is not a well-formed
/// compact JWS (the same parse errors as [`validate_token`]).
pub(super) fn parse_header_alg(token: &str) -> Result<Option<String>> {
    let header = parse_header(token.trim())?;
    Ok((!header.alg.is_empty()).then_some(header.alg))
}

/// Rejects the `none` algorithm and any header `alg` outside the configured
/// allowlist, returning the mapped [`Algorithm`] for signature verification.
fn check_algorithm(header: &JoseHeader, options: &ValidationOptions) -> Result<Algorithm> {
    // JWT-003: reject the unsecured "none" algorithm unconditionally, before any
    // key resolution or signature work (RFC 7519 §7.2).
    if header.alg.eq_ignore_ascii_case("none") {
        return Err(IdentityError::AlgorithmNone);
    }
    if header.alg.is_empty() {
        return Err(IdentityError::MalformedToken(
            "header is missing the \"alg\" parameter".to_string(),
        ));
    }
    if !options.allowed_algorithms.iter().any(|a| a == &header.alg) {
        return Err(IdentityError::AlgorithmNotAllowed {
            alg: header.alg.clone(),
        });
    }
    algorithm_from_str(&header.alg)
}

/// Maps an asymmetric JWS algorithm name to a [`jsonwebtoken::Algorithm`]. The
/// symmetric `HS*` family and `none` are not mapped (they are excluded by the
/// default allowlist and would be verified against a public key).
fn algorithm_from_str(alg: &str) -> Result<Algorithm> {
    let mapped = match alg {
        "RS256" => Algorithm::RS256,
        "RS384" => Algorithm::RS384,
        "RS512" => Algorithm::RS512,
        "PS256" => Algorithm::PS256,
        "PS384" => Algorithm::PS384,
        "PS512" => Algorithm::PS512,
        "ES256" => Algorithm::ES256,
        "ES384" => Algorithm::ES384,
        "EdDSA" => Algorithm::EdDSA,
        _ => {
            return Err(IdentityError::AlgorithmNotAllowed {
                alg: alg.to_string(),
            });
        }
    };
    Ok(mapped)
}

/// Builds a [`DecodingKey`] from a resolved [`JsonWebKey`], selecting only the
/// key material that belongs to the declared key type so a malformed entry
/// carrying both RSA and EC parameters cannot present an ambiguous key. Empty
/// key material is refused here: the verifier would otherwise report it as a
/// signature that does not verify.
fn decoding_key_for(key: &JsonWebKey) -> Result<DecodingKey> {
    let conversion = |reason: String| IdentityError::KeyConversion {
        kid: key.kid.clone(),
        reason,
    };
    let required: &[(&str, &str)] = match key.kty.as_str() {
        "RSA" => &[("n", &key.n), ("e", &key.e)],
        "EC" => &[("x", &key.x), ("y", &key.y)],
        "OKP" => &[("x", &key.x)],
        _ => &[],
    };
    if let Some((name, _)) = required.iter().find(|(_, value)| value.is_empty()) {
        return Err(conversion(format!(
            "{} key: parameter {name:?} is empty",
            key.kty
        )));
    }
    match key.kty.as_str() {
        "RSA" => DecodingKey::from_rsa_components(&key.n, &key.e)
            .map_err(|e| conversion(format!("RSA key: {e}"))),
        "EC" => DecodingKey::from_ec_components(&key.x, &key.y)
            .map_err(|e| conversion(format!("EC key: {e}"))),
        // jsonwebtoken's EdDSA verifier is Ed25519 only (RFC 8037 §2).
        "OKP" if key.crv == "Ed25519" => {
            DecodingKey::from_ed_components(&key.x).map_err(|e| conversion(format!("OKP key: {e}")))
        }
        "OKP" => Err(conversion(format!(
            "OKP key: unsupported curve {:?}",
            key.crv
        ))),
        other => Err(conversion(format!("unsupported key type {other:?}"))),
    }
}

/// Maps a jsonwebtoken verification error to an [`IdentityError`]. Only the
/// signature is checked here (all claim validation is disabled), so a failure
/// is a signature that does not verify (JWT-009), a key that cannot verify
/// this algorithm, or a malformed token (JWT-017).
fn map_verify_err(err: jsonwebtoken::errors::Error, kid: &str) -> IdentityError {
    use jsonwebtoken::errors::ErrorKind;
    match err.kind() {
        // A signature that does not verify, or a signature segment the strict
        // verifier refuses to decode (a tampered final character).
        ErrorKind::InvalidSignature | ErrorKind::Base64(_) => IdentityError::SignatureInvalid,
        // The resolved key cannot verify this algorithm: wrong key family for
        // the alg (e.g. an EC key with no `alg` against an RS256 token) or key
        // material the crypto provider rejects. A misconfigured JWKS, not a
        // forged token.
        ErrorKind::InvalidAlgorithm
        | ErrorKind::InvalidRsaKey(_)
        | ErrorKind::InvalidEcdsaKey
        | ErrorKind::InvalidEddsaKey
        | ErrorKind::InvalidKeyFormat
        | ErrorKind::Provider(_) => IdentityError::KeyConversion {
            kid: kid.to_string(),
            reason: err.to_string(),
        },
        // Anything else is a malformed token and keeps its detail: a validly
        // signed payload that is not UTF-8 JSON (RFC 7519 §7.2, `Json`/`Utf8`)
        // or an invalid JWT shape.
        _ => IdentityError::MalformedToken(err.to_string()),
    }
}

/// Current wall-clock time in whole seconds since the Unix epoch.
pub(super) fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::jwks::JsonWebKeySet;
    use jsonwebtoken::{EncodingKey, Header};
    use serde_json::json;
    use std::time::Duration;

    const FIXTURE_DIR: &str = "../spec/test-fixtures/validation";
    const TEST_KID: &str = "test-key-1";
    const TEST_ISSUER: &str = "https://issuer.example.com";
    const TEST_AUDIENCE: &str = "test-client";

    fn read_fixture(name: &str) -> Vec<u8> {
        std::fs::read(format!("{FIXTURE_DIR}/{name}"))
            .unwrap_or_else(|e| panic!("read fixture {name}: {e}"))
    }

    /// Builds an RS256 [`EncodingKey`] from the shared private-key fixture
    /// (`signing-key.pkcs1.der`, the PKCS#1 DER form of `signing-key.jwk.json`)
    /// so unit tests sign tokens with the same key material as the other
    /// languages — without depending on the `rsa` crate (RUSTSEC-2023-0071).
    fn signing_key() -> EncodingKey {
        EncodingKey::from_rsa_der(&read_fixture("signing-key.pkcs1.der"))
    }

    /// The public verification key resolved from the JWKS fixture (JWT-001).
    fn public_key() -> JsonWebKey {
        let set = JsonWebKeySet::parse(&read_fixture("jwks.json")).expect("parse jwks fixture");
        set.resolve_key(TEST_KID).expect("fixture key").clone()
    }

    /// Mints an RS256 token with `kid=test-key-1` carrying `claims`.
    fn mint(claims: Value) -> String {
        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some(TEST_KID.to_string());
        jsonwebtoken::encode(&header, &claims, &signing_key()).expect("sign token")
    }

    fn now() -> i64 {
        now_unix()
    }

    // JWT-001 / JWT-002: a valid RS256 token whose kid resolves the fixture key
    // verifies and returns a typed claim set.
    #[test]
    fn accepts_valid_rsa_token() {
        let n = now();
        let token = mint(json!({
            "iss": TEST_ISSUER,
            "sub": "user-1",
            "aud": TEST_AUDIENCE,
            "exp": n + 3600,
            "iat": n - 5,
        }));
        let opts = ValidationOptions::builder()
            .issuer(TEST_ISSUER)
            .audience(TEST_AUDIENCE)
            .build();
        let claims = validate_token(&token, &public_key(), &opts).expect("valid token");
        assert_eq!(claims.subject.as_deref(), Some("user-1"));
        assert_eq!(claims.issuer.as_deref(), Some(TEST_ISSUER));
        assert!(claims.audience.contains(TEST_AUDIENCE));
    }

    // JWT-001 / AC-1: an ES256 token verifies through the EC key path
    // (`DecodingKey::from_ec_components`), exercising the asymmetric algorithm
    // family that the RSA-only fixtures cannot reach.
    #[test]
    fn accepts_valid_ec_token() {
        use p256::elliptic_curve::sec1::ToSec1Point;
        use p256::pkcs8::{EncodePrivateKey, LineEnding as P256LineEnding};

        // A fixed non-zero P-256 secret scalar keeps the test deterministic.
        let secret = p256::SecretKey::from_slice(&[1u8; 32]).expect("valid P-256 scalar");
        let pkcs8 = secret.to_pkcs8_pem(P256LineEnding::LF).expect("pkcs8 pem");
        let encoding = EncodingKey::from_ec_pem(pkcs8.as_bytes()).expect("EC encoding key");

        let point = secret.public_key().to_sec1_point(false);
        let x = URL_SAFE_NO_PAD.encode(point.x().expect("x coordinate"));
        let y = URL_SAFE_NO_PAD.encode(point.y().expect("y coordinate"));
        let jwk: JsonWebKey = serde_json::from_value(json!({
            "kty": "EC",
            "crv": "P-256",
            "x": x,
            "y": y,
            "kid": "ec-test",
            "alg": "ES256",
        }))
        .expect("EC jwk");

        let n = now();
        let mut header = Header::new(Algorithm::ES256);
        header.kid = Some("ec-test".to_string());
        let claims = json!({ "iss": TEST_ISSUER, "sub": "ec-user", "exp": n + 3600, "iat": n });
        let token = jsonwebtoken::encode(&header, &claims, &encoding).expect("sign ES256");

        let opts = ValidationOptions::builder().issuer(TEST_ISSUER).build();
        let validated = validate_token(&token, &jwk, &opts).expect("valid ES256 token");
        assert_eq!(validated.subject.as_deref(), Some("ec-user"));
    }

    // JWT-003: the static alg:none fixture is rejected before any signature work.
    #[test]
    fn rejects_alg_none_fixture() {
        let token = String::from_utf8(read_fixture("alg-none-token.txt")).expect("utf8 token");
        let err = validate_token(token.trim(), &public_key(), &ValidationOptions::new())
            .expect_err("alg none rejected");
        assert_eq!(err, IdentityError::AlgorithmNone);
    }

    // JWT-009: a token whose signature is tampered fails signature verification.
    #[test]
    fn rejects_tampered_signature() {
        let n = now();
        let token = mint(json!({ "iss": TEST_ISSUER, "exp": n + 3600, "iat": n }));
        // Flip the last character of the signature segment.
        let (head, sig) = token.rsplit_once('.').expect("three segments");
        let last = sig.chars().last().expect("non-empty signature");
        let swapped = if last == 'A' { 'B' } else { 'A' };
        let tampered = format!("{head}.{}{swapped}", &sig[..sig.len() - 1]);
        let err = validate_token(&tampered, &public_key(), &ValidationOptions::new())
            .expect_err("tampered signature rejected");
        assert_eq!(err, IdentityError::SignatureInvalid);
    }

    // A correctly signed token whose header alg is not in the allowlist is
    // rejected before verification (algorithm-confusion defence).
    #[test]
    fn rejects_disallowed_algorithm() {
        let n = now();
        let token = mint(json!({ "iss": TEST_ISSUER, "exp": n + 3600, "iat": n }));
        let opts = ValidationOptions::builder()
            .allowed_algorithms(["ES256"])
            .build();
        let err = validate_token(&token, &public_key(), &opts).expect_err("RS256 disallowed");
        assert_eq!(
            err,
            IdentityError::AlgorithmNotAllowed {
                alg: "RS256".into()
            }
        );
    }

    // A token with the wrong number of segments is malformed.
    #[test]
    fn rejects_malformed_token() {
        let err = validate_token("not.a", &public_key(), &ValidationOptions::new())
            .expect_err("two-segment token rejected");
        assert!(matches!(err, IdentityError::MalformedToken(_)), "{err:?}");
    }

    // JWT-017: every malformed fixture, including a validly signed payload that
    // is not JSON and a signature that is not base64url, is a malformed-token
    // validation error rather than a signature failure.
    #[test]
    fn rejects_malformed_fixtures_as_malformed() {
        for name in [
            "malformed-one-segment-token.txt",
            "malformed-header-base64-token.txt",
            "malformed-header-json-token.txt",
            "malformed-payload-json-token.txt",
            "malformed-signature-base64-token.txt",
        ] {
            let token = String::from_utf8(read_fixture(name)).expect("utf8 token");
            let err = validate_token(token.trim(), &public_key(), &ValidationOptions::new())
                .expect_err("malformed token rejected");
            assert!(
                matches!(err, IdentityError::MalformedToken(_)),
                "{name}: expected MalformedToken, got {err:?}"
            );
        }
    }

    // JWT-005: end-to-end, an expired token minted with the fixture key is
    // rejected on the claim check after a successful signature verification.
    #[test]
    fn rejects_expired_token_end_to_end() {
        let n = now();
        let token = mint(json!({ "iss": TEST_ISSUER, "exp": n - 10, "iat": n - 3600 }));
        let err = validate_token(&token, &public_key(), &ValidationOptions::new())
            .expect_err("expired rejected");
        assert!(
            matches!(err, IdentityError::Expired { exp, .. } if exp == n - 10),
            "{err:?}"
        );
    }

    // JWT-011: an expired-within-skew token passes once the skew tolerance is
    // configured, proving signature + claim validation compose.
    #[test]
    fn tolerates_skew_end_to_end() {
        let n = now();
        let token = mint(json!({ "iss": TEST_ISSUER, "exp": n - 30, "iat": n - 3600 }));
        let opts = ValidationOptions::builder()
            .clock_skew(Duration::from_secs(120))
            .build();
        validate_token(&token, &public_key(), &opts).expect("within skew passes");
    }

    // End-to-end through signature verification: base `validate_token` checks
    // the expected audience and ignores azp, so an access token issued to a
    // resource server on behalf of a SPA validates. azp is enforced only by the
    // ID-token profile (OIDC Core 1.0 §3.1.3.7 steps 4-6), matching Python and Go.
    #[test]
    fn validate_token_ignores_azp_on_access_token() {
        let n = now();
        let opts = ValidationOptions::builder()
            .issuer(TEST_ISSUER)
            .audience("api")
            .build();

        let token = mint(json!({
            "iss": TEST_ISSUER,
            "sub": "user-1",
            "aud": ["api", "https://idp.example/userinfo"],
            "azp": "spa-client",
            "exp": n + 3600,
            "iat": n - 5,
        }));
        let validated = validate_token(&token, &public_key(), &opts)
            .expect("access token with foreign azp validates");
        assert_eq!(validated.authorized_party.as_deref(), Some("spa-client"));
        assert_eq!(validated.subject.as_deref(), Some("user-1"));
    }

    /// Mints an RS256 token with no `kid` header carrying `claims`.
    fn mint_without_kid(claims: Value) -> String {
        let header = Header::new(Algorithm::RS256);
        jsonwebtoken::encode(&header, &claims, &signing_key()).expect("sign token")
    }

    /// Serves `keys` (merged into a JWK Set) at `/jwks` and returns the server
    /// and its `jwks_uri`.
    async fn serve_jwks(keys: Vec<Value>) -> (wiremock::MockServer, String) {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/jwks"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "keys": keys })))
            .mount(&server)
            .await;
        let uri = format!("{}/jwks", server.uri());
        (server, uri)
    }

    fn fixture_jwk() -> Value {
        let set: Value = serde_json::from_slice(&read_fixture("jwks.json")).expect("jwks fixture");
        set["keys"][0].clone()
    }

    fn kidless_claims() -> Value {
        let n = now();
        json!({ "iss": TEST_ISSUER, "sub": "user-1", "aud": TEST_AUDIENCE, "exp": n + 3600, "iat": n - 5 })
    }

    // JWKS-009: a token with no kid verifies against the single key in the set,
    // which has a kid of its own, with no forced refresh.
    #[tokio::test]
    async fn validate_with_jwks_without_kid_uses_single_key() {
        let (server, uri) = serve_jwks(vec![fixture_jwk()]).await;
        let client = JwksClient::builder().allow_http(true).build();
        let opts = ValidationOptions::builder()
            .issuer(TEST_ISSUER)
            .audience(TEST_AUDIENCE)
            .build();

        let claims =
            validate_token_with_jwks(&mint_without_kid(kidless_claims()), &client, &uri, &opts)
                .await
                .expect("kid-less token verifies");

        assert_eq!(claims.subject.as_deref(), Some("user-1"));
        assert_eq!(
            server.received_requests().await.unwrap().len(),
            1,
            "no forced refresh"
        );
    }

    // JWKS-009: with no kid, an RS256 token is verified by the RSA key of an
    // {EC, RSA} set rather than the first key.
    #[tokio::test]
    async fn validate_with_jwks_without_kid_narrows_by_kty() {
        let ec = json!({"kty":"EC","kid":"ec-sig-key","use":"sig","crv":"P-256",
            "x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
            "y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"});
        let (_server, uri) = serve_jwks(vec![ec, fixture_jwk()]).await;
        let client = JwksClient::builder().allow_http(true).build();
        let opts = ValidationOptions::builder()
            .issuer(TEST_ISSUER)
            .audience(TEST_AUDIENCE)
            .build();

        validate_token_with_jwks(&mint_without_kid(kidless_claims()), &client, &uri, &opts)
            .await
            .expect("RSA key selected");
    }

    // JWKS-009: with no kid and two RSA signing keys the key is ambiguous, a
    // typed error distinct from KeyNotFound, with no forced refresh.
    #[tokio::test]
    async fn validate_with_jwks_without_kid_ambiguous() {
        let mut other = fixture_jwk();
        other["kid"] = json!("other-key");
        let (server, uri) = serve_jwks(vec![fixture_jwk(), other]).await;
        let client = JwksClient::builder().allow_http(true).build();
        let opts = ValidationOptions::builder().issuer(TEST_ISSUER).build();

        let err =
            validate_token_with_jwks(&mint_without_kid(kidless_claims()), &client, &uri, &opts)
                .await
                .expect_err("ambiguous");

        assert!(
            matches!(&err, IdentityError::AmbiguousKey { count: 2, .. }),
            "expected AmbiguousKey, got {err:?}"
        );
        assert_eq!(
            server.received_requests().await.unwrap().len(),
            1,
            "no forced refresh"
        );
    }

    // JWKS-010: a correctly signed RS256 token is rejected when the key that
    // verifies it declares RS384, whether the token names it by kid or not.
    #[tokio::test]
    async fn validate_with_jwks_rejects_key_declaring_other_alg() {
        let mut rs384 = fixture_jwk();
        rs384["alg"] = json!("RS384");
        let (_server, uri) = serve_jwks(vec![rs384]).await;
        let client = JwksClient::builder().allow_http(true).build();
        let opts = ValidationOptions::builder().issuer(TEST_ISSUER).build();

        for token in [mint(kidless_claims()), mint_without_kid(kidless_claims())] {
            let err = validate_token_with_jwks(&token, &client, &uri, &opts)
                .await
                .expect_err("key declares RS384");
            assert!(
                matches!(&err, IdentityError::KeyAlgorithmMismatch { key_alg, alg, .. }
                    if key_alg == "RS384" && alg == "RS256"),
                "expected KeyAlgorithmMismatch, got {err:?}"
            );
        }
    }

    /// A P-256 JWK under `kid` with no `alg` (from RFC 7517 Appendix A.1).
    fn ec_jwk_without_alg(kid: &str) -> Value {
        json!({"kty":"EC","kid":kid,"use":"sig","crv":"P-256",
            "x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
            "y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"})
    }

    // #1208: a kid-matched key whose family cannot verify the token's alg (an
    // EC key declaring no alg, an RS256 token) is a key conversion error that
    // names the key, not a signature failure.
    #[tokio::test]
    async fn validate_with_jwks_key_family_mismatch_is_key_conversion() {
        let (_server, uri) = serve_jwks(vec![ec_jwk_without_alg(TEST_KID)]).await;
        let client = JwksClient::builder().allow_http(true).build();
        let opts = ValidationOptions::builder().issuer(TEST_ISSUER).build();

        let err = validate_token_with_jwks(&mint(kidless_claims()), &client, &uri, &opts)
            .await
            .expect_err("EC key cannot verify RS256");

        assert!(
            matches!(&err, IdentityError::KeyConversion { kid, .. } if kid == TEST_KID),
            "expected KeyConversion, got {err:?}"
        );
    }

    // #1208: every key-family mismatch maps to KeyConversion; only a signature
    // that does not verify is SignatureInvalid.
    #[test]
    fn key_family_mismatch_is_key_conversion_not_signature_invalid() {
        let rs256 = mint(kidless_claims());
        let es256 = {
            let encoding = EncodingKey::from_ec_der(&p256_pkcs8_der());
            let mut header = Header::new(Algorithm::ES256);
            header.kid = Some(TEST_KID.to_string());
            jsonwebtoken::encode(&header, &kidless_claims(), &encoding).expect("sign ES256")
        };
        let ec: JsonWebKey = serde_json::from_value(ec_jwk_without_alg("ec-no-alg")).expect("EC");
        let mut okp = fixture_key("ed25519-key-1");
        okp.alg.clear();
        let mut rsa = public_key();
        rsa.alg.clear();

        for (token, key) in [(&rs256, &ec), (&rs256, &okp), (&es256, &rsa)] {
            let err = validate_token(token, key, &ValidationOptions::new())
                .expect_err("key family mismatch");
            assert!(
                matches!(&err, IdentityError::KeyConversion { kid, .. } if kid == &key.kid),
                "{} key: expected KeyConversion, got {err:?}",
                key.kty
            );
        }
    }

    /// PKCS#8 DER of a fixed P-256 secret scalar.
    fn p256_pkcs8_der() -> Vec<u8> {
        use p256::pkcs8::EncodePrivateKey;
        let secret = p256::SecretKey::from_slice(&[1u8; 32]).expect("valid P-256 scalar");
        secret
            .to_pkcs8_der()
            .expect("pkcs8 der")
            .as_bytes()
            .to_vec()
    }

    /// Mints a `kid=test-key-1` token signed with `alg` by the fixture key.
    fn mint_with(alg: Algorithm, claims: Value) -> String {
        let mut header = Header::new(alg);
        header.kid = Some(TEST_KID.to_string());
        jsonwebtoken::encode(&header, &claims, &signing_key()).expect("sign token")
    }

    /// The fixture JWK with no `alg` (RFC 7517 §4.4 makes it optional).
    fn alg_less_jwk() -> Value {
        let mut jwk = fixture_jwk();
        jwk.as_object_mut().expect("jwk object").remove("alg");
        jwk
    }

    fn rs256_and_ps256() -> ValidationOptions {
        ValidationOptions::builder()
            .issuer(TEST_ISSUER)
            .audience(TEST_AUDIENCE)
            .allowed_algorithms(["RS256", "PS256"])
            .build()
    }

    // RFC 8725 §3.1 (#1159): a key with no alg is bound to the algorithm of
    // the first token it validates; a token with another alg is refused.
    #[tokio::test]
    async fn alg_less_key_is_bound_to_first_algorithm() {
        let (_server, uri) = serve_jwks(vec![alg_less_jwk()]).await;
        let client = JwksClient::builder().allow_http(true).build();
        let opts = rs256_and_ps256();

        for _ in 0..2 {
            validate_token_with_jwks(
                &mint_with(Algorithm::RS256, kidless_claims()),
                &client,
                &uri,
                &opts,
            )
            .await
            .expect("RS256 verifies");
        }
        let err = validate_token_with_jwks(
            &mint_with(Algorithm::PS256, kidless_claims()),
            &client,
            &uri,
            &opts,
        )
        .await
        .expect_err("key bound to RS256");

        assert_eq!(
            err.to_string(),
            IdentityError::KeyAlgorithmMismatch {
                kid: TEST_KID.into(),
                key_alg: "RS256".into(),
                alg: "PS256".into(),
                bound: true,
            }
            .to_string()
        );
        assert!(
            matches!(
                &err,
                IdentityError::KeyAlgorithmMismatch { bound: true, .. }
            ),
            "expected a bound KeyAlgorithmMismatch, got {err:?}"
        );
    }

    // The binding belongs to the cached set: a forced refresh starts unbound.
    #[tokio::test]
    async fn force_refresh_resets_algorithm_binding() {
        let (_server, uri) = serve_jwks(vec![alg_less_jwk()]).await;
        let client = JwksClient::builder().allow_http(true).build();
        let opts = rs256_and_ps256();

        validate_token_with_jwks(
            &mint_with(Algorithm::RS256, kidless_claims()),
            &client,
            &uri,
            &opts,
        )
        .await
        .expect("RS256 verifies");
        client.force_refresh(&uri).await.expect("refresh");

        validate_token_with_jwks(
            &mint_with(Algorithm::PS256, kidless_claims()),
            &client,
            &uri,
            &opts,
        )
        .await
        .expect("PS256 verifies after refresh");
    }

    // An ID Token the profile refuses binds nothing (RFC 8725 §3.1, #1159).
    #[tokio::test]
    async fn id_token_refused_by_profile_does_not_bind_algorithm() {
        let (_server, uri) = serve_jwks(vec![alg_less_jwk()]).await;
        let client = JwksClient::builder().allow_http(true).build();
        let base = ValidationOptions::builder()
            .issuer(TEST_ISSUER)
            .audience(TEST_AUDIENCE)
            .allowed_algorithms(["RS256", "PS256"])
            .build();
        let mut claims = kidless_claims();
        claims["nonce"] = json!("the-real-nonce");
        let profile = IdTokenValidationOptions::builder().build();

        let err = validate_id_token(
            &mint_with(Algorithm::PS256, claims.clone()),
            &client,
            &uri,
            &base,
            &profile,
            &IdTokenNonce::Sent("not-the-nonce".into()),
        )
        .await
        .expect_err("nonce mismatch");
        assert!(
            matches!(&err, IdentityError::NonceMismatch),
            "expected NonceMismatch, got {err:?}"
        );
        validate_id_token(
            &mint_with(Algorithm::RS256, claims),
            &client,
            &uri,
            &base,
            &profile,
            &IdTokenNonce::Sent("the-real-nonce".into()),
        )
        .await
        .expect("RS256 ID Token verifies after a refused PS256 one");
    }

    // A token that fails validation binds nothing.
    #[tokio::test]
    async fn rejected_token_does_not_bind_algorithm() {
        let (_server, uri) = serve_jwks(vec![alg_less_jwk()]).await;
        let client = JwksClient::builder().allow_http(true).build();
        let opts = rs256_and_ps256();
        let mut expired = kidless_claims();
        expired["exp"] = json!(now() - 3600);

        validate_token_with_jwks(&mint_with(Algorithm::PS256, expired), &client, &uri, &opts)
            .await
            .expect_err("expired");
        validate_token_with_jwks(
            &mint_with(Algorithm::RS256, kidless_claims()),
            &client,
            &uri,
            &opts,
        )
        .await
        .expect("RS256 verifies after a rejected PS256 token");
    }

    /// The fixture JWK with `kid`, from the shared validation JWKS.
    fn fixture_key(kid: &str) -> JsonWebKey {
        let set = JsonWebKeySet::parse(&read_fixture("jwks.json")).expect("parse jwks fixture");
        set.resolve_key(kid).expect("fixture key").clone()
    }

    // #952: the default allowlist gains EdDSA (ES512 stays out: jsonwebtoken
    // has no P-521).
    #[test]
    fn default_allowlist_includes_eddsa() {
        assert_eq!(
            DEFAULT_ALLOWED_ALGORITHMS,
            &[
                "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "EdDSA"
            ]
        );
    }

    // JWT-015: an Ed25519 token verifies under the default allowlist.
    #[test]
    fn accepts_eddsa_token_under_default_allowlist() {
        let key = EncodingKey::from_ed_der(&read_fixture("ed25519-signing-key.pkcs8.der"));
        let mut header = Header::new(Algorithm::EdDSA);
        header.kid = Some("ed25519-key-1".to_string());
        let n = now();
        let claims = json!({ "iss": TEST_ISSUER, "sub": "ed-user", "exp": n + 3600, "iat": n });
        let token = jsonwebtoken::encode(&header, &claims, &key).expect("sign EdDSA");

        let validated = validate_token(
            &token,
            &fixture_key("ed25519-key-1"),
            &ValidationOptions::new(),
        )
        .expect("valid EdDSA token");
        assert_eq!(validated.subject.as_deref(), Some("ed-user"));
    }

    // Empty key material is refused at key conversion for every key type,
    // naming the empty parameter, rather than reaching the verifier.
    #[test]
    fn empty_key_parameters_are_key_conversion_errors() {
        for (fixture, kty, param) in [
            ("weak-rsa-1024", "RSA", "e"),
            ("weak-ec-p192", "EC", "x"),
            ("weak-ec-p192", "EC", "y"),
            ("ed25519-key-1", "OKP", "x"),
        ] {
            let mut key = fixture_key(fixture);
            match param {
                "e" => key.e.clear(),
                "x" => key.x.clear(),
                _ => key.y.clear(),
            }
            let err = decoding_key_for(&key).expect_err("empty parameter rejected");
            assert_eq!(
                err,
                IdentityError::KeyConversion {
                    kid: key.kid.clone(),
                    reason: format!("{kty} key: parameter {param:?} is empty"),
                },
                "{fixture} {param}"
            );
        }
    }

    // An OKP key on a curve jsonwebtoken can't verify (Ed448) is a key
    // conversion error, not a silent Ed25519 verification.
    #[test]
    fn rejects_okp_key_on_unsupported_curve() {
        let mut key = fixture_key("ed25519-key-1");
        key.crv = "Ed448".to_string();
        let err = decoding_key_for(&key).expect_err("Ed448 unsupported");
        assert!(
            matches!(&err, IdentityError::KeyConversion { kid, .. } if kid == "ed25519-key-1"),
            "{err:?}"
        );
    }

    // JWT-014: a token whose key is below the strength floor fails with the
    // typed WeakKey error.
    #[test]
    fn rejects_weak_keys() {
        for (fixture, kid, kty, bits, min_bits) in [
            (
                "weak-rsa-1024-token.txt",
                "weak-rsa-1024",
                "RSA",
                1024,
                MIN_RSA_KEY_BITS,
            ),
            (
                "weak-ec-p192-token.txt",
                "weak-ec-p192",
                "EC",
                192,
                MIN_EC_KEY_BITS,
            ),
        ] {
            let token = String::from_utf8(read_fixture(fixture)).expect("utf8 token");
            let err = validate_token(token.trim(), &fixture_key(kid), &ValidationOptions::new())
                .expect_err("weak key rejected");
            assert!(
                matches!(&err, IdentityError::WeakKey { kid: k, kty: t, bits: b, min_bits: m }
                    if k == kid && t == kty && *b == bits && *m == min_bits),
                "{fixture}: expected WeakKey, got {err:?}"
            );
        }
    }

    // JWT-014: a weak key resolved through a JWKS client is a typed WeakKey,
    // not a kid miss: the set is fetched once and not refreshed.
    #[tokio::test]
    async fn validate_with_jwks_rejects_weak_key_without_refresh() {
        let set: Value = serde_json::from_slice(&read_fixture("jwks.json")).expect("jwks fixture");
        let keys = set["keys"].as_array().expect("keys array").clone();
        for (fixture, kid, kty) in [
            ("weak-rsa-1024-token.txt", "weak-rsa-1024", "RSA"),
            ("weak-ec-p192-token.txt", "weak-ec-p192", "EC"),
        ] {
            let (server, uri) = serve_jwks(keys.clone()).await;
            let client = JwksClient::builder().allow_http(true).build();
            let token = String::from_utf8(read_fixture(fixture)).expect("utf8 token");

            let err = validate_token_with_jwks(&token, &client, &uri, &ValidationOptions::new())
                .await
                .expect_err("weak key rejected");

            assert!(
                matches!(&err, IdentityError::WeakKey { kid: k, kty: t, .. } if k == kid && t == kty),
                "{fixture}: expected WeakKey, got {err:?}"
            );
            assert_eq!(
                server.received_requests().await.unwrap().len(),
                1,
                "{fixture}: a weak key is not a kid miss"
            );
        }
    }

    // A padded spelling of a weak modulus never verifies: the floor and key
    // conversion share one strict base64url decoding (CWE-326).
    #[test]
    fn padded_weak_modulus_never_verifies() {
        let mut key = fixture_key("weak-rsa-1024");
        key.n.push('=');
        let token = String::from_utf8(read_fixture("weak-rsa-1024-token.txt")).expect("utf8 token");

        let err = validate_token(token.trim(), &key, &ValidationOptions::new())
            .expect_err("padded weak modulus rejected");

        assert!(
            matches!(
                err,
                IdentityError::KeyConversion { .. } | IdentityError::WeakKey { .. }
            ),
            "{err:?}"
        );
    }

    // Empty key material isn't a weak key: it is left to key conversion, as in
    // Python and Go.
    #[test]
    fn empty_key_material_is_not_a_weak_key() {
        let token = String::from_utf8(read_fixture("weak-rsa-1024-token.txt")).expect("utf8 token");
        let mut key = fixture_key("weak-rsa-1024");
        key.n.clear();
        assert!(check_key_strength(&key).is_ok());
        let err = validate_token(token.trim(), &key, &ValidationOptions::new())
            .expect_err("empty modulus rejected");
        assert!(
            matches!(err, IdentityError::KeyConversion { .. }),
            "{err:?}"
        );

        let mut key = fixture_key("weak-ec-p192");
        key.x.clear();
        assert!(check_key_strength(&key).is_ok());
    }

    #[test]
    fn minimum_key_bits_match_the_specs() {
        assert_eq!((MIN_RSA_KEY_BITS, MIN_EC_KEY_BITS), (2048, 224));
    }

    /// A key of `kty` whose `n` (RSA) or `x`/`y` (EC) is `material`.
    fn sized_key(kty: &str, material: &[u8]) -> JsonWebKey {
        let encoded = URL_SAFE_NO_PAD.encode(material);
        let fields = match kty {
            "RSA" => json!({ "kty": "RSA", "kid": "k", "n": encoded, "e": "AQAB" }),
            "EC" => json!({ "kty": "EC", "kid": "k", "crv": "P-x", "x": encoded, "y": encoded }),
            other => json!({ "kty": other, "kid": "k", "crv": "Ed25519", "x": encoded }),
        };
        serde_json::from_value(fields).expect("jwk")
    }

    /// A big-endian modulus of exactly `bits` bits, left-padded to `size` octets.
    fn modulus(bits: usize, size: usize) -> Vec<u8> {
        let mut n = vec![0u8; size];
        let top = size - bits.div_ceil(8);
        n[top] = 1 << ((bits - 1) % 8);
        n
    }

    #[test]
    fn key_strength_measures_rsa_modulus_and_ec_coordinate() {
        // Octet counts don't decide RSA: a leading zero octet is ignored, and a
        // 2047-bit modulus in 256 octets is weak.
        assert!(check_key_strength(&sized_key("RSA", &modulus(2048, 256))).is_ok());
        assert!(check_key_strength(&sized_key("RSA", &modulus(2048, 257))).is_ok());
        let err = check_key_strength(&sized_key("RSA", &modulus(2047, 256))).expect_err("weak");
        assert!(
            matches!(
                err,
                IdentityError::WeakKey {
                    bits: 2047,
                    min_bits: MIN_RSA_KEY_BITS,
                    ..
                }
            ),
            "{err:?}"
        );
        let err = check_key_strength(&sized_key("RSA", &modulus(2047, 257))).expect_err("weak");
        assert!(
            matches!(err, IdentityError::WeakKey { bits: 2047, .. }),
            "leading zero octets don't count: {err:?}"
        );

        assert!(check_key_strength(&sized_key("EC", &[1u8; 28])).is_ok());
        assert!(check_key_strength(&sized_key("EC", &[1u8; 66])).is_ok());
        let err = check_key_strength(&sized_key("EC", &[1u8; 24])).expect_err("weak");
        assert!(
            matches!(
                err,
                IdentityError::WeakKey {
                    bits: 192,
                    min_bits: MIN_EC_KEY_BITS,
                    ..
                }
            ),
            "{err:?}"
        );

        // OKP is fixed-size; material that doesn't decode is left to conversion.
        assert!(check_key_strength(&sized_key("OKP", &[1u8; 1])).is_ok());
        let mut undecodable = sized_key("RSA", &[1u8; 8]);
        undecodable.n = "!!".to_string();
        assert!(check_key_strength(&undecodable).is_ok());
    }

    /// Signs `claims` with the fixture key under a hand-built protected
    /// header, so a test can set any JSON `typ` (or none).
    fn mint_with_header(header: &Value, claims: &Value) -> String {
        let head = URL_SAFE_NO_PAD.encode(serde_json::to_vec(header).expect("header json"));
        let body = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).expect("claims json"));
        let message = format!("{head}.{body}");
        let sig = jsonwebtoken::crypto::sign(message.as_bytes(), &signing_key(), Algorithm::RS256)
            .expect("sign");
        format!("{message}.{sig}")
    }

    fn typ_claims() -> Value {
        let n = now();
        json!({ "iss": TEST_ISSUER, "sub": "user-1", "aud": TEST_AUDIENCE, "exp": n + 3600, "iat": n - 5 })
    }

    fn typ_options() -> ValidationOptions {
        ValidationOptions::builder()
            .issuer(TEST_ISSUER)
            .audience(TEST_AUDIENCE)
            .build()
    }

    // JWT-016 (RFC 9701 §8.1): validate_token refuses a typ naming another JWT
    // kind with the kind it names.
    #[test]
    fn validate_token_rejects_non_access_token_typ() {
        let cases = [
            (
                "token-introspection+jwt",
                AccessTokenTypeKind::TokenIntrospection,
            ),
            ("Application/Logout+JWT", AccessTokenTypeKind::Logout),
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
        ];
        for (typ, kind) in cases {
            let token = mint_with_header(
                &json!({"alg": "RS256", "kid": TEST_KID, "typ": typ}),
                &typ_claims(),
            );
            assert_eq!(
                validate_token(&token, &public_key(), &typ_options()).err(),
                Some(IdentityError::AccessTokenType(kind)),
                "typ {typ:?}"
            );
        }
    }

    // JWT-016: at+jwt, JWT and no typ pass the typ rule. A typ that is not a
    // string is not read as a kind either, but jsonwebtoken's own header
    // decode then refuses it as a malformed token.
    #[test]
    fn validate_token_accepts_access_token_typ() {
        for typ in [json!("at+jwt"), json!("JWT")] {
            let token = mint_with_header(
                &json!({"alg": "RS256", "kid": TEST_KID, "typ": typ}),
                &typ_claims(),
            );
            let claims = validate_token(&token, &public_key(), &typ_options())
                .unwrap_or_else(|e| panic!("typ {typ}: {e}"));
            assert_eq!(claims.subject.as_deref(), Some("user-1"));
        }
        let token = mint_with_header(&json!({"alg": "RS256", "kid": TEST_KID}), &typ_claims());
        validate_token(&token, &public_key(), &typ_options()).expect("no typ passes");

        let token = mint_with_header(
            &json!({"alg": "RS256", "kid": TEST_KID, "typ": 7}),
            &typ_claims(),
        );
        assert!(matches!(
            validate_token(&token, &public_key(), &typ_options()),
            Err(IdentityError::MalformedToken(_))
        ));
    }

    // JWT-016: validate_token_with_jwks refuses a foreign typ before any JWKS
    // fetch, as Python checks typ before any network call.
    #[tokio::test]
    async fn validate_with_jwks_rejects_typ_before_fetch() {
        let (server, uri) = serve_jwks(vec![fixture_jwk()]).await;
        let client = JwksClient::builder().allow_http(true).build();
        let token = mint_with_header(
            &json!({"alg": "RS256", "kid": TEST_KID, "typ": "logout+jwt"}),
            &typ_claims(),
        );
        let err = validate_token_with_jwks(&token, &client, &uri, &typ_options())
            .await
            .expect_err("logout+jwt is not an access token");
        assert_eq!(
            err,
            IdentityError::AccessTokenType(AccessTokenTypeKind::Logout)
        );
        assert_eq!(server.received_requests().await.unwrap().len(), 0);
    }
}
