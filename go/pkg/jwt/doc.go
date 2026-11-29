// Package jwt validates compact-serialized JWTs: it verifies the JWS signature
// using the key resolved from a [jwks.JSONWebKeySet] by the header kid and
// checks the registered claims (iss, aud, exp, nbf, iat).
//
// The entry point is [Validate], configured with functional options
// ([WithExpectedIssuer], [WithExpectedAudience], [WithClockSkew],
// [WithRequiredClaims], [WithAllowedAlgorithms]). It returns a
// typed [Claims] value exposing the registered claims plus generic accessors
// for custom claims.
//
// Application policy on the decoded claims (tenant, scope, or role checks) is an
// injectable, composable [ClaimsValidator] supplied with [WithClaimsValidator];
// it runs after every standard check passes. Ready-made validators
// [RequireClaims], [RequireClaimValue], and [RequireScopes] compose with
// [CombineClaimsValidators]. A rejection is a typed [ClaimsValidationError] and
// is logged server-side when [WithLogger] is set.
//
// Security posture:
//   - The unsecured "none" algorithm is rejected unconditionally, before any
//     key resolution (RFC 7519 §7.2).
//   - Only asymmetric signature algorithms are accepted by default (RS/PS/ES
//     256/384/512); the symmetric HS* family is excluded so an attacker cannot
//     forge a token by signing with a provider's public key as an HMAC secret
//     (algorithm confusion).
//   - Only signing keys (use absent or "sig") verify a signature; a use "enc"
//     key never does, with or without a kid (RFC 7517 §4.2, JWKS-011).
//   - A kid that names no signing key in the cached key set triggers exactly
//     one JWKS forced refresh and retry before failing, handling key rotation
//     (RFC 7517 §4.5).
//   - A token with no kid is verified by the single signing key left after
//     narrowing by alg and kty, with no refresh; more than one candidate is a
//     [jwks.AmbiguousKeyError], distinct from key-not-found (JWKS-009), and
//     none is a [jwks.KeyNotFoundError].
//   - A key that declares an alg other than the header alg is not used, with
//     or without a kid: a [jwks.KeyAlgorithmMismatchError] (JWKS-010).
//   - A key that declares no alg is bound to the algorithm of the first token
//     it validates, for the life of the cached key set; a token with another
//     algorithm and the same key is a [jwks.KeyAlgorithmMismatchError] with
//     Bound set (RFC 8725 §3.1, JWKS-012).
//   - [Validate] validates access tokens: a typ header naming another JWT kind
//     (token-introspection+jwt, logout+jwt, secevent+jwt, dpop+jwt,
//     oauth-authz-req+jwt, client-authentication+jwt; any case, with or
//     without "application/") is an [AccessTokenTypeError] before any key
//     resolution (RFC 9701 §8.1, JWT-016). ID Token validation in package
//     idtoken does not apply this rule.
//
// RFC / spec references: RFC 7519 (JWT), RFC 7515 (JWS), RFC 7518 (JWA),
// OIDC Core 1.0 §3.1.3.7 (ID Token Validation). The behavioural contract is in
// spec/capabilities.md and spec/vectors/validation.json (IDs JWT-001..013).
package jwt
