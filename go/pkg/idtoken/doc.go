// Package idtoken validates OpenID Connect ID Tokens against the profile rules
// that make an ID Token an ID Token — the checks layered on top of the standard
// JWT validation performed by package jwt (signature via JWKS, iss/aud/iat/exp).
//
// It mirrors the OIDF-certified py-identity-model reference implementation
// (py/src/py_identity_model/core/id_token_logic.py) byte-for-byte, per OpenID
// Connect Core 1.0 §2, §3.1.3.7 and §3.3.2.11:
//
//   - exp and iat are REQUIRED (§2), on [ValidateClaims] as on
//     [ValidateIDToken].
//   - sub is REQUIRED and must be non-empty (§2 / §3.1.3.7).
//   - the client_id is REQUIRED ([WithClientID]): without one, or with an
//     empty one, both entry points return [ErrClientIDRequired] before any
//     claim is read (§3.1.3.7 step 3).
//   - aud is REQUIRED (§2): an absent or null aud, or one holding only empty
//     strings, rejects the token.
//   - every aud value MUST be the client_id or an audience listed via
//     [WithTrustedAudiences]; any other audience rejects the token, and aud
//     MUST list the client_id itself: trusted audiences never stand in for it
//     (§3.1.3.7 step 3).
//   - azp authorized-party rules, only with [WithAZPValidation]: a token with
//     multiple audiences must carry an azp, and a present azp must identify
//     this client (§3.1.3.7 steps 4-5). By default azp is ignored (§2).
//   - nonce binding, on every call: the required [Nonce] argument is the nonce
//     sent on the authorization request ([SentNonce]: present and equal), none
//     ([NoNonce]: a token carrying one is rejected), or the original nonce of a
//     refreshed ID Token ([RefreshNonce]: absent or equal) (§2, §3.1.3.7 step
//     11, §12.2). An empty nonce is [ErrNonceRequired].
//   - auth_time freshness against a requested max_age (§3.1.3.7 step 12).
//   - at_hash / c_hash token- and code-binding for the hybrid and
//     authorization-code flows (§3.3.2.11). The hash is selected from the ID
//     Token's verified JOSE-header alg and the check fails closed on an unknown
//     or missing alg. A present hash claim must always match. An absent one is
//     rejected unless the caller says the value did not come in the same
//     authorization response as the ID Token
//     ([WithAccessTokenIssuedWithIDToken] / [WithCodeIssuedWithIDToken] with
//     false, §3.1.3.6 / §3.2.2.10 / §3.3.2.11).
//
// [ValidateIDToken] is the full network entry point: it runs the base JWT
// validation via [jwt.Validate] and then applies the profile. It requires the
// OP issuer ([WithIssuer]); without one it returns [ErrIssuerRequired] before
// the token is parsed (§3.1.3.7 step 2). [ValidateClaims]
// is the pure, network-free claim validator (the analog of the reference
// validate_id_token_claims) that the cross-language spec vectors drive.
//
// This package positively validates the ID-Token profile; it deliberately does
// not reject "access-token-looking" claim sets — that discrimination belongs in
// the relying-party middleware layer, not here.
package idtoken
