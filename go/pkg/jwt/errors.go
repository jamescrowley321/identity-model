package jwt

import (
	"errors"
	"fmt"
)

// MalformedTokenError reports that the raw token is not a well-formed compact
// JWS — wrong number of segments, undecodable header, or an unparsable claims
// body (RFC 7515 §3.1).
type MalformedTokenError struct {
	Reason string
}

func (e *MalformedTokenError) Error() string {
	return fmt.Sprintf("jwt: malformed token: %s", e.Reason)
}

// AlgNoneError reports that the token header declared the "none" algorithm,
// which is rejected unconditionally (JWT-003, RFC 7519 §7.2).
type AlgNoneError struct{}

func (e *AlgNoneError) Error() string {
	return "jwt: unsecured token with alg \"none\" is rejected"
}

// UnsupportedAlgorithmError reports that the header alg is not in the accepted
// set. Restricting algorithms to an asymmetric allowlist defeats algorithm
// confusion attacks (e.g. an HMAC token verified with a public key).
type UnsupportedAlgorithmError struct {
	Alg string
}

func (e *UnsupportedAlgorithmError) Error() string {
	return fmt.Sprintf("jwt: unsupported or disallowed algorithm %q", e.Alg)
}

// SignatureError reports that the JWS signature did not verify against the
// resolved key (JWT-009, RFC 7515 §5.2).
type SignatureError struct {
	Err error
}

func (e *SignatureError) Error() string {
	if e.Err != nil {
		return fmt.Sprintf("jwt: signature verification failed: %v", e.Err)
	}
	return "jwt: signature verification failed"
}

func (e *SignatureError) Unwrap() error { return e.Err }

// KeyConversionError reports that a resolved JWK could not be converted into a
// usable public key for verification.
type KeyConversionError struct {
	Kid string
	Err error
}

func (e *KeyConversionError) Error() string {
	return fmt.Sprintf("jwt: convert key %q: %v", e.Kid, e.Err)
}

func (e *KeyConversionError) Unwrap() error { return e.Err }

// WeakKeyError reports that the key resolved to verify the token is below the
// strength floor: an RSA modulus under [MinRSAKeyBits] (RFC 7518 §3.3) or an EC
// coordinate under [MinECKeyBits] (FAPI 2.0 Security Profile §5.4.1). The key
// is not skipped and the JWK Set is not refreshed.
type WeakKeyError struct {
	Kid     string // the key's kid, empty when it has none
	Kty     string // "RSA" or "EC"
	Bits    int    // the key's size
	MinBits int    // the floor it missed
}

func (e *WeakKeyError) Error() string {
	return fmt.Sprintf("jwt: %s verification key %q is %d bits; at least %d required", e.Kty, e.Kid, e.Bits, e.MinBits)
}

// ClaimValidationError reports that a registered or required claim failed
// validation (JWT-002/004/005/006/007/008/012/013, RFC 7519 §4.1). Claim names
// the offending claim; Reason explains the failure.
type ClaimValidationError struct {
	Claim  string
	Reason string
}

func (e *ClaimValidationError) Error() string {
	return fmt.Sprintf("jwt: claim %q invalid: %s", e.Claim, e.Reason)
}

// AccessTokenTypeKind is the JWT kind a typ header names that is not an access
// token. [AccessTokenTypeKind.String] is its typ value, lowercase, without the
// "application/" prefix.
type AccessTokenTypeKind int

// The JWT kinds whose typ [Validate] rejects (RFC 9701 §8.1).
const (
	// AccessTokenTypeTokenIntrospection is a signed token introspection
	// response, typ token-introspection+jwt (RFC 9701 §5).
	AccessTokenTypeTokenIntrospection AccessTokenTypeKind = 1
	// AccessTokenTypeLogout is a Logout Token, typ logout+jwt (OpenID Connect
	// Back-Channel Logout 1.0 §2.4).
	AccessTokenTypeLogout AccessTokenTypeKind = 2
	// AccessTokenTypeSecurityEvent is a Security Event Token, typ secevent+jwt
	// (RFC 8417 §2.3).
	AccessTokenTypeSecurityEvent AccessTokenTypeKind = 3
	// AccessTokenTypeDPoPProof is a DPoP proof, typ dpop+jwt (RFC 9449 §4.2).
	AccessTokenTypeDPoPProof AccessTokenTypeKind = 4
	// AccessTokenTypeAuthorizationRequest is a request object, typ
	// oauth-authz-req+jwt (RFC 9101 §10.8).
	AccessTokenTypeAuthorizationRequest AccessTokenTypeKind = 5
	// AccessTokenTypeClientAuthentication is a client authentication
	// assertion, typ client-authentication+jwt (draft-ietf-oauth-rfc7523bis).
	AccessTokenTypeClientAuthentication AccessTokenTypeKind = 6
)

// accessTokenTypeKinds lists every kind, in declaration order.
var accessTokenTypeKinds = []AccessTokenTypeKind{
	AccessTokenTypeTokenIntrospection,
	AccessTokenTypeLogout,
	AccessTokenTypeSecurityEvent,
	AccessTokenTypeDPoPProof,
	AccessTokenTypeAuthorizationRequest,
	AccessTokenTypeClientAuthentication,
}

// String returns the kind's typ value, or "" for a value that is not one of
// the kinds.
func (k AccessTokenTypeKind) String() string {
	if k == AccessTokenTypeTokenIntrospection {
		return "token-introspection+jwt"
	}
	if k == AccessTokenTypeLogout {
		return "logout+jwt"
	}
	if k == AccessTokenTypeSecurityEvent {
		return "secevent+jwt"
	}
	if k == AccessTokenTypeDPoPProof {
		return "dpop+jwt"
	}
	if k == AccessTokenTypeAuthorizationRequest {
		return "oauth-authz-req+jwt"
	}
	if k == AccessTokenTypeClientAuthentication {
		return "client-authentication+jwt"
	}
	return ""
}

// AccessTokenTypeError reports that the token's typ header names another JWT
// kind, so it is not accepted as an access token: a resource server "MUST
// therefore check the typ JWT header value of received JWT-encoded access
// tokens" (RFC 9701 §8.1). Kind says which kind the typ named. A signed
// introspection response, Logout Token or other JWT the same issuer signed for
// the same audience is refused this way before any key is resolved.
type AccessTokenTypeError struct {
	Kind AccessTokenTypeKind
}

func (e *AccessTokenTypeError) Error() string {
	return fmt.Sprintf("jwt: typ %q is not an access token (RFC 9701 §8.1)", e.Kind.String())
}

// Sentinel errors for callers that prefer errors.Is over type assertions.
var (
	// ErrMalformedToken matches any [MalformedTokenError].
	ErrMalformedToken = errors.New("jwt: malformed token")
	// ErrAlgNone matches any [AlgNoneError].
	ErrAlgNone = errors.New("jwt: alg none rejected")
	// ErrUnsupportedAlgorithm matches any [UnsupportedAlgorithmError].
	ErrUnsupportedAlgorithm = errors.New("jwt: unsupported algorithm")
	// ErrSignature matches any [SignatureError].
	ErrSignature = errors.New("jwt: signature verification failed")
	// ErrKeyConversion matches any [KeyConversionError].
	ErrKeyConversion = errors.New("jwt: key conversion failed")
	// ErrWeakKey matches any [WeakKeyError].
	ErrWeakKey = errors.New("jwt: verification key too weak")
	// ErrClaimValidation matches any [ClaimValidationError].
	ErrClaimValidation = errors.New("jwt: claim validation failed")
	// ErrAccessTokenType matches any [AccessTokenTypeError].
	ErrAccessTokenType = errors.New("jwt: typ is not an access token")
)

func (e *MalformedTokenError) Is(target error) bool       { return target == ErrMalformedToken }
func (e *AlgNoneError) Is(target error) bool              { return target == ErrAlgNone }
func (e *UnsupportedAlgorithmError) Is(target error) bool { return target == ErrUnsupportedAlgorithm }
func (e *SignatureError) Is(target error) bool            { return target == ErrSignature }
func (e *KeyConversionError) Is(target error) bool        { return target == ErrKeyConversion }
func (e *WeakKeyError) Is(target error) bool              { return target == ErrWeakKey }
func (e *ClaimValidationError) Is(target error) bool      { return target == ErrClaimValidation }
func (e *AccessTokenTypeError) Is(target error) bool      { return target == ErrAccessTokenType }
