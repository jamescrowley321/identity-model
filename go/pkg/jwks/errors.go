package jwks

import (
	"errors"
	"fmt"
)

// ParseError reports that the JWKS response body could not be decoded as a
// JSON Web Key Set (JWKS-007, RFC 7517 §5).
type ParseError struct {
	Err error
}

func (e *ParseError) Error() string {
	return fmt.Sprintf("jwks: parse response: %v", e.Err)
}

func (e *ParseError) Unwrap() error { return e.Err }

// HTTPError reports a non-2xx response from the jwks_uri endpoint.
type HTTPError struct {
	StatusCode int
	URL        string
}

func (e *HTTPError) Error() string {
	return fmt.Sprintf("jwks: unexpected HTTP status %d from %s", e.StatusCode, e.URL)
}

// HTTPSRequiredError reports that an http:// jwks_uri was used without
// [WithInsecureAllowHTTP].
type HTTPSRequiredError struct {
	URI string
}

func (e *HTTPSRequiredError) Error() string {
	return fmt.Sprintf("jwks: uri %q must use https (use WithInsecureAllowHTTP for development)", e.URI)
}

// EmptyKeySetError reports that the JWKS document contained no keys (JWKS-007,
// RFC 7517 §5: a key set with an empty or absent "keys" member yields no
// usable keys).
type EmptyKeySetError struct {
	URI string
}

func (e *EmptyKeySetError) Error() string {
	return fmt.Sprintf("jwks: key set from %s contains no keys", e.URI)
}

// KeyNotFoundError reports that no key matching Kid was present, even after a
// forced refresh (JWKS-004, RFC 7517 §4.5). From
// [JSONWebKeySet.ResolveSigningKey] it means no signing key matched (a use
// "enc" key never does, RFC 7517 §4.2); an empty Kid means the token had no
// kid and the set holds no signing key (JWKS-011).
type KeyNotFoundError struct {
	Kid string
}

func (e *KeyNotFoundError) Error() string {
	if e.Kid == "" {
		return "jwks: token has no kid and the key set holds no signing key"
	}
	return fmt.Sprintf("jwks: no key found for kid %q", e.Kid)
}

// AmbiguousKeyError reports that a token with no kid could be verified by more
// than one key in the set (JWKS-009). With no kid, only signing keys (use
// absent or "sig", RFC 7517 §4.2) are candidates; they are narrowed to keys
// whose alg is absent or equals the header alg (§4.4) and whose kty matches it,
// each of those two steps applied only when it leaves a key; Count keys were
// left. Kids lists the ids of those that have one. It is distinct from
// [KeyNotFoundError], which reports that no signing key matched.
type AmbiguousKeyError struct {
	Alg   string
	Kids  []string
	Count int
}

func (e *AmbiguousKeyError) Error() string {
	return fmt.Sprintf("jwks: token has no kid and %d keys could verify alg %q %v", e.Count, e.Alg, e.Kids)
}

// KeyAlgorithmMismatchError reports that the key resolved for a token is for
// an alg (KeyAlg) other than the token header alg (Alg), so it is not used.
// Either the key declares KeyAlg (RFC 7517 §4.4, JWKS-010), whether it was
// found by kid or selected without one, or, with Bound set, the key declares
// no alg and an earlier token bound it to KeyAlg (RFC 8725 §3.1, see
// [JSONWebKeySet.BindAlgorithm]). It is distinct from [KeyNotFoundError] and
// [AmbiguousKeyError].
type KeyAlgorithmMismatchError struct {
	Kid    string
	KeyAlg string
	Alg    string
	Bound  bool
}

func (e *KeyAlgorithmMismatchError) Error() string {
	if e.Bound {
		return fmt.Sprintf("jwks: key %q is bound to alg %q by an earlier token, token alg is %q", e.Kid, e.KeyAlg, e.Alg)
	}
	return fmt.Sprintf("jwks: key %q declares alg %q, token alg is %q", e.Kid, e.KeyAlg, e.Alg)
}

// InvalidKeyError reports that a key failed parameter validation (JWKS-002,
// RFC 7517 §4). A fetch returns it only when no key in the set is usable
// (JWKS-008). Kid identifies the offending key when present; Reason explains
// the failure.
type InvalidKeyError struct {
	Kid    string
	Reason string
}

func (e *InvalidKeyError) Error() string {
	if e.Kid != "" {
		return fmt.Sprintf("jwks: invalid key %q: %s", e.Kid, e.Reason)
	}
	return fmt.Sprintf("jwks: invalid key: %s", e.Reason)
}

// Sentinel errors for callers that prefer errors.Is over type assertions.
var (
	// ErrParse matches any [ParseError].
	ErrParse = errors.New("jwks: parse response")
	// ErrHTTPStatus matches any [HTTPError].
	ErrHTTPStatus = errors.New("jwks: unexpected HTTP status")
	// ErrHTTPSRequired matches any [HTTPSRequiredError].
	ErrHTTPSRequired = errors.New("jwks: https required")
	// ErrEmptyKeySet matches any [EmptyKeySetError].
	ErrEmptyKeySet = errors.New("jwks: empty key set")
	// ErrKeyNotFound matches any [KeyNotFoundError].
	ErrKeyNotFound = errors.New("jwks: key not found")
	// ErrInvalidKey matches any [InvalidKeyError].
	ErrInvalidKey = errors.New("jwks: invalid key")
	// ErrAmbiguousKey matches any [AmbiguousKeyError].
	ErrAmbiguousKey = errors.New("jwks: ambiguous key")
	// ErrKeyAlgorithmMismatch matches any [KeyAlgorithmMismatchError].
	ErrKeyAlgorithmMismatch = errors.New("jwks: key algorithm mismatch")
)

func (e *ParseError) Is(target error) bool         { return target == ErrParse }
func (e *HTTPError) Is(target error) bool          { return target == ErrHTTPStatus }
func (e *HTTPSRequiredError) Is(target error) bool { return target == ErrHTTPSRequired }
func (e *EmptyKeySetError) Is(target error) bool   { return target == ErrEmptyKeySet }
func (e *KeyNotFoundError) Is(target error) bool   { return target == ErrKeyNotFound }
func (e *InvalidKeyError) Is(target error) bool    { return target == ErrInvalidKey }
func (e *AmbiguousKeyError) Is(target error) bool  { return target == ErrAmbiguousKey }
func (e *KeyAlgorithmMismatchError) Is(target error) bool {
	return target == ErrKeyAlgorithmMismatch
}
