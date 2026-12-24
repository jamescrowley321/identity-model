package token

import (
	"crypto/subtle"
	"errors"
)

// State check errors returned by [ValidateState].
var (
	// ErrStateMissing: the callback carried no state, or the client has no
	// stored state for the request (an expired session). An empty expected
	// state never matches.
	ErrStateMissing = errors.New("token: state is missing from the callback or the client's stored request")
	// ErrStateMismatch: the callback's state differs from the stored one, a
	// possible CSRF attempt (RFC 6749 §10.12).
	ErrStateMismatch = errors.New("token: state does not match the expected value")
)

// ValidateState checks the state received on the authorization callback
// against the state the client sent with the request (see [WithState]),
// in constant time with respect to where the values differ (RFC 6749 §10.12,
// RFC 9700 §4.7.1). It returns nil when they are equal, [ErrStateMissing]
// when either is empty, and [ErrStateMismatch] otherwise.
func ValidateState(received, expected string) error {
	if expected == "" || received == "" {
		return ErrStateMissing
	}
	if subtle.ConstantTimeCompare([]byte(received), []byte(expected)) != 1 {
		return ErrStateMismatch
	}
	return nil
}
