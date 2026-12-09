package userinfo

import (
	"errors"
	"fmt"
	"io"
)

// UserInfoError is returned when the UserInfo endpoint replies with a non-2xx
// status (OIDC Core 1.0 §5.3.3). It captures the HTTP status and the
// WWW-Authenticate challenge header, which a Bearer-protected resource uses to
// describe the error (RFC 6750 §3).
type UserInfoError struct {
	// StatusCode is the HTTP status of the error response.
	StatusCode int
	// WWWAuthenticate is the WWW-Authenticate challenge header, if present.
	WWWAuthenticate string
	// Body is a short snippet of the response body for diagnostics.
	Body string
}

func (e *UserInfoError) Error() string {
	if e.WWWAuthenticate != "" {
		return fmt.Sprintf("userinfo: endpoint error (HTTP %d): %s", e.StatusCode, e.WWWAuthenticate)
	}
	return fmt.Sprintf("userinfo: endpoint error (HTTP %d): %s", e.StatusCode, e.Body)
}

// SubjectErrorKind says which OIDC Core 1.0 §5.3.2 subject check a
// [SubjectError] failed. The zero value is not a kind, so a zero-valued
// SubjectError never reads as one of the checks.
type SubjectErrorKind int

// The kinds have explicit values rather than iota: they are stable, and the
// zero value stays reserved for "not a kind".
const (
	// SubjectMissing: the response has no non-empty string "sub" claim.
	SubjectMissing SubjectErrorKind = 1
	// SubjectMismatch: the response "sub" differs from the expected subject,
	// the ID token's "sub".
	SubjectMismatch SubjectErrorKind = 2
	// SubjectUnverifiable: the response is a signed or encrypted JWT
	// (application/jwt), whose "sub" cannot be compared before its signature
	// is verified. The JWT is on [SubjectError.UnverifiedJWT].
	SubjectUnverifiable SubjectErrorKind = 3
)

// String returns the kind's stable name: "missing", "mismatch",
// "unverifiable", or "unknown".
func (k SubjectErrorKind) String() string {
	switch k {
	case SubjectMissing:
		return "missing"
	case SubjectMismatch:
		return "mismatch"
	case SubjectUnverifiable:
		return "unverifiable"
	default:
		return "unknown"
	}
}

// SubjectError reports that the UserInfo response failed the subject check of
// OIDC Core 1.0 §5.3.2: its "sub" MUST exactly match the ID token's "sub", and
// otherwise the response values MUST NOT be used. Kind says which check
// failed; errors.Is matches [ErrSubject] and the kind's own sentinel
// ([ErrSubjectMissing], [ErrSubjectMismatch], [ErrSubjectUnverifiable]).
//
// For a [SubjectUnverifiable] error, UnverifiedJWT holds the response JWT as
// received, so the caller can verify it (see the package documentation) and
// then compare its "sub". Neither Error nor any fmt verb prints the JWT, for
// the error and for a value copy of the struct alike (the formatting methods
// have value receivers).
type SubjectError struct {
	// Kind is the failed check.
	Kind SubjectErrorKind
	// Expected is the expected subject passed to [Fetch].
	Expected string
	// Actual is the response "sub" (SubjectMismatch only).
	Actual string
	// UnverifiedJWT is the signed or encrypted response (SubjectUnverifiable
	// only). Its claims are unverified: do not use them before verifying it.
	UnverifiedJWT string
}

func (e SubjectError) Error() string {
	switch e.Kind {
	case SubjectMissing:
		return "userinfo: response has no sub claim"
	case SubjectMismatch:
		return fmt.Sprintf("userinfo: subject mismatch: expected %q, got %q", e.Expected, e.Actual)
	case SubjectUnverifiable:
		return "userinfo: sub cannot be verified: the response is a signed or encrypted JWT (application/jwt)"
	default:
		return "userinfo: subject check failed"
	}
}

// GoString keeps the JWT out of %#v output.
func (e SubjectError) GoString() string {
	jwt := ""
	if e.UnverifiedJWT != "" {
		jwt = "<redacted>"
	}
	return fmt.Sprintf("userinfo.SubjectError{Kind:%s, Expected:%q, Actual:%q, UnverifiedJWT:%q}", e.Kind, e.Expected, e.Actual, jwt)
}

// Format routes every fmt verb through Error or GoString, so a %+v of the
// struct cannot print the JWT.
func (e SubjectError) Format(f fmt.State, verb rune) {
	if verb == 'v' && f.Flag('#') {
		_, _ = io.WriteString(f, e.GoString())
		return
	}
	if verb == 'q' {
		_, _ = fmt.Fprintf(f, "%q", e.Error())
		return
	}
	_, _ = io.WriteString(f, e.Error())
}

// Is matches [ErrSubject] and the sentinel of e's kind.
func (e SubjectError) Is(target error) bool {
	switch target {
	case ErrSubject:
		return true
	case ErrSubjectMissing:
		return e.Kind == SubjectMissing
	case ErrSubjectMismatch:
		return e.Kind == SubjectMismatch
	case ErrSubjectUnverifiable:
		return e.Kind == SubjectUnverifiable
	default:
		return false
	}
}

// RequestError reports a transport-level failure, a malformed or non-JSON
// response, an empty access token, or a rejected (non-https) endpoint. Op names the
// failing step.
type RequestError struct {
	Op         string
	StatusCode int
	Err        error
}

func (e *RequestError) Error() string {
	if e.StatusCode != 0 {
		return fmt.Sprintf("userinfo: %s (HTTP %d): %v", e.Op, e.StatusCode, e.Err)
	}
	return fmt.Sprintf("userinfo: %s: %v", e.Op, e.Err)
}

func (e *RequestError) Unwrap() error { return e.Err }

// Sentinel errors for callers that prefer errors.Is over type assertions.
var (
	// ErrUserInfoResponse matches any [UserInfoError] (a non-2xx response).
	ErrUserInfoResponse = errors.New("userinfo: endpoint error response")
	// ErrSubject matches any [SubjectError].
	ErrSubject = errors.New("userinfo: subject check failed")
	// ErrSubjectMissing matches a [SubjectError] of kind [SubjectMissing].
	ErrSubjectMissing = errors.New("userinfo: response has no sub claim")
	// ErrSubjectMismatch matches a [SubjectError] of kind [SubjectMismatch].
	ErrSubjectMismatch = errors.New("userinfo: subject mismatch")
	// ErrSubjectUnverifiable matches a [SubjectError] of kind
	// [SubjectUnverifiable].
	ErrSubjectUnverifiable = errors.New("userinfo: sub cannot be verified")
	// ErrExpectedSubRequired is returned, before any request, when [Fetch] is
	// called with an empty expected subject: OIDC Core 1.0 §5.3.2 requires the
	// UserInfo "sub" to be compared with the ID token's "sub".
	ErrExpectedSubRequired = errors.New("userinfo: configuration error: the expected sub (the ID token sub) is required")
	// ErrAccessTokenRequired is returned, before any request, when [Fetch] is
	// called with an empty access token: a Bearer token has at least one
	// character (RFC 6750 §2.1).
	ErrAccessTokenRequired = errors.New("userinfo: configuration error: the access token is required")
	// ErrRequest matches any [RequestError] (transport, decode, or endpoint failure).
	ErrRequest = errors.New("userinfo: request failed")
)

func (e *UserInfoError) Is(target error) bool { return target == ErrUserInfoResponse }
func (e *RequestError) Is(target error) bool  { return target == ErrRequest }
