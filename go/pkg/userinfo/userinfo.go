package userinfo

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"
)

// maxBodyBytes caps the UserInfo response read to guard against an unbounded
// body (memory-exhaustion DoS). UserInfo responses are small.
const maxBodyBytes = 1 << 20

// Fetch retrieves the end-user's claims from the OIDC UserInfo endpoint
// (OIDC Core 1.0 §5.3). It GETs userInfoEndpoint with an
// "Authorization: Bearer {accessToken}" header (RFC 6750 §2.1) and decodes the
// JSON response into a typed [UserInfoResponse], preserving any non-standard
// claims in the response's claim map.
//
// expectedSub is the "sub" of the ID token the access token was issued with.
// OIDC Core 1.0 §5.3.2 requires the UserInfo "sub" to exactly match it, so it
// is required: an empty expectedSub returns [ErrExpectedSubRequired] before
// any request. A response that fails the check is a [SubjectError]: kind
// [SubjectMissing] (no non-empty "sub"), [SubjectMismatch] (a different
// "sub"), or [SubjectUnverifiable] (a signed or encrypted application/jwt
// response, kept on [SubjectError.UnverifiedJWT] for the caller to verify).
//
// A non-2xx response is returned as a typed [UserInfoError] carrying the HTTP
// status and any WWW-Authenticate challenge.
func Fetch(ctx context.Context, userInfoEndpoint, accessToken, expectedSub string, opts ...Option) (*UserInfoResponse, error) {
	cfg := newConfig(opts...)

	parsed, err := url.Parse(userInfoEndpoint)
	if err != nil {
		return nil, &RequestError{Op: "parse userinfo endpoint", Err: err}
	}
	if parsed.Scheme != "https" && !(cfg.allowHTTP && parsed.Scheme == "http") {
		return nil, &RequestError{Op: "userinfo endpoint", Err: fmt.Errorf("https required for %q (use WithInsecureAllowHTTP for http)", userInfoEndpoint)}
	}
	if parsed.Host == "" {
		return nil, &RequestError{Op: "userinfo endpoint", Err: fmt.Errorf("endpoint has no host: %q", userInfoEndpoint)}
	}
	if accessToken == "" {
		return nil, &RequestError{Op: "userinfo request", Err: fmt.Errorf("access token is required")}
	}
	if expectedSub == "" {
		return nil, ErrExpectedSubRequired
	}

	var reqCtx context.Context
	if cfg.timeout > 0 {
		var cancel context.CancelFunc
		reqCtx, cancel = context.WithTimeout(ctx, cfg.timeout)
		defer cancel()
	} else {
		var cancel context.CancelFunc
		reqCtx, cancel = context.WithTimeout(ctx, defaultRequestTimeout)
		defer cancel()
	}

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, userInfoEndpoint, nil)
	if err != nil {
		return nil, &RequestError{Op: "build request", Err: err}
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Accept", "application/json")

	resp, err := cfg.httpClient.Do(req)
	if err != nil {
		return nil, &RequestError{Op: fmt.Sprintf("get %s", userInfoEndpoint), Err: err}
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBodyBytes+1))
	if err != nil {
		return nil, &RequestError{Op: "read response", StatusCode: resp.StatusCode, Err: err}
	}
	if len(body) > maxBodyBytes {
		return nil, &RequestError{Op: "read response", StatusCode: resp.StatusCode, Err: fmt.Errorf("response exceeds %d bytes", maxBodyBytes)}
	}

	// Status before decode: a non-2xx response is an error. A Bearer-protected
	// resource describes the failure in the WWW-Authenticate header (RFC 6750 §3).
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, &UserInfoError{
			StatusCode:      resp.StatusCode,
			WWWAuthenticate: resp.Header.Get("WWW-Authenticate"),
			Body:            snippet(body),
		}
	}

	// A signed or encrypted UserInfo response is served as application/jwt
	// (§5.3.2). This client has no keys to verify it, and comparing the sub of
	// an unverified JWT would give false assurance, so it fails closed and
	// hands the JWT to the caller to verify.
	if mediaType, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type")); mediaType == "application/jwt" {
		return nil, &SubjectError{Kind: SubjectUnverifiable, Expected: expectedSub, UnverifiedJWT: string(body)}
	}

	// The sub check runs on the raw claim, before the typed decode: an absent,
	// null, non-string or empty sub is SubjectMissing (§5.3.2), never a decode
	// error, and a numeric sub is never coerced into a string that matches.
	var claims map[string]json.RawMessage
	if err := json.Unmarshal(body, &claims); err != nil {
		return nil, &RequestError{Op: "decode userinfo response", StatusCode: resp.StatusCode, Err: err}
	}
	var sub string
	if raw, ok := claims["sub"]; !ok || json.Unmarshal(raw, &sub) != nil || sub == "" {
		return nil, &SubjectError{Kind: SubjectMissing, Expected: expectedSub}
	}

	// Subject consistency: the UserInfo sub MUST match the ID token sub
	// (OIDC Core 1.0 §5.3.2) to defend against token substitution. The
	// comparison uses the exact "sub" key read above, never a struct field
	// that encoding/json fills case-insensitively from a "Sub" or "SUB" key.
	if sub != expectedSub {
		return nil, &SubjectError{Kind: SubjectMismatch, Expected: expectedSub, Actual: sub}
	}

	var ui UserInfoResponse
	if err := json.Unmarshal(body, &ui); err != nil {
		return nil, &RequestError{Op: "decode userinfo response", StatusCode: resp.StatusCode, Err: err}
	}
	ui.Sub = sub

	return &ui, nil
}

// snippet returns a short, single-line view of an unexpected response body for
// error messages.
func snippet(b []byte) string {
	const max = 200
	s := strings.TrimSpace(string(b))
	s = strings.ReplaceAll(s, "\n", " ")
	// Truncate on a rune boundary so a multi-byte UTF-8 sequence in the body is
	// never cut in half, which would emit invalid UTF-8 in the diagnostic string.
	if r := []rune(s); len(r) > max {
		return string(r[:max]) + "…"
	}
	return s
}
