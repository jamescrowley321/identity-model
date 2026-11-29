package token

import (
	"errors"
	"net/url"
	"reflect"
	"testing"
)

const (
	testAuthorizeEndpoint = "https://op.example.com/authorize"
	testRedirectURI       = "https://rp.example.com/cb"
	testChallenge         = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
)

// splitAuthorizationURL returns the URL without its query and every query
// parameter by name, failing on a repeated name.
func splitAuthorizationURL(t *testing.T, raw string) (string, map[string]string) {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("parse %q: %v", raw, err)
	}
	values, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		t.Fatalf("parse query of %q: %v", raw, err)
	}
	params := map[string]string{}
	for name, vs := range values {
		if len(vs) != 1 {
			t.Fatalf("parameter %q appears %d times in %q", name, len(vs), raw)
		}
		params[name] = vs[0]
	}
	u.RawQuery = ""
	u.Fragment = ""
	u.RawFragment = ""
	return u.String(), params
}

func baseAuthorizeParams() map[string]string {
	return map[string]string{
		"client_id":     "client-1",
		"redirect_uri":  testRedirectURI,
		"scope":         "openid",
		"response_type": "code",
	}
}

func withParams(extra map[string]string) map[string]string {
	p := baseAuthorizeParams()
	for k, v := range extra {
		p[k] = v
	}
	return p
}

// ACG-007: the URL carries the request parameters, with Python's defaults.
func TestAuthorizationURL_Builds(t *testing.T) {
	tests := []struct {
		name         string
		endpoint     string
		redirectURI  string
		opts         []AuthorizeOption
		wantEndpoint string
		wantParams   map[string]string
	}{
		{
			name:         "defaults",
			endpoint:     testAuthorizeEndpoint,
			redirectURI:  testRedirectURI,
			wantEndpoint: testAuthorizeEndpoint,
			wantParams:   baseAuthorizeParams(),
		},
		{
			name:        "all parameters",
			endpoint:    testAuthorizeEndpoint,
			redirectURI: testRedirectURI,
			opts: []AuthorizeOption{
				WithAuthorizationScope("openid profile"),
				WithResponseType("code"),
				WithState("xyz-state"),
				WithNonce("n-0S6_WzA2Mj"),
				WithCodeChallenge(testChallenge, ChallengeMethodS256),
				WithAuthorizationParam("prompt", "login"),
				WithAuthorizationParam("resource", "https://api.example.com/v1?tenant=a"),
			},
			wantEndpoint: testAuthorizeEndpoint,
			wantParams: withParams(map[string]string{
				"scope":                 "openid profile",
				"state":                 "xyz-state",
				"nonce":                 "n-0S6_WzA2Mj",
				"code_challenge":        testChallenge,
				"code_challenge_method": "S256",
				"prompt":                "login",
				"resource":              "https://api.example.com/v1?tenant=a",
			}),
		},
		{
			name:         "response type",
			endpoint:     testAuthorizeEndpoint,
			redirectURI:  testRedirectURI,
			opts:         []AuthorizeOption{WithResponseType("code id_token")},
			wantEndpoint: testAuthorizeEndpoint,
			wantParams:   withParams(map[string]string{"response_type": "code id_token"}),
		},
		{
			name:         "plain method",
			endpoint:     testAuthorizeEndpoint,
			redirectURI:  testRedirectURI,
			opts:         []AuthorizeOption{WithCodeChallenge("verifier", ChallengeMethodPlain)},
			wantEndpoint: testAuthorizeEndpoint,
			wantParams:   withParams(map[string]string{"code_challenge": "verifier", "code_challenge_method": "plain"}),
		},
		{
			name:         "endpoint query kept and fragment dropped",
			endpoint:     testAuthorizeEndpoint + "?tenant=a#section",
			redirectURI:  testRedirectURI,
			wantEndpoint: testAuthorizeEndpoint,
			wantParams:   withParams(map[string]string{"tenant": "a"}),
		},
		{
			name:         "redirect uri with query",
			endpoint:     testAuthorizeEndpoint,
			redirectURI:  testRedirectURI + "?flow=login",
			wantEndpoint: testAuthorizeEndpoint,
			wantParams:   withParams(map[string]string{"redirect_uri": testRedirectURI + "?flow=login"}),
		},
		{
			name:         "custom scheme redirect uri",
			endpoint:     testAuthorizeEndpoint,
			redirectURI:  "com.example.app:/oauth2redirect",
			wantEndpoint: testAuthorizeEndpoint,
			wantParams:   withParams(map[string]string{"redirect_uri": "com.example.app:/oauth2redirect"}),
		},
		{
			name:         "empty state is sent",
			endpoint:     testAuthorizeEndpoint,
			redirectURI:  testRedirectURI,
			opts:         []AuthorizeOption{WithState("")},
			wantEndpoint: testAuthorizeEndpoint,
			wantParams:   withParams(map[string]string{"state": ""}),
		},
		{
			name:         "a later extra parameter replaces an earlier one",
			endpoint:     testAuthorizeEndpoint,
			redirectURI:  testRedirectURI,
			opts:         []AuthorizeOption{WithAuthorizationParam("prompt", "login"), WithAuthorizationParam("prompt", "none")},
			wantEndpoint: testAuthorizeEndpoint,
			wantParams:   withParams(map[string]string{"prompt": "none"}),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := AuthorizationURL(tt.endpoint, "client-1", tt.redirectURI, tt.opts...)
			if err != nil {
				t.Fatalf("AuthorizationURL: %v", err)
			}
			endpoint, params := splitAuthorizationURL(t, got)
			if endpoint != tt.wantEndpoint {
				t.Errorf("endpoint = %q, want %q", endpoint, tt.wantEndpoint)
			}
			if !reflect.DeepEqual(params, tt.wantParams) {
				t.Errorf("params = %v, want %v", params, tt.wantParams)
			}
		})
	}
}

// The endpoint's own query is kept verbatim ahead of the request parameters.
func TestAuthorizationURL_KeepsEndpointQueryVerbatim(t *testing.T) {
	got, err := AuthorizationURL("https://op.example.com/authorize?b=2&a=1", "c", testRedirectURI)
	if err != nil {
		t.Fatalf("AuthorizationURL: %v", err)
	}
	want := "https://op.example.com/authorize?b=2&a=1&client_id=c&redirect_uri=https%3A%2F%2Frp.example.com%2Fcb&response_type=code&scope=openid"
	if got != want {
		t.Errorf("url = %q, want %q", got, want)
	}
}

// An endpoint query name with an invalid escape is compared as written, so
// it is kept unless the request sets that exact name.
func TestAuthorizationURL_KeepsUndecodableEndpointQueryName(t *testing.T) {
	got, err := AuthorizationURL(testAuthorizeEndpoint+"?client%zz_id=old", "c", testRedirectURI)
	if err != nil {
		t.Fatalf("AuthorizationURL: %v", err)
	}
	want := "https://op.example.com/authorize?client%zz_id=old&client_id=c&redirect_uri=https%3A%2F%2Frp.example.com%2Fcb&response_type=code&scope=openid"
	if got != want {
		t.Errorf("url = %q, want %q", got, want)
	}
}

// An endpoint with a bare "?" gets no extra separator.
func TestAuthorizationURL_EndpointWithEmptyQuery(t *testing.T) {
	got, err := AuthorizationURL("https://op.example.com/authorize?", "c", testRedirectURI)
	if err != nil {
		t.Fatalf("AuthorizationURL: %v", err)
	}
	want := "https://op.example.com/authorize?client_id=c&redirect_uri=https%3A%2F%2Frp.example.com%2Fcb&response_type=code&scope=openid"
	if got != want {
		t.Errorf("url = %q, want %q", got, want)
	}
}

// An endpoint whose last query value ends with "?" gets "&": the request must
// not run on into that value.
func TestAuthorizationURL_EndpointQueryValueEndsWithQuestionMark(t *testing.T) {
	got, err := AuthorizationURL("https://op.example.com/authorize?tenant=a?", "c", testRedirectURI)
	if err != nil {
		t.Fatalf("AuthorizationURL: %v", err)
	}
	want := "https://op.example.com/authorize?tenant=a?&client_id=c&redirect_uri=https%3A%2F%2Frp.example.com%2Fcb&response_type=code&scope=openid"
	if got != want {
		t.Errorf("url = %q, want %q", got, want)
	}
}

// An endpoint query that ends with "&" gets no extra separator.
func TestAuthorizationURL_EndpointQueryEndsWithAmpersand(t *testing.T) {
	got, err := AuthorizationURL("https://op.example.com/authorize?tenant=a&", "c", testRedirectURI)
	if err != nil {
		t.Fatalf("AuthorizationURL: %v", err)
	}
	want := "https://op.example.com/authorize?tenant=a&client_id=c&redirect_uri=https%3A%2F%2Frp.example.com%2Fcb&response_type=code&scope=openid"
	if got != want {
		t.Errorf("url = %q, want %q", got, want)
	}
}

// ACG-008: a redirect_uri or resource that is not an absolute URI without a
// fragment is a *ProtocolParameterError, and nothing is built.
func TestAuthorizationURL_ProtocolParameterErrors(t *testing.T) {
	tests := []struct {
		name        string
		redirectURI string
		opts        []AuthorizeOption
		want        ProtocolParameterError
	}{
		{"redirect empty", "", nil, ProtocolParameterError{NotAbsoluteURI, "redirect_uri"}},
		{"redirect relative", "/cb", nil, ProtocolParameterError{NotAbsoluteURI, "redirect_uri"}},
		{"redirect scheme relative", "//rp.example.com/cb", nil, ProtocolParameterError{NotAbsoluteURI, "redirect_uri"}},
		{"redirect digit-first scheme", "1http://rp.example.com/cb", nil, ProtocolParameterError{NotAbsoluteURI, "redirect_uri"}},
		{"redirect bad scheme char", "ht_tp://rp.example.com/cb", nil, ProtocolParameterError{NotAbsoluteURI, "redirect_uri"}},
		{"redirect colon first", ":rp", nil, ProtocolParameterError{NotAbsoluteURI, "redirect_uri"}},
		{"redirect no colon", "rp.example.com", nil, ProtocolParameterError{NotAbsoluteURI, "redirect_uri"}},
		{"redirect fragment", testRedirectURI + "#top", nil, ProtocolParameterError{URIHasFragment, "redirect_uri"}},
		{"redirect empty fragment", testRedirectURI + "#", nil, ProtocolParameterError{URIHasFragment, "redirect_uri"}},
		{"relative redirect with fragment", "/cb#x", nil, ProtocolParameterError{NotAbsoluteURI, "redirect_uri"}},
		{"resource relative", testRedirectURI, []AuthorizeOption{WithAuthorizationParam("resource", "api/v1")}, ProtocolParameterError{NotAbsoluteURI, "resource"}},
		{"resource fragment", testRedirectURI, []AuthorizeOption{WithAuthorizationParam("resource", "https://api.example.com/v1#x")}, ProtocolParameterError{URIHasFragment, "resource"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := AuthorizationURL(testAuthorizeEndpoint, "client-1", tt.redirectURI, tt.opts...)
			if got != "" {
				t.Errorf("url = %q, want none", got)
			}
			var pe *ProtocolParameterError
			if !errors.As(err, &pe) {
				t.Fatalf("err = %v, want *ProtocolParameterError", err)
			}
			if *pe != tt.want {
				t.Errorf("err = %+v, want %+v", *pe, tt.want)
			}
			if errors.Is(err, ErrInvalidAuthorizationRequest) {
				t.Errorf("err %v also matches ErrInvalidAuthorizationRequest", err)
			}
		})
	}
}

// ACG-008: a blank or unparseable endpoint, a reserved extra parameter, an
// endpoint query that already names a parameter the request sets (RFC 6749
// §3.1) and a PKCE challenge or method that is empty or unknown are
// ErrInvalidAuthorizationRequest.
func TestAuthorizationURL_InvalidArguments(t *testing.T) {
	tests := []struct {
		name     string
		endpoint string
		opts     []AuthorizeOption
		wantMsg  string
	}{
		{"endpoint empty", "", nil, "token: invalid authorization request: the authorization endpoint is required"},
		{"endpoint blank", " \t", nil, "token: invalid authorization request: the authorization endpoint is required"},
		{"endpoint unparseable", "https://op example.com/authorize", nil, `token: invalid authorization request: authorization endpoint "https://op example.com/authorize": parse "https://op example.com/authorize": invalid character " " in host name`},
		{"reserved state", testAuthorizeEndpoint, []AuthorizeOption{WithAuthorizationParam("state", "x")}, `token: invalid authorization request: extra parameter "state" is reserved`},
		{"reserved client_id", testAuthorizeEndpoint, []AuthorizeOption{WithAuthorizationParam("client_id", "other")}, `token: invalid authorization request: extra parameter "client_id" is reserved`},
		{"endpoint query client_id", testAuthorizeEndpoint + "?client_id=old", nil, `token: invalid authorization request: the authorization endpoint query already carries "client_id" (RFC 6749 §3.1)`},
		{"endpoint query state without option", testAuthorizeEndpoint + "?a=1&state=s1", nil, `token: invalid authorization request: the authorization endpoint query already carries "state" (RFC 6749 §3.1)`},
		{"endpoint query name without value", testAuthorizeEndpoint + "?nonce", nil, `token: invalid authorization request: the authorization endpoint query already carries "nonce" (RFC 6749 §3.1)`},
		{"endpoint query plus-encoded name", testAuthorizeEndpoint + "?response%5ftype=code", nil, `token: invalid authorization request: the authorization endpoint query already carries "response_type" (RFC 6749 §3.1)`},
		{"endpoint query extra name", testAuthorizeEndpoint + "?prompt=none", []AuthorizeOption{WithAuthorizationParam("prompt", "login")}, `token: invalid authorization request: the authorization endpoint query already carries "prompt" (RFC 6749 §3.1)`},
		{"endpoint query undecodable extra name", testAuthorizeEndpoint + "?x%zz=0", []AuthorizeOption{WithAuthorizationParam("x%zz", "1")}, `token: invalid authorization request: the authorization endpoint query already carries "x%zz" (RFC 6749 §3.1)`},
		{"challenge without method", testAuthorizeEndpoint, []AuthorizeOption{WithCodeChallenge(testChallenge, "")}, "token: invalid authorization request: code_challenge and code_challenge_method must both be non-empty (RFC 7636 §4.3)"},
		{"method without challenge", testAuthorizeEndpoint, []AuthorizeOption{WithCodeChallenge("", ChallengeMethodS256)}, "token: invalid authorization request: code_challenge and code_challenge_method must both be non-empty (RFC 7636 §4.3)"},
		{"challenge and method both empty", testAuthorizeEndpoint, []AuthorizeOption{WithCodeChallenge("", "")}, "token: invalid authorization request: code_challenge and code_challenge_method must both be non-empty (RFC 7636 §4.3)"},
		{"unknown method", testAuthorizeEndpoint, []AuthorizeOption{WithCodeChallenge(testChallenge, "S512")}, `token: invalid authorization request: code_challenge_method must be "S256" or "plain", got "S512"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := AuthorizationURL(tt.endpoint, "client-1", testRedirectURI, tt.opts...)
			if got != "" {
				t.Errorf("url = %q, want none", got)
			}
			if !errors.Is(err, ErrInvalidAuthorizationRequest) {
				t.Fatalf("err = %v, want ErrInvalidAuthorizationRequest", err)
			}
			if err.Error() != tt.wantMsg {
				t.Errorf("err = %q, want %q", err.Error(), tt.wantMsg)
			}
		})
	}
}

// Python's check order: the endpoint first, then reserved names, PKCE, and
// the URI rules last.
func TestAuthorizationURL_CheckOrder(t *testing.T) {
	_, err := AuthorizationURL("", "c", "", WithAuthorizationParam("state", "x"))
	if err == nil || err.Error() != "token: invalid authorization request: the authorization endpoint is required" {
		t.Errorf("blank endpoint first: err = %v", err)
	}
	_, err = AuthorizationURL(testAuthorizeEndpoint, "c", "", WithAuthorizationParam("state", "x"))
	if err == nil || err.Error() != `token: invalid authorization request: extra parameter "state" is reserved` {
		t.Errorf("reserved before redirect: err = %v", err)
	}
	_, err = AuthorizationURL(testAuthorizeEndpoint, "c", "", WithCodeChallenge("x", ""))
	if !errors.Is(err, ErrInvalidAuthorizationRequest) {
		t.Errorf("PKCE before redirect: err = %v", err)
	}
	_, err = AuthorizationURL(testAuthorizeEndpoint, "c", "/cb", WithAuthorizationParam("resource", "r"))
	var pe *ProtocolParameterError
	if !errors.As(err, &pe) || pe.Parameter != "redirect_uri" {
		t.Errorf("redirect before resource: err = %v", err)
	}
}

func TestProtocolParameterError_Error(t *testing.T) {
	tests := map[ProtocolParameterError]string{
		{NotAbsoluteURI, "redirect_uri"}: "token: redirect_uri must be an absolute URI (not_absolute_uri)",
		{URIHasFragment, "resource"}:     "token: resource must not include a fragment component (uri_has_fragment)",
	}
	for e, want := range tests {
		if got := e.Error(); got != want {
			t.Errorf("Error() = %q, want %q", got, want)
		}
	}
}

func TestProtocolParameterReason_Values(t *testing.T) {
	got := []string{string(NotAbsoluteURI), string(URIHasFragment)}
	want := []string{"not_absolute_uri", "uri_has_fragment"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("reasons = %v, want %v", got, want)
	}
}

// ACG-009: the state check.
func TestValidateState(t *testing.T) {
	tests := []struct {
		name               string
		received, expected string
		want               error
	}{
		{"match", "af0ifjsldkj", "af0ifjsldkj", nil},
		{"mismatch same length", "af0ifjsldkX", "af0ifjsldkj", ErrStateMismatch},
		{"mismatch prefix", "af0ifjsldk", "af0ifjsldkj", ErrStateMismatch},
		{"mismatch longer", "af0ifjsldkjj", "af0ifjsldkj", ErrStateMismatch},
		{"mismatch case", "AF0IFJSLDKJ", "af0ifjsldkj", ErrStateMismatch},
		{"received empty", "", "af0ifjsldkj", ErrStateMissing},
		{"expected empty", "af0ifjsldkj", "", ErrStateMissing},
		{"both empty", "", "", ErrStateMissing},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := ValidateState(tt.received, tt.expected); err != tt.want {
				t.Errorf("ValidateState = %v, want %v", err, tt.want)
			}
		})
	}
}

func TestStateErrors_Messages(t *testing.T) {
	got := []string{ErrStateMissing.Error(), ErrStateMismatch.Error()}
	want := []string{
		"token: state is missing from the callback or the client's stored request",
		"token: state does not match the expected value",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("messages = %q, want %q", got, want)
	}
}
