package token

import (
	"errors"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strings"
)

// ErrInvalidAuthorizationRequest is returned by [AuthorizationURL], before
// anything is built, for a blank or unparseable authorization endpoint, an
// extra parameter that names a reserved parameter, an endpoint query that
// already carries a parameter the request sets (RFC 6749 §3.1), a
// [WithCodeChallenge] whose challenge or method is empty (RFC 7636 §4.3), or
// a method other than S256 or plain. The error text names the cause.
var ErrInvalidAuthorizationRequest = errors.New("token: invalid authorization request")

// ProtocolParameterReason names the request-parameter rule a
// [ProtocolParameterError] reports.
type ProtocolParameterReason string

// ProtocolParameterReason values.
const (
	// NotAbsoluteURI: the value has no RFC 3986 §3.1 scheme, so it is not an
	// absolute URI (RFC 6749 §3.1.2, RFC 8707 §2).
	NotAbsoluteURI ProtocolParameterReason = "not_absolute_uri"
	// URIHasFragment: the value has a fragment component, even an empty one
	// (RFC 6749 §3.1.2, RFC 8707 §2).
	URIHasFragment ProtocolParameterReason = "uri_has_fragment"
)

// ProtocolParameterError is returned by [AuthorizationURL], before anything is
// built, when the redirect_uri or a resource extra parameter is not an
// absolute URI without a fragment. A query component is allowed.
type ProtocolParameterError struct {
	// Reason is the rule the value breaks.
	Reason ProtocolParameterReason
	// Parameter is the request parameter, "redirect_uri" or "resource".
	Parameter string
}

func (e *ProtocolParameterError) Error() string {
	if e.Reason == URIHasFragment {
		return fmt.Sprintf("token: %s must not include a fragment component (%s)", e.Parameter, e.Reason)
	}
	return fmt.Sprintf("token: %s must be an absolute URI (%s)", e.Parameter, e.Reason)
}

// reservedAuthorizeParams are set by AuthorizationURL's own arguments and
// options; an extra parameter may not name them.
var reservedAuthorizeParams = []string{
	"client_id",
	"redirect_uri",
	"scope",
	"response_type",
	"state",
	"nonce",
	"code_challenge",
	"code_challenge_method",
}

// authorizeConfig holds the optional authorization request parameters. A nil
// pointer is an omitted parameter.
type authorizeConfig struct {
	scope               string
	responseType        string
	state               *string
	nonce               *string
	pkceSet             bool
	codeChallenge       string
	codeChallengeMethod string
	extra               map[string]string
}

// AuthorizeOption configures [AuthorizationURL].
type AuthorizeOption func(*authorizeConfig)

// WithAuthorizationScope sets the space-delimited scope (default "openid",
// OIDC Core 1.0 §3.1.2.1).
func WithAuthorizationScope(scope string) AuthorizeOption {
	return func(c *authorizeConfig) { c.scope = scope }
}

// WithResponseType sets the response_type (default "code", RFC 6749 §4.1.1).
func WithResponseType(responseType string) AuthorizeOption {
	return func(c *authorizeConfig) { c.responseType = responseType }
}

// WithState sets the state parameter the callback must echo (RFC 6749
// §4.1.1). Without this option no state is sent; check the callback's state
// with [ValidateState].
func WithState(state string) AuthorizeOption {
	return func(c *authorizeConfig) { c.state = &state }
}

// WithNonce sets the OIDC nonce the ID Token must carry (OIDC Core 1.0
// §3.1.2.1). Without this option no nonce is sent.
func WithNonce(nonce string) AuthorizeOption {
	return func(c *authorizeConfig) { c.nonce = &nonce }
}

// WithCodeChallenge sets the PKCE code_challenge and code_challenge_method
// (RFC 7636 §4.3), e.g. [S256Challenge] of the verifier with
// [ChallengeMethodS256]. Both must be non-empty, and the method must be S256
// or plain: an empty pair is refused, never read as "no PKCE".
func WithCodeChallenge(challenge, method string) AuthorizeOption {
	return func(c *authorizeConfig) {
		c.pkceSet = true
		c.codeChallenge = challenge
		c.codeChallengeMethod = method
	}
}

// WithAuthorizationParam adds an extra query parameter, e.g. prompt or a
// resource indicator (RFC 8707 §2, which must be an absolute URI without a
// fragment). A later value for the same name replaces an earlier one. A name
// the builder sets itself (client_id, redirect_uri, scope, response_type,
// state, nonce, code_challenge, code_challenge_method) is refused.
func WithAuthorizationParam(name, value string) AuthorizeOption {
	return func(c *authorizeConfig) {
		if c.extra == nil {
			c.extra = map[string]string{}
		}
		c.extra[name] = value
	}
}

// AuthorizationURL builds the authorization endpoint URL of an authorization
// code request (RFC 6749 §4.1.1, OIDC Core 1.0 §3.1.2.1, RFC 7636 §4.3).
//
// The URL carries client_id, redirect_uri, scope (default "openid") and
// response_type (default "code"); state, nonce and the PKCE parameters only
// when their options are given; and every [WithAuthorizationParam]. The
// endpoint's fragment is dropped and its other query parameters kept.
//
// Errors, returned before anything is built: [ErrInvalidAuthorizationRequest]
// for a blank or unparseable endpoint, a reserved extra parameter, an
// endpoint query that already names a reserved or extra parameter (RFC 6749
// §3.1: a parameter MUST NOT be sent more than once), or a PKCE challenge or
// method that is empty or unknown; a [*ProtocolParameterError] when
// redirectURI, or a resource extra parameter, is not an absolute URI without
// a fragment (RFC 6749 §3.1.2, RFC 8707 §2).
func AuthorizationURL(authorizationEndpoint, clientID, redirectURI string, opts ...AuthorizeOption) (string, error) {
	cfg := authorizeConfig{scope: "openid", responseType: "code"}
	for _, opt := range opts {
		opt(&cfg)
	}
	if strings.TrimSpace(authorizationEndpoint) == "" {
		return "", fmt.Errorf("%w: the authorization endpoint is required", ErrInvalidAuthorizationRequest)
	}
	for _, name := range slices.Sorted(maps.Keys(cfg.extra)) {
		if slices.Contains(reservedAuthorizeParams, name) {
			return "", fmt.Errorf("%w: extra parameter %q is reserved", ErrInvalidAuthorizationRequest, name)
		}
	}
	if cfg.pkceSet && (cfg.codeChallenge == "" || cfg.codeChallengeMethod == "") {
		return "", fmt.Errorf("%w: code_challenge and code_challenge_method must both be non-empty (RFC 7636 §4.3)",
			ErrInvalidAuthorizationRequest)
	}
	if cfg.pkceSet && cfg.codeChallengeMethod != ChallengeMethodS256 && cfg.codeChallengeMethod != ChallengeMethodPlain {
		return "", fmt.Errorf("%w: code_challenge_method must be %q or %q, got %q",
			ErrInvalidAuthorizationRequest, ChallengeMethodS256, ChallengeMethodPlain, cfg.codeChallengeMethod)
	}
	if err := checkAbsoluteURIWithoutFragment(redirectURI, "redirect_uri"); err != nil {
		return "", err
	}
	if resource, ok := cfg.extra["resource"]; ok {
		if err := checkAbsoluteURIWithoutFragment(resource, "resource"); err != nil {
			return "", err
		}
	}

	endpoint, _, _ := strings.Cut(authorizationEndpoint, "#")
	parsed, err := url.Parse(endpoint)
	if err != nil {
		return "", fmt.Errorf("%w: authorization endpoint %q: %w", ErrInvalidAuthorizationRequest, endpoint, err)
	}
	if err := checkEndpointQuery(parsed.RawQuery, cfg.extra); err != nil {
		return "", err
	}

	params := url.Values{}
	params.Set("client_id", clientID)
	params.Set("redirect_uri", redirectURI)
	params.Set("scope", cfg.scope)
	params.Set("response_type", cfg.responseType)
	if cfg.state != nil {
		params.Set("state", *cfg.state)
	}
	if cfg.nonce != nil {
		params.Set("nonce", *cfg.nonce)
	}
	if cfg.pkceSet {
		params.Set("code_challenge", cfg.codeChallenge)
		params.Set("code_challenge_method", cfg.codeChallengeMethod)
	}
	for name, value := range cfg.extra {
		params.Set(name, value)
	}

	return endpoint + querySeparator(parsed) + params.Encode(), nil
}

// querySeparator is what goes between the endpoint and the request
// parameters: nothing after a bare "?" or a query's trailing "&", "&" after
// any other query (even one whose last value ends with "?"), else "?".
func querySeparator(endpoint *url.URL) string {
	if endpoint.RawQuery == "" {
		if endpoint.ForceQuery {
			return ""
		}
		return "?"
	}
	if strings.HasSuffix(endpoint.RawQuery, "&") {
		return ""
	}
	return "&"
}

// checkEndpointQuery refuses an endpoint query that already carries a
// parameter the request sets: a reserved parameter (whether or not its option
// is given) or an extra parameter's name. RFC 6749 §3.1: request parameters
// MUST NOT be included more than once. Names are compared after
// percent-decoding; a name with an invalid escape is compared as written.
func checkEndpointQuery(rawQuery string, extra map[string]string) error {
	for piece := range strings.SplitSeq(rawQuery, "&") {
		rawName, _, _ := strings.Cut(piece, "=")
		name, err := url.QueryUnescape(rawName)
		if err != nil {
			// An invalid escape stays as written, as form decoding does.
			name = rawName
		}
		_, isExtra := extra[name]
		if isExtra || slices.Contains(reservedAuthorizeParams, name) {
			return fmt.Errorf("%w: the authorization endpoint query already carries %q (RFC 6749 §3.1)",
				ErrInvalidAuthorizationRequest, name)
		}
	}
	return nil
}

// checkAbsoluteURIWithoutFragment reports a value that has no RFC 3986 §3.1
// scheme (ALPHA *( ALPHA / DIGIT / "+" / "-" / "." ) ":") or that has a
// fragment.
func checkAbsoluteURIWithoutFragment(value, parameter string) error {
	if !hasScheme(value) {
		return &ProtocolParameterError{Reason: NotAbsoluteURI, Parameter: parameter}
	}
	if strings.Contains(value, "#") {
		return &ProtocolParameterError{Reason: URIHasFragment, Parameter: parameter}
	}
	return nil
}

func hasScheme(value string) bool {
	scheme, _, found := strings.Cut(value, ":")
	if !found || scheme == "" || !isASCIILetter(scheme[0]) {
		return false
	}
	for i := 1; i < len(scheme); i++ {
		c := scheme[i]
		if !isASCIILetter(c) && !(c >= '0' && c <= '9') && c != '+' && c != '-' && c != '.' {
			return false
		}
	}
	return true
}

func isASCIILetter(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}
