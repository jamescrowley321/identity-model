//go:build integration

package token_test

import (
	"context"
	"errors"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jamescrowley321/identity-model/go/internal/integrationtest"
	"github.com/jamescrowley321/identity-model/go/pkg/discovery"
	"github.com/jamescrowley321/identity-model/go/pkg/token"
)

// tokenEndpoint discovers the live provider's token_endpoint or skips.
func tokenEndpoint(t *testing.T, ctx context.Context, tc integrationtest.Config) string {
	t.Helper()
	var dopts []discovery.Option
	if tc.AllowHTTP {
		dopts = append(dopts, discovery.WithInsecureAllowHTTP())
	}
	cfg, err := discovery.FetchConfiguration(ctx, tc.Issuer, dopts...)
	if err != nil {
		integrationtest.FailUnreachable(t, "provider not reachable at %s (local: run `make infra-up`): %v", tc.Issuer, err)
	}
	if cfg.TokenEndpoint == "" {
		t.Fatalf("discovery returned no token_endpoint")
	}
	return cfg.TokenEndpoint
}

// CC-001/CC-002 (live): the client credentials grant obtains a real access
// token from the provider using client_secret_basic.
func TestIntegration_ClientCredentials_AgainstLiveProvider(t *testing.T) {
	tc := integrationtest.Load()
	if tc.ClientID == "" {
		t.Skip("TEST_CLIENT_ID not set for this provider profile")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	endpoint := tokenEndpoint(t, ctx, tc)

	opts := []token.Option{token.WithScopes(tc.Scopes()...)}
	if tc.AllowHTTP {
		opts = append(opts, token.WithInsecureAllowHTTP())
	}
	resp, err := token.ClientCredentials(ctx, endpoint, tc.ClientID, tc.ClientSecret, opts...)
	if err != nil {
		t.Fatalf("ClientCredentials against live provider: %v", err)
	}
	if resp.AccessToken == "" {
		t.Errorf("empty access_token: %+v", resp)
	}
	if resp.TokenType == "" {
		t.Errorf("empty token_type: %+v", resp)
	}
}

// CC-004 (live): a bad client secret produces a typed TokenError from the live
// provider, exercising the real RFC 6749 §5.2 error path.
func TestIntegration_ClientCredentials_InvalidClient(t *testing.T) {
	tc := integrationtest.Load()
	if tc.ClientID == "" {
		t.Skip("TEST_CLIENT_ID not set for this provider profile")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	endpoint := tokenEndpoint(t, ctx, tc)

	opts := []token.Option{}
	if tc.AllowHTTP {
		opts = append(opts, token.WithInsecureAllowHTTP())
	}
	_, err := token.ClientCredentials(ctx, endpoint, tc.ClientID, "wrong-secret", opts...)
	var te *token.TokenError
	var re *token.RequestError
	switch {
	case errors.As(err, &te):
		if te.Code == "" {
			t.Errorf("token error has empty code: %+v", te)
		}
	case errors.As(err, &re):
		// Some providers (e.g. Descope) reject bad credentials with a
		// proprietary, non-RFC 6749 error body; the client surfaces those as
		// a typed RequestError carrying the HTTP status.
		if re.StatusCode < 400 || re.StatusCode >= 500 {
			t.Errorf("StatusCode = %d, want 4xx: %+v", re.StatusCode, re)
		}
	default:
		t.Fatalf("error = %v, want *token.TokenError or *token.RequestError", err)
	}
}

// ACG-001..ACG-003 (live, end-to-end): a full headless authorization-code +
// PKCE round-trip against node-oidc-provider's devInteractions — authorize,
// automated login + consent, callback code, then the real token-endpoint
// exchange with the code_verifier (CONS-1.4, carried AC-0A.5: authz-code+PKCE
// completes with no browser interaction). Skips on provider profiles without
// devInteractions (IdentityServer, cloud providers).
func TestIntegration_AuthorizationCode_PKCE_EndToEnd(t *testing.T) {
	tc := integrationtest.Load()
	if tc.PublicClientID == "" {
		t.Skip("TEST_PKCE_PUBLIC_CLIENT_ID not set for this provider profile")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	var dopts []discovery.Option
	if tc.AllowHTTP {
		dopts = append(dopts, discovery.WithInsecureAllowHTTP())
	}
	cfg, err := discovery.FetchConfiguration(ctx, tc.Issuer, dopts...)
	if err != nil {
		integrationtest.FailUnreachable(t, "provider not reachable at %s (local: run `make infra-up`): %v", tc.Issuer, err)
	}
	if cfg.AuthorizationEndpoint == "" {
		t.Skip("provider advertises no authorization_endpoint")
	}

	verifier, err := token.GenerateCodeVerifier()
	if err != nil {
		t.Fatalf("GenerateCodeVerifier: %v", err)
	}
	state, err := token.GenerateCodeVerifier()
	if err != nil {
		t.Fatalf("generate state: %v", err)
	}

	// The authorize request is the library's own (ACG-007), and the callback
	// state is checked with the library's constant-time check (ACG-009).
	authURL, err := token.AuthorizationURL(cfg.AuthorizationEndpoint, tc.PublicClientID, tc.RedirectURI,
		token.WithState(state),
		token.WithNonce("n-"+state),
		token.WithCodeChallenge(token.S256Challenge(verifier), token.ChallengeMethodS256),
		token.WithAuthorizationParam("prompt", "consent"))
	if err != nil {
		t.Fatalf("AuthorizationURL: %v", err)
	}
	res, err := integrationtest.PerformAuthCodeFlowURL(ctx, authURL, cfg.AuthorizationEndpoint, tc.RedirectURI)
	if errors.Is(err, integrationtest.ErrNoDevInteractions) {
		t.Skipf("headless flow unavailable on this profile: %v", err)
	}
	if err != nil {
		t.Fatalf("PerformAuthCodeFlowURL: %v", err)
	}
	if err := token.ValidateState(res.State, state); err != nil {
		t.Fatalf("ValidateState(callback %q, sent %q): %v", res.State, state, err)
	}
	if err := token.ValidateState(res.State, state+"x"); !errors.Is(err, token.ErrStateMismatch) {
		t.Errorf("ValidateState against another request's state = %v, want ErrStateMismatch", err)
	}

	opts := []token.Option{token.WithCodeVerifier(verifier)}
	if tc.AllowHTTP {
		opts = append(opts, token.WithInsecureAllowHTTP())
	}
	resp, err := token.AuthorizationCode(ctx, cfg.TokenEndpoint, tc.PublicClientID,
		res.Code, tc.RedirectURI, opts...)
	if err != nil {
		t.Fatalf("AuthorizationCode exchange: %v", err)
	}
	if resp.AccessToken == "" {
		t.Errorf("empty access_token: %+v", resp)
	}
	if resp.IDToken == "" {
		t.Errorf("empty id_token for an openid-scoped code flow: %+v", resp)
	}
}

// ACG-004/ACG-005 (live, partial): exchanging an invalid authorization
// code carrying a PKCE code_verifier reaches the live token endpoint and is
// rejected with a typed TokenError. This confirms the request shape (grant
// type, code, code_verifier) and live error parsing independent of the
// end-to-end flow above.
func TestIntegration_AuthorizationCode_PKCE_Rejected(t *testing.T) {
	tc := integrationtest.Load()
	if tc.PublicClientID == "" {
		t.Skip("TEST_PKCE_PUBLIC_CLIENT_ID not set for this provider profile")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	endpoint := tokenEndpoint(t, ctx, tc)

	verifier, err := token.GenerateCodeVerifier()
	if err != nil {
		t.Fatalf("GenerateCodeVerifier: %v", err)
	}

	opts := []token.Option{token.WithCodeVerifier(verifier)}
	if tc.AllowHTTP {
		opts = append(opts, token.WithInsecureAllowHTTP())
	}
	_, err = token.AuthorizationCode(ctx, endpoint, tc.PublicClientID, "invalid-code",
		tc.RedirectURI, opts...)
	var te *token.TokenError
	if !errors.As(err, &te) {
		t.Fatalf("error = %v, want *token.TokenError (invalid_grant)", err)
	}
}

// countingTransport counts the requests that reach the network, so a live test
// can assert that a refused call sent nothing to the provider.
type countingTransport struct{ n *atomic.Int64 }

func (c countingTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	c.n.Add(1)
	return http.DefaultTransport.RoundTrip(r)
}

func countingClient() (*http.Client, *atomic.Int64) {
	n := &atomic.Int64{}
	return &http.Client{Transport: countingTransport{n: n}}, n
}

// RFC 6749 §3.2 (live): an empty code or clientID is refused with its typed
// configuration error before any request, even against the provider's real
// token endpoint with real client credentials.
func TestIntegration_TokenRequests_RefuseEmptyInputsBeforeRequest(t *testing.T) {
	tc := integrationtest.Load()
	if tc.ClientID == "" {
		t.Skip("TEST_CLIENT_ID not set for this provider profile")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	endpoint := tokenEndpoint(t, ctx, tc)

	cases := map[string]struct {
		want error
		call func(opts ...token.Option) error
	}{
		"empty code": {token.ErrCodeRequired, func(opts ...token.Option) error {
			_, err := token.AuthorizationCode(ctx, endpoint, tc.ClientID, "", "https://rp.example.com/cb",
				append(opts, token.WithClientSecret(tc.ClientSecret))...)
			return err
		}},
		"empty clientID, client_credentials": {token.ErrClientIDRequired, func(opts ...token.Option) error {
			_, err := token.ClientCredentials(ctx, endpoint, "", tc.ClientSecret, opts...)
			return err
		}},
		"empty clientSecret, client_credentials": {token.ErrClientSecretRequired, func(opts ...token.Option) error {
			_, err := token.ClientCredentials(ctx, endpoint, tc.ClientID, "", opts...)
			return err
		}},
		"empty clientSecret, client_credentials post": {token.ErrClientSecretRequired, func(opts ...token.Option) error {
			_, err := token.ClientCredentials(ctx, endpoint, tc.ClientID, "",
				append(opts, token.WithClientAuth(token.ClientSecretPost))...)
			return err
		}},
		"empty clientID, authorization_code": {token.ErrClientIDRequired, func(opts ...token.Option) error {
			_, err := token.AuthorizationCode(ctx, endpoint, "", "code", "https://rp.example.com/cb",
				append(opts, token.WithClientSecret(tc.ClientSecret))...)
			return err
		}},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			client, sent := countingClient()
			opts := []token.Option{token.WithHTTPClient(client)}
			if tc.AllowHTTP {
				opts = append(opts, token.WithInsecureAllowHTTP())
			}
			err := c.call(opts...)
			if !errors.Is(err, c.want) {
				t.Fatalf("error = %v, want %v", err, c.want)
			}
			if n := sent.Load(); n != 0 {
				t.Errorf("sent %d request(s), want none", n)
			}
		})
	}
}
