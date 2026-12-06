//go:build integration

package introspection_test

import (
	"context"
	"errors"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jamescrowley321/identity-model/go/internal/integrationtest"
	"github.com/jamescrowley321/identity-model/go/pkg/discovery"
	"github.com/jamescrowley321/identity-model/go/pkg/introspection"
	"github.com/jamescrowley321/identity-model/go/pkg/token"
)

// Introspection is only meaningful for opaque (reference) tokens, so these
// tests use the dedicated opaque-token client_credentials client rather than
// the default JWT-issuing one. Only the node-oidc-provider fixture provisions
// such a client (infra/node-oidc-provider/provider.js, surfaced via
// TEST_OPAQUE_CLIENT_ID); every other profile — IdentityServer, Ory, Descope —
// leaves it unset, so those runs skip.

// introspectionEndpoint discovers the provider's introspection_endpoint or
// skips. It also skips against any profile that does not provision an
// opaque-token client, which these tests require.
func introspectionEndpoint(t *testing.T, ctx context.Context, tc integrationtest.Config) string {
	t.Helper()
	if tc.OpaqueClientID == "" {
		t.Skip("no opaque-token client for this profile (TEST_OPAQUE_CLIENT_ID unset); introspection integration requires opaque tokens")
	}
	cfg, err := discovery.FetchConfiguration(ctx, tc.Issuer, discovery.WithInsecureAllowHTTP())
	if err != nil {
		integrationtest.FailUnreachable(t, "provider not reachable at %s (local: run `make infra-up`): %v", tc.Issuer, err)
	}
	if cfg.IntrospectionEndpoint == "" {
		t.Skip("discovery returned no introspection_endpoint")
	}
	return cfg.IntrospectionEndpoint
}

// endpoints discovers both the token and introspection endpoints.
func endpoints(t *testing.T, ctx context.Context, tc integrationtest.Config) (tokenEP, introspectEP string) {
	t.Helper()
	introspectEP = introspectionEndpoint(t, ctx, tc)
	cfg, err := discovery.FetchConfiguration(ctx, tc.Issuer, discovery.WithInsecureAllowHTTP())
	if err != nil {
		integrationtest.FailUnreachable(t, "provider not reachable: %v", err)
	}
	if cfg.TokenEndpoint == "" {
		t.Fatal("discovery returned no token_endpoint")
	}
	return cfg.TokenEndpoint, introspectEP
}

// INTR-001/INTR-006 (live): mint a real opaque access token from the local
// provider and introspect it — the response reports active=true and echoes the
// issuing client_id.
func TestIntegration_Introspect_ActiveOpaqueToken(t *testing.T) {
	tc := integrationtest.Load()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	tokenEP, introspectEP := endpoints(t, ctx, tc)

	resp, err := token.ClientCredentials(ctx, tokenEP, tc.OpaqueClientID, tc.OpaqueClientSecret,
		token.WithInsecureAllowHTTP())
	if err != nil {
		t.Fatalf("mint opaque token: %v", err)
	}
	if resp.AccessToken == "" {
		t.Fatal("empty access_token")
	}

	ir, err := introspection.Introspect(ctx, introspectEP, tc.OpaqueClientID, tc.OpaqueClientSecret,
		resp.AccessToken, introspection.WithInsecureAllowHTTP())
	if err != nil {
		t.Fatalf("Introspect active token: %v", err)
	}
	if !ir.Active {
		t.Fatalf("Active = false for a freshly issued token: %+v", ir)
	}
	if ir.ClientID != "" && ir.ClientID != tc.OpaqueClientID {
		t.Errorf("client_id = %q, want %q", ir.ClientID, tc.OpaqueClientID)
	}
}

// INTR-002 (live): introspecting an unknown/garbage token returns active=false.
func TestIntegration_Introspect_InactiveToken(t *testing.T) {
	tc := integrationtest.Load()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	introspectEP := introspectionEndpoint(t, ctx, tc)

	ir, err := introspection.Introspect(ctx, introspectEP, tc.OpaqueClientID, tc.OpaqueClientSecret,
		"definitely-not-a-real-token", introspection.WithInsecureAllowHTTP())
	if err != nil {
		t.Fatalf("Introspect garbage token: %v", err)
	}
	if ir.Active {
		t.Error("Active = true for a garbage token, want false")
	}
}

// INTR-005 (live): introspecting with wrong client credentials fails client
// authentication.
func TestIntegration_Introspect_BadClientAuth(t *testing.T) {
	tc := integrationtest.Load()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	introspectEP := introspectionEndpoint(t, ctx, tc)

	_, err := introspection.Introspect(ctx, introspectEP, tc.OpaqueClientID, "wrong-secret",
		"any-token", introspection.WithInsecureAllowHTTP())
	if err == nil {
		t.Fatal("expected client-authentication failure, got nil")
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

// RFC 7662 §2.1 / RFC 6749 §2.3.1 (live): an empty token or clientID is refused
// with its typed configuration error before any request, even against the
// provider's real introspection endpoint with real client credentials.
func TestIntegration_Introspect_RefusesEmptyInputsBeforeRequest(t *testing.T) {
	tc := integrationtest.Load()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	introspectEP := introspectionEndpoint(t, ctx, tc)

	cases := map[string]struct {
		clientID, token string
		want            error
	}{
		"empty token":    {tc.OpaqueClientID, "", introspection.ErrTokenRequired},
		"empty clientID": {"", "any-token", introspection.ErrClientIDRequired},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			client, sent := countingClient()
			_, err := introspection.Introspect(ctx, introspectEP, c.clientID, tc.OpaqueClientSecret, c.token,
				introspection.WithInsecureAllowHTTP(), introspection.WithHTTPClient(client))
			if !errors.Is(err, c.want) {
				t.Fatalf("error = %v, want %v", err, c.want)
			}
			if n := sent.Load(); n != 0 {
				t.Errorf("sent %d request(s), want none", n)
			}
		})
	}
}
