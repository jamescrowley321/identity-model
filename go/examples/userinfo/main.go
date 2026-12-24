// Command userinfo fetches an end-user's claims from the OpenID Connect
// UserInfo endpoint (OIDC Core 1.0 §5.3) using an access token.
//
// Against a real provider (the UserInfo endpoint discovered from the issuer):
//
//	go run ./examples/userinfo \
//	  -issuer https://accounts.example.com \
//	  -access-token "$ACCESS_TOKEN" \
//	  -expected-sub 248289761001 \
//	  -client-id my-client
//
// -expected-sub is the sub of the ID token issued with the access token; the
// UserInfo sub MUST match it (OIDC Core 1.0 §5.3.2). A signed (application/jwt)
// response is verified with jwt.Validate against the issuer's JWKS, with
// -client-id as the expected audience, before its sub is compared.
//
// With no -access-token, the example runs a self-contained demo: it serves a
// tiny UserInfo endpoint locally and fetches claims from it.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"time"

	"github.com/jamescrowley321/identity-model/go/pkg/discovery"
	"github.com/jamescrowley321/identity-model/go/pkg/jwks"
	"github.com/jamescrowley321/identity-model/go/pkg/jwt"
	"github.com/jamescrowley321/identity-model/go/pkg/userinfo"
)

func main() {
	issuer := flag.String("issuer", "", "OIDC issuer to discover the userinfo endpoint")
	endpoint := flag.String("userinfo-endpoint", "", "userinfo endpoint (overrides discovery)")
	accessToken := flag.String("access-token", "", "access token (empty runs the self-contained demo)")
	expectedSub := flag.String("expected-sub", "", "the ID token sub; the userinfo sub must equal it (required with -access-token)")
	clientID := flag.String("client-id", "", "client_id, the expected audience of a signed userinfo response")
	insecureHTTP := flag.Bool("insecure-http", false, "allow http:// endpoints (development only)")
	timeout := flag.Duration("timeout", 15*time.Second, "request timeout")
	flag.Parse()

	if *accessToken == "" {
		runDemo()
		return
	}

	// The context deadline bounds the whole call (discovery + fetch); no need to
	// also pass userinfo.WithTimeout, which would re-apply the same budget.
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	if *expectedSub == "" {
		fmt.Fprintln(os.Stderr, "-expected-sub (the ID token sub) is required")
		os.Exit(2)
	}

	opts := []userinfo.Option{}
	if *insecureHTTP {
		opts = append(opts, userinfo.WithInsecureAllowHTTP())
	}

	var cfg *discovery.ProviderConfiguration
	if *issuer != "" {
		dopts := []discovery.Option{}
		if *insecureHTTP {
			dopts = append(dopts, discovery.WithInsecureAllowHTTP())
		}
		var err error
		cfg, err = discovery.FetchConfiguration(ctx, *issuer, dopts...)
		if err != nil {
			fmt.Fprintf(os.Stderr, "discovery failed: %v\n", err)
			os.Exit(1)
		}
	}

	target := *endpoint
	if target == "" {
		if cfg == nil {
			fmt.Fprintln(os.Stderr, "either -issuer or -userinfo-endpoint is required")
			os.Exit(2)
		}
		target = cfg.UserInfoEndpoint
		if target == "" {
			fmt.Fprintln(os.Stderr, "provider advertises no userinfo_endpoint")
			os.Exit(1)
		}
	}

	resp, err := userinfo.Fetch(ctx, target, *accessToken, *expectedSub, opts...)
	var se *userinfo.SubjectError
	if errors.As(err, &se) && se.Kind == userinfo.SubjectUnverifiable {
		verifySigned(ctx, cfg, *clientID, *expectedSub, *insecureHTTP, se.UnverifiedJWT)
		return
	}
	if err != nil {
		var ue *userinfo.UserInfoError
		if errors.As(err, &ue) {
			fmt.Fprintf(os.Stderr, "userinfo rejected (HTTP %d): %s\n", ue.StatusCode, ue.WWWAuthenticate)
		} else {
			fmt.Fprintf(os.Stderr, "userinfo failed: %v\n", err)
		}
		os.Exit(1)
	}
	printClaims(resp)
}

// runDemo serves a tiny UserInfo endpoint locally and fetches claims from it,
// so the example is runnable with no real provider or token.
func runDemo() {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer demo-token" {
			w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"sub": "248289761001",
			"name": "Jane Doe",
			"preferred_username": "j.doe",
			"email": "janedoe@example.com",
			"email_verified": true,
			"department": "Engineering"
		}`))
	}))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	resp, err := userinfo.Fetch(ctx, srv.URL, "demo-token", "248289761001",
		userinfo.WithInsecureAllowHTTP())
	if err != nil {
		fmt.Fprintf(os.Stderr, "demo fetch failed: %v\n", err)
		os.Exit(1)
	}
	fmt.Println("Self-contained demo — subject validation passed.")
	printClaims(resp)
}

// verifySigned handles a signed (application/jwt) UserInfo response: Fetch
// cannot compare the sub of an unverified JWT, so the example verifies it with
// jwt.Validate against the issuer's JWKS (aud = client_id, iss = the OP
// issuer) and only then compares its sub with the ID token's (§5.3.2).
// jwt.Validate requires exp and iat (RFC 9068 §2.2, access-token rules), so a
// signed response without them fails here until identity-model#1246.
func verifySigned(ctx context.Context, cfg *discovery.ProviderConfiguration, clientID, expectedSub string, insecureHTTP bool, signed string) {
	if cfg == nil || clientID == "" {
		fmt.Fprintln(os.Stderr, "signed userinfo response: -issuer and -client-id are needed to verify it")
		os.Exit(1)
	}
	kopts := []jwks.Option{}
	if insecureHTTP {
		kopts = append(kopts, jwks.WithInsecureAllowHTTP())
	}
	keySet, err := jwks.FetchKeySet(ctx, cfg.JWKSURI, kopts...)
	if err != nil {
		fmt.Fprintf(os.Stderr, "fetch JWKS: %v\n", err)
		os.Exit(1)
	}
	claims, err := jwt.Validate(ctx, signed, keySet,
		jwt.WithExpectedIssuer(cfg.Issuer), jwt.WithExpectedAudience(clientID))
	if err != nil {
		fmt.Fprintf(os.Stderr, "signed userinfo response did not verify: %v\n", err)
		os.Exit(1)
	}
	if claims.Subject != expectedSub {
		fmt.Fprintf(os.Stderr, "userinfo sub %q does not match the ID token sub %q\n", claims.Subject, expectedSub)
		os.Exit(1)
	}
	fmt.Printf("sub:   %s (signed response, verified)\n", claims.Subject)
}

func printClaims(resp *userinfo.UserInfoResponse) {
	fmt.Printf("sub:   %s\n", resp.Sub)
	fmt.Printf("name:  %s\n", resp.Name)
	fmt.Printf("email: %s\n", resp.Email)
	fmt.Println("all claims:")
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(resp.Claims())
}
