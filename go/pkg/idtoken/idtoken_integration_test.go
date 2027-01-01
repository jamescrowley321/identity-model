//go:build integration

package idtoken_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/jamescrowley321/identity-model/go/internal/integrationtest"
	"github.com/jamescrowley321/identity-model/go/pkg/discovery"
	"github.com/jamescrowley321/identity-model/go/pkg/idtoken"
	"github.com/jamescrowley321/identity-model/go/pkg/jwks"
	"github.com/jamescrowley321/identity-model/go/pkg/jwt"
	"github.com/jamescrowley321/identity-model/go/pkg/token"
)

// A fixed nonce/max_age sent on the authorization request so node-oidc echoes a
// nonce and an auth_time into the minted ID Token, letting the live suite
// exercise the §3.1.3.7 nonce (step 11) and max_age/auth_time (step 12) bindings
// on a real token — mirroring the Python integration suite.
const (
	liveNonce  = "live-go-id-token-nonce-9f83c1"
	liveMaxAge = 3600
)

// liveIDToken runs a full headless authorization-code + PKCE flow (requesting a
// nonce and max_age), exchanges the code, and returns the real ID Token, the
// access token, the client_id and the discovered issuer/keyset — or skips when
// the selected profile cannot run the automated flow. It mirrors the Python
// suite's id_token_flow fixture.
type liveIDTokenResult struct {
	idToken     string
	accessToken string
	clientID    string
	issuer      string
	keySet      *jwks.JSONWebKeySet
	allowHTTP   bool
	// nonce is the nonce argument matching the minted token: the nonce sent,
	// or NoNonce when the OP did not echo it (TestIntegration_ValidateIDToken_NonceBinding
	// skips in that case).
	nonce idtoken.Nonce
}

func obtainLiveIDToken(t *testing.T, ctx context.Context) liveIDTokenResult {
	t.Helper()
	tc := integrationtest.Load()
	if tc.PublicClientID == "" {
		t.Skip("TEST_PKCE_PUBLIC_CLIENT_ID not set for this provider profile")
	}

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

	res, err := integrationtest.PerformAuthCodeFlow(ctx, cfg.AuthorizationEndpoint,
		tc.PublicClientID, tc.RedirectURI, "openid", token.S256Challenge(verifier), state,
		func(v url.Values) {
			v.Set("nonce", liveNonce)
			v.Set("max_age", strconv.Itoa(liveMaxAge))
		})
	if errors.Is(err, integrationtest.ErrNoDevInteractions) {
		t.Skipf("headless flow unavailable on this profile: %v", err)
	}
	if err != nil {
		t.Fatalf("PerformAuthCodeFlow: %v", err)
	}

	opts := []token.Option{token.WithCodeVerifier(verifier)}
	if tc.AllowHTTP {
		opts = append(opts, token.WithInsecureAllowHTTP())
	}
	tokenResp, err := token.AuthorizationCode(ctx, cfg.TokenEndpoint, tc.PublicClientID,
		res.Code, tc.RedirectURI, opts...)
	if err != nil {
		t.Fatalf("AuthorizationCode exchange: %v", err)
	}
	if tokenResp.IDToken == "" {
		t.Skip("auth-code token response carried no id_token (openid scope not honoured)")
	}

	var jopts []jwks.Option
	if tc.AllowHTTP {
		jopts = append(jopts, jwks.WithInsecureAllowHTTP())
	}
	set, err := jwks.FetchKeySet(ctx, cfg.JWKSURI, jopts...)
	if err != nil {
		t.Fatalf("fetch live jwks: %v", err)
	}

	nonce := idtoken.NoNonce()
	if _, echoed := decodeUnverifiedClaims(t, tokenResp.IDToken)["nonce"]; echoed {
		nonce = idtoken.SentNonce(liveNonce)
	}

	return liveIDTokenResult{
		nonce:       nonce,
		idToken:     tokenResp.IDToken,
		accessToken: tokenResp.AccessToken,
		clientID:    tc.PublicClientID,
		issuer:      tc.Issuer,
		keySet:      set,
		allowHTTP:   tc.AllowHTTP,
	}
}

// decodeUnverifiedClaims reads an ID Token's claims WITHOUT verifying — only to
// branch on the presence of provider-optional claims (nonce/auth_time/at_hash).
func decodeUnverifiedClaims(t *testing.T, idToken string) map[string]any {
	t.Helper()
	parts := strings.Split(idToken, ".")
	if len(parts) != 3 {
		t.Fatalf("id_token is not a 3-part JWS")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("decode id_token payload: %v", err)
	}
	var claims map[string]any
	if err := json.Unmarshal(payload, &claims); err != nil {
		t.Fatalf("parse id_token payload: %v", err)
	}
	return claims
}

// TestIntegration_ValidateIDToken_BaseProfile proves the full public entry point
// ValidateIDToken end-to-end against a live OP: a genuine ID Token is minted via
// a real auth-code + PKCE flow, its signature is verified against the OP's live
// JWKS, and the ID-Token profile (sub + the opt-in azp rules + the requested
// nonce/max_age) is enforced on the real claims. node-oidc-provider's code-flow ID Token does not
// carry an at_hash (OPs emit it only for authorization-endpoint responses), so
// at_hash is asserted only when the OP actually mints one — that leg guards
// itself and documents the reason. at_hash coverage otherwise lives in the
// spec vectors.
func TestIntegration_ValidateIDToken_BaseProfile(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	live := obtainLiveIDToken(t, ctx)

	claims, err := idtoken.ValidateIDToken(ctx, live.idToken, live.keySet, live.nonce,
		idtoken.WithIssuer(live.issuer),
		idtoken.WithClientID(live.clientID),
		idtoken.WithAZPValidation(),
	)
	if err != nil {
		t.Fatalf("ValidateIDToken against live provider: %v", err)
	}
	if claims.Subject == "" {
		t.Errorf("validated ID Token is missing the required sub claim")
	}
	if claims.Issuer != live.issuer {
		t.Errorf("iss = %q, want %q", claims.Issuer, live.issuer)
	}
	if !claims.Audience.Contains(live.clientID) {
		t.Errorf("aud %v does not contain the RP client_id %q", claims.Audience, live.clientID)
	}
	if claims.Expiry == nil || claims.IssuedAt == nil || !claims.Expiry.After(claims.IssuedAt.Time) {
		t.Errorf("expected exp after iat, got exp=%v iat=%v", claims.Expiry, claims.IssuedAt)
	}
}

// TestIntegration_ValidateIDToken_IssuerRequired confirms §3.1.3.7 step 2 on a
// real ID Token: with no OP issuer configured (omitted, empty or blank) the call
// is refused with ErrIssuerRequired instead of accepting any iss, and a
// different issuer is rejected by the iss check.
func TestIntegration_ValidateIDToken_IssuerRequired(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	live := obtainLiveIDToken(t, ctx)

	for name, opts := range map[string][]idtoken.Option{
		"omitted": {idtoken.WithClientID(live.clientID)},
		"empty":   {idtoken.WithIssuer(""), idtoken.WithClientID(live.clientID)},
		"blank":   {idtoken.WithIssuer("  "), idtoken.WithClientID(live.clientID)},
	} {
		if _, err := idtoken.ValidateIDToken(ctx, live.idToken, live.keySet, live.nonce, opts...); !errors.Is(err, idtoken.ErrIssuerRequired) {
			t.Errorf("%s issuer: err = %v, want ErrIssuerRequired", name, err)
		}
	}

	_, err := idtoken.ValidateIDToken(ctx, live.idToken, live.keySet, live.nonce,
		idtoken.WithIssuer(live.issuer+"/other"),
		idtoken.WithClientID(live.clientID),
	)
	var cve *jwt.ClaimValidationError
	if !errors.As(err, &cve) || cve.Claim != "iss" {
		t.Fatalf("a different issuer: err = %v, want *jwt.ClaimValidationError{Claim: iss}", err)
	}
}

// TestIntegration_ValidateIDToken_WrongAudience confirms the same real ID Token
// is rejected by the base validation when validated for a different client_id.
func TestIntegration_ValidateIDToken_WrongAudience(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	live := obtainLiveIDToken(t, ctx)

	_, err := idtoken.ValidateIDToken(ctx, live.idToken, live.keySet, live.nonce,
		idtoken.WithIssuer(live.issuer),
		idtoken.WithClientID("some-other-audience"),
	)
	if err == nil {
		t.Fatalf("expected rejection for a mismatched audience, got nil")
	}
}

// TestIntegration_Validate_AudienceRequired confirms RFC 7519 §4.1.3 (JWT-019)
// on a real provider-signed token, whose aud names the RP: base validation with
// no expected audience rejects it on aud instead of skipping the check, and the
// same token passes once the audience is named.
func TestIntegration_Validate_AudienceRequired(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	live := obtainLiveIDToken(t, ctx)
	want := jwt.ClaimValidationError{Claim: "aud", Reason: "token names an audience but no expected audience is configured"}

	for name, opts := range map[string][]jwt.Option{
		"omitted": {jwt.WithExpectedIssuer(live.issuer)},
		"empty":   {jwt.WithExpectedIssuer(live.issuer), jwt.WithExpectedAudience("")},
	} {
		_, err := jwt.Validate(ctx, live.idToken, live.keySet, opts...)
		var cve *jwt.ClaimValidationError
		if !errors.As(err, &cve) || *cve != want {
			t.Errorf("jwt.Validate, audience %s: err = %v, want %#v", name, err, want)
		}
	}

	if _, err := jwt.Validate(ctx, live.idToken, live.keySet,
		jwt.WithExpectedIssuer(live.issuer), jwt.WithExpectedAudience(live.clientID)); err != nil {
		t.Fatalf("jwt.Validate with the RP as audience: %v", err)
	}
}

// TestIntegration_ClientIDRequired confirms §3.1.3.7 step 3 (IDT-020, #1210)
// on a real ID Token: with no client_id, even when every real aud value is
// trusted through WithTrustedAudiences, ValidateIDToken and ValidateClaims
// refuse with ErrClientIDRequired instead of accepting; with the client_id the
// same claims validate.
func TestIntegration_ClientIDRequired(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	live := obtainLiveIDToken(t, ctx)
	claims := decodeUnverifiedClaims(t, live.idToken)
	alg, _ := decodeUnverifiedHeader(t, live.idToken)["alg"].(string)
	trusted := idtoken.WithTrustedAudiences(liveAudiences(t, claims)...)

	for name, opts := range map[string][]idtoken.Option{
		"omitted": {trusted},
		"empty":   {trusted, idtoken.WithClientID("")},
	} {
		_, err := idtoken.ValidateIDToken(ctx, live.idToken, live.keySet, live.nonce,
			append([]idtoken.Option{idtoken.WithIssuer(live.issuer)}, opts...)...)
		if !errors.Is(err, idtoken.ErrClientIDRequired) {
			t.Errorf("ValidateIDToken, client_id %s: err = %v, want ErrClientIDRequired", name, err)
		}
		if err := idtoken.ValidateClaims(claims, alg, live.nonce, opts...); !errors.Is(err, idtoken.ErrClientIDRequired) {
			t.Errorf("ValidateClaims, client_id %s: err = %v, want ErrClientIDRequired", name, err)
		}
	}

	if err := idtoken.ValidateClaims(claims, alg, live.nonce, trusted, idtoken.WithClientID(live.clientID)); err != nil {
		t.Fatalf("ValidateClaims on the live claims with the client_id: %v", err)
	}
}

// liveAudiences returns the real token's aud values, a string or an array.
func liveAudiences(t *testing.T, claims map[string]any) []string {
	t.Helper()
	switch aud := claims["aud"].(type) {
	case string:
		return []string{aud}
	case []any:
		out := make([]string, 0, len(aud))
		for _, a := range aud {
			s, ok := a.(string)
			if !ok {
				t.Fatalf("live aud element %v is not a string", a)
			}
			out = append(out, s)
		}
		return out
	default:
		t.Fatalf("live aud %v is neither a string nor an array", claims["aud"])
		return nil
	}
}

// TestIntegration_ValidateIDToken_NonceBinding exercises the §3.1.3.7 step 11
// nonce binding on the real token, when the OP echoed the requested nonce.
func TestIntegration_ValidateIDToken_NonceBinding(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	live := obtainLiveIDToken(t, ctx)
	if _, ok := decodeUnverifiedClaims(t, live.idToken)["nonce"]; !ok {
		t.Skip("OP did not echo the requested nonce into the ID Token")
	}

	// The nonce we sent passes.
	if _, err := idtoken.ValidateIDToken(ctx, live.idToken, live.keySet, idtoken.SentNonce(liveNonce),
		idtoken.WithIssuer(live.issuer),
		idtoken.WithClientID(live.clientID),
	); err != nil {
		t.Fatalf("ValidateIDToken with the sent nonce: %v", err)
	}

	// A different nonce is rejected by the profile check.
	_, err := idtoken.ValidateIDToken(ctx, live.idToken, live.keySet, idtoken.SentNonce("not-the-nonce-we-sent"),
		idtoken.WithIssuer(live.issuer),
		idtoken.WithClientID(live.clientID),
	)
	var pe *idtoken.ProfileError
	if !errors.As(err, &pe) || pe.Reason != idtoken.ReasonNonceMismatch {
		t.Fatalf("err = %v, want *ProfileError{nonce_mismatch}", err)
	}
}

// TestIntegration_ValidateIDToken_NonceCases runs the other two nonce cases and
// the configuration error on the real token, which carries the nonce we sent:
// stating that none was sent rejects it (§2), a refresh with the original
// nonce accepts it and one with another nonce rejects it (§12.2), and an empty
// nonce is refused before the token is parsed.
func TestIntegration_ValidateIDToken_NonceCases(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	live := obtainLiveIDToken(t, ctx)
	if _, ok := decodeUnverifiedClaims(t, live.idToken)["nonce"]; !ok {
		t.Skip("OP did not echo the requested nonce into the ID Token")
	}
	validate := func(nonce idtoken.Nonce) error {
		_, err := idtoken.ValidateIDToken(ctx, live.idToken, live.keySet, nonce,
			idtoken.WithIssuer(live.issuer), idtoken.WithClientID(live.clientID))
		return err
	}

	var pe *idtoken.ProfileError
	if err := validate(idtoken.NoNonce()); !errors.As(err, &pe) || pe.Reason != idtoken.ReasonNonceMismatch {
		t.Errorf("NoNonce on a token carrying a nonce: err = %v, want *ProfileError{nonce_mismatch}", err)
	}
	if err := validate(idtoken.RefreshNonce(liveNonce)); err != nil {
		t.Errorf("RefreshNonce with the original nonce: %v", err)
	}
	if err := validate(idtoken.RefreshNonce("not-the-original")); !errors.As(err, &pe) || pe.Reason != idtoken.ReasonNonceMismatch {
		t.Errorf("RefreshNonce with another nonce: err = %v, want *ProfileError{nonce_mismatch}", err)
	}
	for name, n := range map[string]idtoken.Nonce{"empty sent": idtoken.SentNonce(""), "empty refresh": idtoken.RefreshNonce("")} {
		if err := validate(n); !errors.Is(err, idtoken.ErrNonceRequired) {
			t.Errorf("%s nonce: err = %v, want ErrNonceRequired", name, err)
		}
	}
}

// TestIntegration_ValidateIDToken_MaxAge exercises the §3.1.3.7 step 12
// max_age/auth_time freshness on the real auth_time claim, when the OP included
// one for the requested max_age.
func TestIntegration_ValidateIDToken_MaxAge(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	live := obtainLiveIDToken(t, ctx)
	if _, ok := decodeUnverifiedClaims(t, live.idToken)["auth_time"]; !ok {
		t.Skip("OP did not include auth_time in the ID Token for the requested max_age")
	}

	// A just-minted token whose auth_time is ~now passes a generous max_age.
	if _, err := idtoken.ValidateIDToken(ctx, live.idToken, live.keySet, live.nonce,
		idtoken.WithIssuer(live.issuer),
		idtoken.WithClientID(live.clientID),
		idtoken.WithMaxAge(liveMaxAge*time.Second),
	); err != nil {
		t.Fatalf("ValidateIDToken with max_age: %v", err)
	}
}

// TestIntegration_ValidateIDToken_AtHashTokenEndpoint asserts the at_hash rules
// for a code-flow (token-endpoint) ID Token, where at_hash is OPTIONAL
// (§3.1.3.6), so the access token is marked as not issued with the ID Token:
// an OP that omits at_hash is then accepted, one that mints it must bind the
// issued access token. By default at_hash is REQUIRED (§3.2.2.10, §3.3.2.11).
func TestIntegration_ValidateIDToken_AtHashTokenEndpoint(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	live := obtainLiveIDToken(t, ctx)
	if live.accessToken == "" {
		t.Fatalf("the code flow returned no access_token")
	}
	validate := func(accessToken string, extra ...idtoken.Option) error {
		opts := append([]idtoken.Option{
			idtoken.WithIssuer(live.issuer),
			idtoken.WithClientID(live.clientID),
			idtoken.WithAccessToken(accessToken),
		}, extra...)
		_, err := idtoken.ValidateIDToken(ctx, live.idToken, live.keySet, live.nonce, opts...)
		return err
	}

	tokenEndpoint := idtoken.WithAccessTokenIssuedWithIDToken(false)

	// The issued access token passes, with or without an at_hash.
	if err := validate(live.accessToken, tokenEndpoint); err != nil {
		t.Fatalf("ValidateIDToken with the issued access token: %v", err)
	}

	var pe *idtoken.ProfileError
	if _, ok := decodeUnverifiedClaims(t, live.idToken)["at_hash"]; ok {
		// A present at_hash binds: a tampered access token is rejected, and
		// requiring presence changes nothing.
		err := validate(live.accessToken+"tampered", tokenEndpoint)
		if !errors.As(err, &pe) || pe.Reason != idtoken.ReasonAtHashMismatch {
			t.Fatalf("err = %v, want *ProfileError{at_hash_mismatch}", err)
		}
		if err := validate(live.accessToken); err != nil {
			t.Fatalf("ValidateIDToken requiring at_hash: %v", err)
		}
		return
	}

	// No at_hash: nothing binds, so only the default presence rule rejects.
	err := validate(live.accessToken)
	if !errors.As(err, &pe) || pe.Reason != idtoken.ReasonAtHashMissing {
		t.Fatalf("err = %v, want *ProfileError{at_hash_missing}", err)
	}
}

// liveAccessTokenAudience is the audience the provider's JWT access tokens
// carry: TEST_AUDIENCE when the profile sets one, else urn:test:api, the
// resource the infra/ node-oidc-provider mints JWT access tokens for.
func liveAccessTokenAudience() string {
	if aud := strings.TrimSpace(os.Getenv("TEST_AUDIENCE")); aud != "" {
		return aud
	}
	return "urn:test:api"
}

// TestIntegration_Validate_AccessTokenTyp exercises the access-token typ rule
// (JWT-016, RFC 9701 §8.1) against the live OP. The OP's real at+jwt access
// token passes jwt.Validate; a token whose typ names a Logout Token is refused
// with *jwt.AccessTokenTypeError before its unknown kid drives a JWKS refresh
// against the live endpoint (otherwise it would surface jwks.ErrKeyNotFound);
// and the live ID Token still passes ValidateIDToken, which does not apply the
// access-token rule. node-oidc cannot mint a token with a foreign typ, so the
// refused token is signed locally.
func TestIntegration_Validate_AccessTokenTyp(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	live := obtainLiveIDToken(t, ctx)
	if live.accessToken == "" {
		t.Fatal("auth-code token response carried no access_token")
	}

	header := decodeUnverifiedHeader(t, live.accessToken)
	if header["typ"] != "at+jwt" {
		t.Fatalf("live access token typ = %#v, want at+jwt", header["typ"])
	}
	if _, err := jwt.Validate(ctx, live.accessToken, live.keySet,
		jwt.WithExpectedIssuer(live.issuer), jwt.WithExpectedAudience(liveAccessTokenAudience())); err != nil {
		t.Fatalf("jwt.Validate live at+jwt access token: %v", err)
	}

	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	key := &jose.JSONWebKey{Key: priv, KeyID: "local-logout-key", Algorithm: "RS256"}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key},
		(&jose.SignerOptions{}).WithType("logout+jwt"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	payload, err := json.Marshal(map[string]any{
		"iss": live.issuer,
		"sub": "integration-subject",
		"aud": liveAccessTokenAudience(),
		"exp": now.Add(time.Hour).Unix(),
		"iat": now.Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	obj, err := signer.Sign(payload)
	if err != nil {
		t.Fatal(err)
	}
	logoutTyped, err := obj.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	_, err = jwt.Validate(ctx, logoutTyped, live.keySet,
		jwt.WithExpectedIssuer(live.issuer), jwt.WithExpectedAudience(liveAccessTokenAudience()))
	var ate *jwt.AccessTokenTypeError
	if !errors.As(err, &ate) || *ate != (jwt.AccessTokenTypeError{Kind: jwt.AccessTokenTypeLogout}) {
		t.Fatalf("jwt.Validate logout+jwt: err = %v, want *jwt.AccessTokenTypeError{Kind: logout+jwt}", err)
	}

	if _, err := idtoken.ValidateIDToken(ctx, live.idToken, live.keySet, live.nonce,
		idtoken.WithIssuer(live.issuer), idtoken.WithClientID(live.clientID)); err != nil {
		t.Fatalf("ValidateIDToken live ID Token: %v", err)
	}
}

// decodeUnverifiedHeader reads a compact JWS's protected header WITHOUT
// verifying it, only to assert what the live OP minted.
func decodeUnverifiedHeader(t *testing.T, token string) map[string]any {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("token is not a 3-part JWS")
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		t.Fatalf("decode header: %v", err)
	}
	var header map[string]any
	if err := json.Unmarshal(raw, &header); err != nil {
		t.Fatalf("parse header: %v", err)
	}
	return header
}
