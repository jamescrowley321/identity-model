package idtoken_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/jamescrowley321/identity-model/go/pkg/idtoken"
	"github.com/jamescrowley321/identity-model/go/pkg/jwks"
)

// RFC 8725 §3.1 (#1159): an ID Token the profile refuses binds no algorithm,
// so a refused PS256 token cannot lock an alg-less key out of RS256.
func TestValidateIDToken_ProfileFailureDoesNotBindAlgorithm(t *testing.T) {
	key := loadSigningKey(t)
	jwks.ClearCache()
	t.Cleanup(jwks.ClearCache)
	body, err := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
		{Key: key.Public().Key, KeyID: key.KeyID, Use: "sig"},
	}})
	if err != nil {
		t.Fatalf("marshal jwks: %v", err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)
	set, err := jwks.FetchKeySet(context.Background(), srv.URL, jwks.WithInsecureAllowHTTP())
	if err != nil {
		t.Fatalf("fetch key set: %v", err)
	}
	claims := map[string]any{
		"iss":   wrapperIssuer,
		"sub":   "248289761001",
		"aud":   testClientID,
		"iat":   fixedNowUnix - 100,
		"exp":   fixedNowUnix + 3600,
		"nonce": "the-real-nonce",
	}
	opts := []idtoken.Option{
		idtoken.WithIssuer(wrapperIssuer),
		idtoken.WithClientID(testClientID),
		idtoken.WithAllowedAlgorithms("RS256", "PS256"),
		idtoken.WithNow(fixedNow),
	}

	_, err = idtoken.ValidateIDToken(context.Background(), signWithAlg(t, key, jose.PS256, claims), set,
		idtoken.SentNonce("not-the-nonce"), opts...)
	var pe *idtoken.ProfileError
	if !errors.As(err, &pe) {
		t.Fatalf("PS256 err = %v, want *ProfileError", err)
	}
	if _, err := idtoken.ValidateIDToken(context.Background(), signWithAlg(t, key, jose.RS256, claims), set,
		idtoken.SentNonce("the-real-nonce"), opts...); err != nil {
		t.Fatalf("RS256 after refused PS256: %v", err)
	}
}

// signWithAlg mints a compact JWS over claims with key under alg.
func signWithAlg(t *testing.T, key *jose.JSONWebKey, alg jose.SignatureAlgorithm, claims map[string]any) string {
	t.Helper()
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: key}, (&jose.SignerOptions{}).WithType("JWT"))
	if err != nil {
		t.Fatalf("new signer: %v", err)
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatalf("marshal claims: %v", err)
	}
	obj, err := signer.Sign(payload)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	tok, err := obj.CompactSerialize()
	if err != nil {
		t.Fatalf("serialize: %v", err)
	}
	return tok
}
