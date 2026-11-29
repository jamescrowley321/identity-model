package jwt

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/jamescrowley321/identity-model/go/pkg/jwks"
)

// algLessJWKSServer serves the fixture signing key with no alg (RFC 7517
// §4.4 makes alg optional) and returns its URL.
func algLessJWKSServer(t *testing.T, signing *jose.JSONWebKey) string {
	t.Helper()
	jwks.ClearCache()
	t.Cleanup(jwks.ClearCache)
	body := jwksJSON(t, jose.JSONWebKey{Key: signing.Public().Key, KeyID: testKid, Use: "sig"})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

// fetchSet fetches the key set at uri through the jwks client.
func fetchSet(t *testing.T, uri string) *jwks.JSONWebKeySet {
	t.Helper()
	set, err := jwks.FetchKeySet(context.Background(), uri, jwks.WithInsecureAllowHTTP())
	if err != nil {
		t.Fatalf("fetch key set: %v", err)
	}
	return set
}

// algLessKeySet returns a key set holding the fixture signing key with no alg.
func algLessKeySet(t *testing.T, signing *jose.JSONWebKey) *jwks.JSONWebKeySet {
	t.Helper()
	return fetchSet(t, algLessJWKSServer(t, signing))
}

// RFC 8725 §3.1 (#1159): a key with no alg is bound to the algorithm of the
// first token it validates, and a token with another algorithm is refused.
func TestValidate_AlgLessKeyBoundToFirstAlgorithm(t *testing.T) {
	signing := loadSigningKey(t)
	set := algLessKeySet(t, signing)
	ctx := context.Background()

	if _, err := Validate(ctx, signWith(t, signing, jose.RS256, validClaims()), set, WithExpectedAudience(testAudience), withFixedNow()); err != nil {
		t.Fatalf("RS256: %v", err)
	}
	if _, err := Validate(ctx, signWith(t, signing, jose.RS256, validClaims()), set, WithExpectedAudience(testAudience), withFixedNow()); err != nil {
		t.Fatalf("RS256 again: %v", err)
	}
	_, err := Validate(ctx, signWith(t, signing, jose.PS256, validClaims()), set, WithExpectedAudience(testAudience), withFixedNow())
	var mismatch *jwks.KeyAlgorithmMismatchError
	if !errors.As(err, &mismatch) {
		t.Fatalf("PS256 err = %v, want *jwks.KeyAlgorithmMismatchError", err)
	}
	want := jwks.KeyAlgorithmMismatchError{Kid: testKid, KeyAlg: "RS256", Alg: "PS256", Bound: true}
	if *mismatch != want {
		t.Errorf("mismatch = %+v, want %+v", *mismatch, want)
	}
}

// The binding belongs to the cached key set: a forced refresh starts unbound.
func TestValidate_ForceRefreshResetsAlgorithmBinding(t *testing.T) {
	signing := loadSigningKey(t)
	set := algLessKeySet(t, signing)
	ctx := context.Background()

	if _, err := Validate(ctx, signWith(t, signing, jose.RS256, validClaims()), set, WithExpectedAudience(testAudience), withFixedNow()); err != nil {
		t.Fatalf("RS256: %v", err)
	}
	if err := set.ForceRefresh(ctx); err != nil {
		t.Fatalf("force refresh: %v", err)
	}
	if _, err := Validate(ctx, signWith(t, signing, jose.PS256, validClaims()), set, WithExpectedAudience(testAudience), withFixedNow()); err != nil {
		t.Fatalf("PS256 after refresh: %v", err)
	}
}

// Every handle on one cached key set shares its bindings.
func TestValidate_AlgorithmBindingSharedAcrossHandles(t *testing.T) {
	signing := loadSigningKey(t)
	uri := algLessJWKSServer(t, signing)
	first, second := fetchSet(t, uri), fetchSet(t, uri)
	ctx := context.Background()
	if _, err := Validate(ctx, signWith(t, signing, jose.RS256, validClaims()), first, WithExpectedAudience(testAudience), withFixedNow()); err != nil {
		t.Fatalf("RS256: %v", err)
	}

	_, err := Validate(ctx, signWith(t, signing, jose.PS256, validClaims()), second, WithExpectedAudience(testAudience), withFixedNow())
	if !errors.Is(err, jwks.ErrKeyAlgorithmMismatch) {
		t.Fatalf("PS256 on second handle err = %v, want jwks.ErrKeyAlgorithmMismatch", err)
	}
}

// A token that fails validation binds nothing.
func TestValidate_RejectedTokenDoesNotBindAlgorithm(t *testing.T) {
	signing := loadSigningKey(t)
	set := algLessKeySet(t, signing)
	ctx := context.Background()
	expired := validClaims()
	expired["exp"] = fixedNow.Add(-time.Hour).Unix()

	_, err := Validate(ctx, signWith(t, signing, jose.PS256, expired), set, WithExpectedAudience(testAudience), withFixedNow())
	if !errors.Is(err, ErrClaimValidation) {
		t.Fatalf("expired PS256 err = %v, want ErrClaimValidation", err)
	}
	if _, err := Validate(ctx, signWith(t, signing, jose.RS256, validClaims()), set, WithExpectedAudience(testAudience), withFixedNow()); err != nil {
		t.Fatalf("RS256 after rejected PS256: %v", err)
	}
}

// A deferred binding binds nothing until Commit, and Commit binds the key to
// the validated token's algorithm.
func TestValidate_DeferredBindingBindsOnCommit(t *testing.T) {
	signing := loadSigningKey(t)
	set := algLessKeySet(t, signing)
	ctx := context.Background()

	var binding, uncommitted DeferredAlgorithmBinding
	if _, err := Validate(ctx, signWith(t, signing, jose.RS256, validClaims()), set, WithExpectedAudience(testAudience), withFixedNow(), WithDeferredAlgorithmBinding(&binding)); err != nil {
		t.Fatalf("deferred RS256: %v", err)
	}
	if _, err := Validate(ctx, signWith(t, signing, jose.PS256, validClaims()), set, WithExpectedAudience(testAudience), withFixedNow(), WithDeferredAlgorithmBinding(&uncommitted)); err != nil {
		t.Fatalf("deferred PS256 before commit: %v", err)
	}
	if err := binding.Commit(); err != nil {
		t.Fatalf("commit: %v", err)
	}

	_, err := Validate(ctx, signWith(t, signing, jose.PS256, validClaims()), set, WithExpectedAudience(testAudience), withFixedNow())
	var mismatch *jwks.KeyAlgorithmMismatchError
	if !errors.As(err, &mismatch) {
		t.Fatalf("PS256 after commit err = %v, want *jwks.KeyAlgorithmMismatchError", err)
	}
	want := jwks.KeyAlgorithmMismatchError{Kid: testKid, KeyAlg: "RS256", Alg: "PS256", Bound: true}
	if *mismatch != want {
		t.Errorf("mismatch = %+v, want %+v", *mismatch, want)
	}
}

// Committing the binding of a refused token binds nothing.
func TestValidate_DeferredBindingOfRefusedTokenCommitsNothing(t *testing.T) {
	signing := loadSigningKey(t)
	set := algLessKeySet(t, signing)
	ctx := context.Background()
	expired := validClaims()
	expired["exp"] = fixedNow.Add(-time.Hour).Unix()

	var binding DeferredAlgorithmBinding
	_, err := Validate(ctx, signWith(t, signing, jose.PS256, expired), set, WithExpectedAudience(testAudience), withFixedNow(), WithDeferredAlgorithmBinding(&binding))
	if !errors.Is(err, ErrClaimValidation) {
		t.Fatalf("expired PS256 err = %v, want ErrClaimValidation", err)
	}
	if err := binding.Commit(); err != nil {
		t.Fatalf("commit after refusal: %v", err)
	}
	if _, err := Validate(ctx, signWith(t, signing, jose.RS256, validClaims()), set, WithExpectedAudience(testAudience), withFixedNow()); err != nil {
		t.Fatalf("RS256 after committed refusal: %v", err)
	}
}
