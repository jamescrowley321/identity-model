package jwks

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
)

// keyChoice is the part of a resolved key that tells same-kid keys apart.
type keyChoice struct {
	Kty, Crv, Alg, N, Use string
}

func choiceOf(k *JSONWebKey) keyChoice {
	return keyChoice{Kty: k.Kty, Crv: k.Crv, Alg: k.Alg, N: k.N, Use: k.Use}
}

// sameKidChoice serves body, resolves kid with alg, and checks that no forced
// refresh was made.
func sameKidChoice(t *testing.T, body []byte, kid, alg string) (keyChoice, error) {
	t.Helper()
	freshCache(t)
	srv, hits := newServer(t, http.StatusOK, body)
	set, err := FetchKeySet(context.Background(), srv.URL, WithInsecureAllowHTTP())
	if err != nil {
		t.Fatalf("FetchKeySet: %v", err)
	}
	key, err := set.ResolveSigningKey(context.Background(), kid, alg)
	if got := atomic.LoadInt32(hits); got != 1 {
		t.Errorf("HTTP requests = %d, want 1 (no forced refresh)", got)
	}
	if err != nil {
		return keyChoice{}, err
	}
	return choiceOf(key), nil
}

func mustChoice(t *testing.T, body []byte, kid, alg string) keyChoice {
	t.Helper()
	got, err := sameKidChoice(t, body, kid, alg)
	if err != nil {
		t.Fatalf("ResolveSigningKey(%q, %q): %v", kid, alg, err)
	}
	return got
}

// #1153 (RFC 7517 §4.5): keys of different kty may share a kid; the one whose
// kty fits the token alg is chosen over an earlier decoy.
func TestResolveSigningKey_SameKidPicksKtyFittingAlg(t *testing.T) {
	body := keySetJSON(
		`{"kty":"OKP","kid":"k","use":"sig","crv":"Ed25519","x":"a"}`,
		`{"kty":"EC","kid":"k","use":"sig","crv":"P-256","x":"a","y":"a"}`,
		`{"kty":"RSA","kid":"k","use":"sig","n":"r","e":"AQAB"}`,
	)
	cases := map[string]keyChoice{
		"ES256": {Kty: "EC", Crv: "P-256", Use: "sig"},
		"RS256": {Kty: "RSA", N: "r", Use: "sig"},
		"PS256": {Kty: "RSA", N: "r", Use: "sig"},
		"EdDSA": {Kty: "OKP", Crv: "Ed25519", Use: "sig"},
	}
	for alg, want := range cases {
		t.Run(alg, func(t *testing.T) {
			if got := mustChoice(t, body, "k", alg); got != want {
				t.Errorf("key = %+v, want %+v", got, want)
			}
		})
	}
}

// #1153 (RFC 7518 §3.4, RFC 8812 §3.2): an ECDSA alg is defined on one curve,
// so same-kid EC keys on the other curves are passed over: each alg's key is
// listed after every other curve's key.
func TestResolveSigningKey_SameKidPicksCurveFittingAlg(t *testing.T) {
	curves := map[string]string{"ES256": "P-256", "ES384": "P-384", "ES512": "P-521", "ES256K": "secp256k1"}
	for alg, crv := range curves {
		t.Run(alg, func(t *testing.T) {
			keys := make([]string, 0, len(curves))
			for _, c := range curves {
				if c != crv {
					keys = append(keys, `{"kty":"EC","kid":"k","use":"sig","crv":"`+c+`","x":"a","y":"a"}`)
				}
			}
			keys = append(keys, `{"kty":"EC","kid":"k","use":"sig","crv":"`+crv+`","x":"a","y":"a"}`)
			want := keyChoice{Kty: "EC", Crv: crv, Use: "sig"}
			if got := mustChoice(t, keySetJSON(keys...), "k", alg); got != want {
				t.Errorf("key = %+v, want %+v", got, want)
			}
		})
	}
}

// #1153 (RFC 8037 §2, RFC 9864): the fully specified EdDSA algs name their
// curve, so a same-kid OKP key on the other curve is passed over; plain EdDSA
// names none and keeps the first OKP key.
func TestResolveSigningKey_SameKidPicksOKPCurveFittingAlg(t *testing.T) {
	cases := []struct{ alg, decoy, crv string }{
		{alg: "Ed25519", decoy: "Ed448", crv: "Ed25519"},
		{alg: "Ed448", decoy: "Ed25519", crv: "Ed448"},
	}
	for _, tc := range cases {
		t.Run(tc.alg, func(t *testing.T) {
			body := keySetJSON(
				`{"kty":"OKP","kid":"k","use":"sig","crv":"`+tc.decoy+`","x":"a"}`,
				`{"kty":"OKP","kid":"k","use":"sig","crv":"`+tc.crv+`","x":"a"}`,
			)
			if got, want := mustChoice(t, body, "k", tc.alg), (keyChoice{Kty: "OKP", Crv: tc.crv, Use: "sig"}); got != want {
				t.Errorf("%s: key = %+v, want %+v", tc.alg, got, want)
			}
			if got, want := mustChoice(t, body, "k", "EdDSA"), (keyChoice{Kty: "OKP", Crv: tc.decoy, Use: "sig"}); got != want {
				t.Errorf("EdDSA: key = %+v, want %+v", got, want)
			}
		})
	}
}

// #1153 (RFC 7517 §4.4): a same-kid key declaring another alg is passed over
// for one declaring the token alg, or declaring none.
func TestResolveSigningKey_SameKidPicksDeclaredAlg(t *testing.T) {
	declared := keySetJSON(
		`{"kty":"RSA","kid":"k","use":"sig","alg":"RS384","n":"first","e":"AQAB"}`,
		`{"kty":"RSA","kid":"k","use":"sig","alg":"RS256","n":"second","e":"AQAB"}`,
	)
	if got, want := mustChoice(t, declared, "k", "RS256"), (keyChoice{Kty: "RSA", Alg: "RS256", N: "second", Use: "sig"}); got != want {
		t.Errorf("RS256: key = %+v, want %+v", got, want)
	}
	if got, want := mustChoice(t, declared, "k", "RS384"), (keyChoice{Kty: "RSA", Alg: "RS384", N: "first", Use: "sig"}); got != want {
		t.Errorf("RS384: key = %+v, want %+v", got, want)
	}
	undeclared := keySetJSON(
		`{"kty":"RSA","kid":"k","use":"sig","alg":"RS384","n":"first","e":"AQAB"}`,
		`{"kty":"RSA","kid":"k","use":"sig","n":"second","e":"AQAB"}`,
	)
	if got, want := mustChoice(t, undeclared, "k", "RS256"), (keyChoice{Kty: "RSA", N: "second", Use: "sig"}); got != want {
		t.Errorf("RS256 over undeclared: key = %+v, want %+v", got, want)
	}
}

// #1153: when no same-kid key fits, the first is chosen so JWKS-010 reports
// why it cannot verify the token; with no alg the first is kept.
func TestResolveSigningKey_SameKidWithoutFitUsesFirst(t *testing.T) {
	body := keySetJSON(
		`{"kty":"RSA","kid":"k","use":"sig","alg":"RS384","n":"first","e":"AQAB"}`,
		`{"kty":"RSA","kid":"k","use":"sig","alg":"RS512","n":"second","e":"AQAB"}`,
	)
	_, err := sameKidChoice(t, body, "k", "PS256")
	var mErr *KeyAlgorithmMismatchError
	if !errors.As(err, &mErr) {
		t.Fatalf("err = %v, want *KeyAlgorithmMismatchError", err)
	}
	if want := (KeyAlgorithmMismatchError{Kid: "k", KeyAlg: "RS384", Alg: "PS256"}); !reflect.DeepEqual(*mErr, want) {
		t.Errorf("err = %+v, want %+v", *mErr, want)
	}

	plainSecond := keySetJSON(
		`{"kty":"RSA","kid":"k","use":"sig","alg":"RS384","n":"first","e":"AQAB"}`,
		`{"kty":"RSA","kid":"k","use":"sig","n":"second","e":"AQAB"}`,
	)
	if got, want := mustChoice(t, plainSecond, "k", ""), (keyChoice{Kty: "RSA", Alg: "RS384", N: "first", Use: "sig"}); got != want {
		t.Errorf("no alg: key = %+v, want %+v", got, want)
	}

	ecOnly := keySetJSON(
		`{"kty":"EC","kid":"k","use":"sig","crv":"P-384","x":"a","y":"a"}`,
		`{"kty":"OKP","kid":"k","use":"sig","crv":"Ed25519","x":"a"}`,
	)
	if got, want := mustChoice(t, ecOnly, "k", "ES256"), (keyChoice{Kty: "EC", Crv: "P-384", Use: "sig"}); got != want {
		t.Errorf("ES256 with no fit: key = %+v, want %+v", got, want)
	}
}

// #1153 with JWKS-011: a same-kid enc key that fits the alg is never chosen
// over a signing key that does not.
func TestResolveSigningKey_SameKidFittingEncKeyNotChosen(t *testing.T) {
	body := keySetJSON(
		`{"kty":"RSA","kid":"k","use":"enc","n":"enc","e":"AQAB"}`,
		`{"kty":"EC","kid":"k","use":"sig","crv":"P-256","x":"a","y":"a"}`,
	)
	if got, want := mustChoice(t, body, "k", "RS256"), (keyChoice{Kty: "EC", Crv: "P-256", Use: "sig"}); got != want {
		t.Errorf("key = %+v, want %+v", got, want)
	}
}

// #1153: the set a kid-miss forced refresh fetches is chosen from by the same
// rule.
func TestResolveSigningKey_SameKidAfterForcedRefresh(t *testing.T) {
	freshCache(t)
	var rotated atomic.Bool
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		if rotated.Load() {
			_, _ = w.Write(keySetJSON(
				`{"kty":"OKP","kid":"new","use":"sig","crv":"Ed25519","x":"a"}`,
				`{"kty":"EC","kid":"new","use":"sig","crv":"P-256","x":"a","y":"a"}`,
			))
			return
		}
		_, _ = w.Write(keySetJSON(rsaKeyJSON("old")))
	}))
	t.Cleanup(srv.Close)

	set, err := FetchKeySet(context.Background(), srv.URL, WithInsecureAllowHTTP())
	if err != nil {
		t.Fatalf("FetchKeySet: %v", err)
	}
	rotated.Store(true)
	key, err := set.ResolveSigningKey(context.Background(), "new", "ES256")
	if err != nil {
		t.Fatalf("ResolveSigningKey: %v", err)
	}
	if got, want := choiceOf(key), (keyChoice{Kty: "EC", Crv: "P-256", Use: "sig"}); got != want {
		t.Errorf("key = %+v, want %+v", got, want)
	}
	if got := atomic.LoadInt32(&hits); got != 2 {
		t.Errorf("HTTP requests = %d, want 2 (initial + forced refresh)", got)
	}
}

// The resolved key is a copy: mutating it leaves the set unchanged.
func TestResolveSigningKey_SameKidReturnsCopy(t *testing.T) {
	freshCache(t)
	srv, _ := newServer(t, http.StatusOK, keySetJSON(
		`{"kty":"OKP","kid":"k","use":"sig","crv":"Ed25519","x":"a"}`,
		`{"kty":"EC","kid":"k","use":"sig","crv":"P-256","x":"a","y":"a"}`,
	))
	set, err := FetchKeySet(context.Background(), srv.URL, WithInsecureAllowHTTP())
	if err != nil {
		t.Fatalf("FetchKeySet: %v", err)
	}
	key, err := set.ResolveSigningKey(context.Background(), "k", "ES256")
	if err != nil {
		t.Fatalf("ResolveSigningKey: %v", err)
	}
	key.Crv = strings.ToLower(key.Crv)
	if set.Keys[1].Crv != "P-256" {
		t.Errorf("set key crv = %q, want P-256 (resolved key must be a copy)", set.Keys[1].Crv)
	}
}
