//go:build integration

package spectest

import (
	"context"
	"errors"
	"maps"
	"reflect"
	"testing"
	"time"

	"github.com/jamescrowley321/identity-model/go/pkg/jwks"
	"github.com/jamescrowley321/identity-model/go/pkg/jwt"
)

// jwksErrors maps the canonical reject codes to the Go sentinel errors.
var jwksErrors = map[string]error{
	"malformed":        jwks.ErrParse,
	"empty_key_set":    jwks.ErrEmptyKeySet,
	"key_not_found":    jwks.ErrKeyNotFound,
	"ambiguous_key":    jwks.ErrAmbiguousKey,
	"key_alg_mismatch": jwks.ErrKeyAlgorithmMismatch,
}

// runJWKSVector is the jwks.json adapter: one jwks.FetchKeySet handle per
// vector, driven through input.steps. A verify step is jwt.Validate on the
// handle.
func runJWKSVector(t *testing.T, label, base string, v HTTPVector) {
	t.Helper()
	jwks.ClearCache()
	ctx := context.Background()
	uri := base + "/jwks"

	var set *jwks.JSONWebKeySet
	var got []jwks.JSONWebKey
	var err error
	steps, _ := v.Input["steps"].([]any)
	// Each resolve takes the next of input.kids when given, else input.kid; with
	// neither it resolves a token header with no kid and input.alg.
	kids, _ := v.Input["kids"].([]any)
	// Each verify takes the next of input.tokens.
	tokens, _ := v.Input["tokens"].([]any)
	keys := FixtureKeys{RSA: mustSigningKey(t, "validation/signing-key.jwk.json")}
	for i, step := range steps {
		switch step {
		case "fetch":
			if set, err = jwks.FetchKeySet(ctx, uri, jwks.WithInsecureAllowHTTP()); err == nil {
				got = set.Keys
			}
		case "resolve":
			kid := inputString(v, "kid")
			if len(kids) > 0 {
				kid, _ = kids[0].(string)
				kids = kids[1:]
			}
			var k *jwks.JSONWebKey
			if k, err = set.ResolveSigningKey(ctx, kid, inputString(v, "alg")); err == nil {
				got = []jwks.JSONWebKey{*k}
			} else if errors.Is(err, jwks.ErrKeyNotFound) && i+1 < len(steps) {
				// A key-not-found miss before the last step does not end the run.
				err, got = nil, nil
			}
		case "force_refresh":
			if err = set.ForceRefresh(ctx); err == nil {
				got = set.Keys
			}
		case "verify":
			token, _ := tokens[0].(map[string]any)
			tokens = tokens[1:]
			expired, _ := token["expired"].(bool)
			if err = verifyJWKSToken(ctx, base, inputString(v, "kid"), token, set, keys); err == nil {
				got = set.Keys
			} else if expired && errors.Is(err, jwt.ErrClaimValidation) && i+1 < len(steps) {
				// An expired token's rejection before the last step does not end the run.
				err, got = nil, nil
			}
		default:
			t.Fatalf("%s: unknown step %v", label, step)
		}
		if err != nil {
			break
		}
	}

	switch v.Expect.Outcome {
	case OutcomeAccept:
		if err != nil {
			t.Fatalf("%s: expected accept, got %v", label, err)
		}
		have := make([]map[string]string, 0, len(got))
		for _, k := range got {
			have = append(have, jwkMembers(k))
		}
		if !reflect.DeepEqual(have, v.Expect.Keys) {
			t.Errorf("%s: keys = %v, want %v", label, have, v.Expect.Keys)
		}
	case OutcomeReject:
		want, ok := jwksErrors[v.Expect.Error]
		if !ok {
			t.Fatalf("%s: unknown expected error %q", label, v.Expect.Error)
		}
		if !errors.Is(err, want) {
			t.Fatalf("%s: expected %q, got %v", label, v.Expect.Error, err)
		}
	default:
		t.Fatalf("%s: unknown expected outcome %q", label, v.Expect.Outcome)
	}
}

// verifyJWKSToken mints a jwks.json verify-step token (see the file's notes)
// and validates it against set with RS256 and PS256 allowed.
func verifyJWKSToken(ctx context.Context, base, kid string, token map[string]any, set *jwks.JSONWebKeySet, keys FixtureKeys) error {
	alg, _ := token["alg"].(string)
	exp := "1h"
	if expired, _ := token["expired"].(bool); expired {
		exp = "-1h"
	}
	raw, err := MintToken(TokenSpec{
		Alg:       alg,
		HeaderKid: kid,
		Claims:    map[string]any{"iss": base, "sub": "jwks-vector", "iat": "0s", "exp": exp},
	}, keys, time.Now())
	if err != nil {
		return err
	}
	_, err = jwt.Validate(ctx, raw, set, jwt.WithAllowedAlgorithms("RS256", "PS256"))
	return err
}

// jwkMembers returns the key's non-empty modelled JWK members.
func jwkMembers(k jwks.JSONWebKey) map[string]string {
	all := map[string]string{
		"kty": k.Kty, "kid": k.Kid, "use": k.Use, "alg": k.Alg,
		"n": k.N, "e": k.E, "crv": k.Crv, "x": k.X, "y": k.Y,
	}
	maps.DeleteFunc(all, func(_, v string) bool { return v == "" })
	return all
}
