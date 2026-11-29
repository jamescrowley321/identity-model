package contract

import (
	"net/http"
	"strings"
	"testing"

	"github.com/jamescrowley321/identity-model/go/pkg/dpop"
	"github.com/jamescrowley321/identity-model/go/pkg/idtoken"
	"github.com/jamescrowley321/identity-model/go/pkg/introspection"
	"github.com/jamescrowley321/identity-model/go/pkg/revocation"
	"github.com/jamescrowley321/identity-model/go/pkg/token"
	"github.com/jamescrowley321/identity-model/go/pkg/userinfo"
)

// TestContractVectors runs spec/vectors/configuration-errors.json: one case
// per must input. The case's expected result comes from the manifest's go
// status for that input: matches means every vector passes; diverges/missing
// means at least one fails (a known gap), and the test fails once all pass.
func TestContractVectors(t *testing.T) {
	caps := loadManifest(t)
	vf := loadVectors(t)

	mustInputs := map[string]LanguageItem{}
	for _, c := range caps {
		for _, in := range c.Inputs {
			if in.Must {
				mustInputs[InputKey(c.Capability, in.Name)] = in.Go
			}
		}
	}

	byKey := map[string]VectorCase{}
	for _, c := range vf.Tests {
		k := c.Contract.Key()
		if _, ok := mustInputs[k]; !ok {
			t.Errorf("%s: names %s, which is not a must input of the manifest", c.ID, k)
		}
		if prev, dup := byKey[k]; dup {
			t.Errorf("%s and %s both cover %s", prev.ID, c.ID, k)
		}
		byKey[k] = c
	}
	for _, k := range sortedKeys(mustInputs) {
		if _, ok := byKey[k]; !ok {
			t.Errorf("must input %s has no configuration-errors case", k)
		}
	}
	for _, k := range sortedKeys(contractCases) {
		if _, ok := byKey[k]; !ok {
			t.Errorf("contract case implementation %s has no configuration-errors case: stale", k)
		}
	}

	for _, c := range vf.Tests {
		k := c.Contract.Key()
		it, ok := mustInputs[k]
		if !ok {
			continue
		}
		t.Run(c.ID, func(t *testing.T) {
			impl, ok := contractCases[k]
			if !ok {
				t.Fatalf("no implementation for %s (%s): add one to contractCases", c.ID, k)
			}
			failures := runCase(t, c, impl)
			for _, v := range c.Vectors {
				status := "pass"
				for _, f := range failures {
					if strings.HasPrefix(f, v.Name+":") || strings.HasPrefix(f, "static gap:") {
						status = "fail"
					}
				}
				t.Logf("%s/%s (%s): %s", c.ID, v.Name, v.Mode, status)
			}
			verdict(t, it, impl.static, failures)
		})
	}
}

// TestContractBaselines proves the vectors' fixtures are sound: with every
// input valid, each entry point the vectors exercise sends its request (HTTP)
// or accepts the token (ID Token). A refusal in a vector is then caused by the
// input under test, not by a broken fixture.
func TestContractBaselines(t *testing.T) {
	sent := func(t *testing.T, rec *recorder) {
		t.Helper()
		if rec.attempts() == 0 {
			t.Fatalf("baseline call sent no request")
		}
	}
	t.Run("authorization-code", func(t *testing.T) {
		rec := newRecorder(t)
		_, _ = token.AuthorizationCode(ctx(t), rec.url("/token"), "cid", "code", redirectURI,
			token.WithCodeVerifier(validVerifier), token.WithInsecureAllowHTTP(), token.WithHTTPClient(rec.client()))
		sent(t, rec)
	})
	t.Run("client-credentials", func(t *testing.T) {
		rec := newRecorder(t)
		_, _ = token.ClientCredentials(ctx(t), rec.url("/token"), "cid", "secret",
			token.WithInsecureAllowHTTP(), token.WithHTTPClient(rec.client()))
		sent(t, rec)
	})
	t.Run("token-exchange", func(t *testing.T) {
		rec := newRecorder(t)
		_, _ = token.TokenExchange(ctx(t), rec.url("/token"), "cid", "secret", "subject", token.TokenTypeAccessToken,
			token.WithActorToken("actor", token.TokenTypeAccessToken), token.WithInsecureAllowHTTP(), token.WithHTTPClient(rec.client()))
		sent(t, rec)
	})
	t.Run("userinfo", func(t *testing.T) {
		rec := newRecorder(t)
		rec.body = []byte(`{"sub":"` + idSubject + `"}`)
		_, err := userinfo.Fetch(ctx(t), rec.url("/userinfo"), "access-token",
			userinfo.WithSubjectValidation(idSubject), userinfo.WithInsecureAllowHTTP(), userinfo.WithHTTPClient(rec.client()))
		if err != nil {
			t.Fatalf("userinfo: %v", err)
		}
		sent(t, rec)
	})
	t.Run("id-token", func(t *testing.T) {
		set, rec := keySetRecorder(t)
		_, err := idtoken.ValidateIDToken(ctx(t), signToken(t, idClaims(nil)), set,
			idtoken.WithIssuer(idIssuer), idtoken.WithClientID(idClientID), idtoken.WithNonce(idNonce))
		if err != nil {
			t.Fatalf("valid ID Token rejected: %v", err)
		}
		if n := rec.attempts(); n != 0 {
			t.Fatalf("validation with a fetched key set sent %d request(s)", n)
		}
	})
	t.Run("dpop", func(t *testing.T) {
		if _, err := dpop.VerifyProof(dpopProof(t), http.MethodPost, "https://rs.example.com/r"); err != nil {
			t.Fatalf("fresh proof rejected: %v", err)
		}
	})
	t.Run("introspection", func(t *testing.T) {
		rec := newRecorder(t)
		_, _ = introspection.Introspect(ctx(t), rec.url("/introspect"), "cid", "secret", "tok",
			introspection.WithInsecureAllowHTTP(), introspection.WithHTTPClient(rec.client()))
		sent(t, rec)
	})
	t.Run("revocation", func(t *testing.T) {
		rec := newRecorder(t)
		_ = revocation.Revoke(ctx(t), rec.url("/revoke"), "cid", "secret", "tok",
			revocation.WithInsecureAllowHTTP(), revocation.WithHTTPClient(rec.client()))
		sent(t, rec)
	})
}
