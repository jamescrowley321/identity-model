package contract

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/jamescrowley321/identity-model/go/pkg/discovery"
	"github.com/jamescrowley321/identity-model/go/pkg/dpop"
	"github.com/jamescrowley321/identity-model/go/pkg/idtoken"
	"github.com/jamescrowley321/identity-model/go/pkg/introspection"
	"github.com/jamescrowley321/identity-model/go/pkg/jwks"
	"github.com/jamescrowley321/identity-model/go/pkg/jwt"
	"github.com/jamescrowley321/identity-model/go/pkg/revocation"
	"github.com/jamescrowley321/identity-model/go/pkg/token"
	"github.com/jamescrowley321/identity-model/go/pkg/userinfo"
)

// probe checks one manifest item. check returns why the contract property is
// not met (nil: met). static, when set, marks a property that cannot be
// observed at run time; it is allowed only for a diverges/missing item.
type probe struct {
	name   string // entry points: the manifest go.entry_points[i].name it was written for
	static string
	check  func(t *testing.T) []string
}

// vectorFunc runs one configuration-error vector mode and returns why the
// call was not refused before any request ("" when it was).
type vectorFunc func(t *testing.T) string

// contractCase implements the configuration-errors case of one must input,
// one vectorFunc per mode. The drift probe of a must input is this case.
type contractCase struct {
	static  string
	vectors map[string]vectorFunc
}

// pinned is the check of a matches entry point or a required positional
// input: the typed assignment at the call site pins the signature at compile
// time, so the run-time check only confirms the function value is real.
func pinned[F any](f F) []string {
	if v := reflect.ValueOf(f); !v.IsValid() || v.IsNil() {
		return []string{"function value is nil"}
	}
	return nil
}

// cannotOmit is the omitted vector of an input that is a required positional
// argument: the call without it does not compile, which meets the vector. f
// is the typed function value that pins the argument.
func cannotOmit[F any](f F) vectorFunc {
	return func(*testing.T) string {
		if why := pinned(f); why != nil {
			return why[0]
		}
		return ""
	}
}

// pinAuthorizationURL pins token.AuthorizationURL's positional arguments.
var pinAuthorizationURL func(string, string, string, ...token.AuthorizeOption) (string, error) = token.AuthorizationURL

const (
	validVerifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	redirectURI   = "https://rp.example.com/cb"
)

// ---- Entry point probes ----

var entryPointProbes = map[string]probe{
	"authorization-code/entry_points/0": {
		name: "token.AuthorizationCode(ctx, tokenEndpoint, clientID, code, redirectURI, ...Option)",
		check: func(*testing.T) []string {
			return pinned[func(context.Context, string, string, string, string, ...token.Option) (*token.TokenResponse, error)](token.AuthorizationCode)
		},
	},
	"authorization-url/entry_points/0": {
		name: "token.AuthorizationURL(authorizationEndpoint, clientID, redirectURI, ...AuthorizeOption)",
		check: func(*testing.T) []string {
			return pinned[func(string, string, string, ...token.AuthorizeOption) (string, error)](token.AuthorizationURL)
		},
	},
	"claims-validators/entry_points/0": {
		name: "jwt.CombineClaimsValidators([]ClaimsValidator, CombineMode)",
		check: func(*testing.T) []string {
			return pinned[func([]jwt.ClaimsValidator, jwt.CombineMode) (jwt.ClaimsValidator, error)](jwt.CombineClaimsValidators)
		},
	},
	"claims-validators/entry_points/1": {
		name: "jwt.RequireClaims",
		check: func(*testing.T) []string {
			return pinned[func(...string) (jwt.ClaimsValidator, error)](jwt.RequireClaims)
		},
	},
	"claims-validators/entry_points/2": {
		name: "jwt.RequireClaimValue",
		check: func(*testing.T) []string {
			return pinned[func(string, any) jwt.ClaimsValidator](jwt.RequireClaimValue)
		},
	},
	"claims-validators/entry_points/3": {
		name: "jwt.RequireScopes",
		check: func(*testing.T) []string {
			return pinned[func(...string) (jwt.ClaimsValidator, error)](jwt.RequireScopes)
		},
	},
	"client-authentication/entry_points/0": {
		name:  "token.ClientAuthMethod via WithClientAuth",
		check: probeClientAuthMethods,
	},
	"client-credentials/entry_points/0": {
		name: "token.ClientCredentials(ctx, tokenEndpoint, clientID, clientSecret, ...Option)",
		check: func(*testing.T) []string {
			return pinned[func(context.Context, string, string, string, ...token.Option) (*token.TokenResponse, error)](token.ClientCredentials)
		},
	},
	"discovery/entry_points/0": {
		name: "discovery.FetchConfiguration(ctx, issuerURL, ...Option)",
		check: func(*testing.T) []string {
			return pinned[func(context.Context, string, ...discovery.Option) (*discovery.ProviderConfiguration, error)](discovery.FetchConfiguration)
		},
	},
	"dpop/entry_points/0": {
		name:  "dpop.GenerateKey(alg)",
		check: probeDPoPAlgorithms,
	},
	"dpop/entry_points/1": {
		name: "(*Key).Proof(method, uri, ...ProofOption)",
		check: func(*testing.T) []string {
			return pinned[func(*dpop.Key, string, string, ...dpop.ProofOption) (string, error)]((*dpop.Key).Proof)
		},
	},
	"dpop/entry_points/2": {
		name:  "dpop.VerifyProof(proof, expectedHTM, expectedHTU, ...VerifyOption)",
		check: probeDPoPReplayDetected,
	},
	"dpop/entry_points/3": {
		name: "(*Key).Thumbprint",
		check: func(*testing.T) []string {
			return pinned[func(*dpop.Key) (string, error)]((*dpop.Key).Thumbprint)
		},
	},
	"dpop/entry_points/4": {
		name: "dpop.Ath",
		check: func(*testing.T) []string {
			return pinned[func(string) string](dpop.Ath)
		},
	},
	"id-token-validation/entry_points/0": {
		name:  "idtoken.ValidateIDToken(ctx, rawToken, keySet, nonce, ...Option)",
		check: probeIDTokenDiscoveryMode,
	},
	"introspection/entry_points/0": {
		name: "introspection.Introspect(ctx, introspectionEndpoint, clientID, clientSecret, token, ...Option)",
		check: func(*testing.T) []string {
			return pinned[func(context.Context, string, string, string, string, ...introspection.Option) (*introspection.Introspection, error)](introspection.Introspect)
		},
	},
	"jwks/entry_points/0": {
		name: "jwks.FetchKeySet(ctx, jwksURI, ...Option)",
		check: func(*testing.T) []string {
			return pinned[func(context.Context, string, ...jwks.Option) (*jwks.JSONWebKeySet, error)](jwks.FetchKeySet)
		},
	},
	"jwt-validation/entry_points/0": {
		name:  "jwt.Validate(ctx, rawToken, keySet, ...Option)",
		check: probeJWTDiscoveryMode,
	},
	"pkce/entry_points/0": {
		name: "token.GenerateCodeVerifier()",
		check: func(*testing.T) []string {
			// Python: generate_code_verifier(length=128). A length parameter is
			// visible on the function value's type.
			if reflect.TypeOf(token.GenerateCodeVerifier).NumIn() == 0 {
				return []string{"GenerateCodeVerifier takes no length argument"}
			}
			return nil
		},
	},
	"pkce/entry_points/1": {
		name: "token.S256Challenge(verifier)",
		check: func(*testing.T) []string {
			// Python: generate_code_challenge(verifier, method="S256") also
			// supports plain; a method parameter is visible on the type.
			if reflect.TypeOf(token.S256Challenge).NumIn() < 2 {
				return []string{"S256Challenge takes no method argument (no plain)"}
			}
			return nil
		},
	},
	"pkce/entry_points/2": {
		static: "Go has no PKCE pair helper; a function that does not exist cannot be looked up at run time.",
	},
	"refresh-token/entry_points/0": {
		static: "Go has no refresh token grant; a function that does not exist cannot be looked up at run time.",
	},
	"revocation/entry_points/0": {
		name: "revocation.Revoke(ctx, revocationEndpoint, clientID, clientSecret, token, ...Option)",
		check: func(*testing.T) []string {
			return pinned[func(context.Context, string, string, string, string, ...revocation.Option) error](revocation.Revoke)
		},
	},
	"token-exchange/entry_points/0": {
		name: "token.TokenExchange(ctx, tokenEndpoint, clientID, clientSecret, subjectToken, subjectTokenType, ...Option)",
		check: func(*testing.T) []string {
			return pinned[func(context.Context, string, string, string, string, string, ...token.Option) (*token.TokenResponse, error)](token.TokenExchange)
		},
	},
	"userinfo/entry_points/0": {
		name: "userinfo.Fetch(ctx, userInfoEndpoint, accessToken, expectedSub, ...Option)",
		check: func(*testing.T) []string {
			return pinned[func(context.Context, string, string, string, ...userinfo.Option) (*userinfo.UserInfoResponse, error)](userinfo.Fetch)
		},
	},
}

// probeClientAuthMethods counts the distinct client authentication
// presentations token.WithClientAuth can produce. Python supports six methods
// (none, client_secret_basic, client_secret_post, private_key_jwt,
// tls_client_auth, self_signed_tls_client_auth); the divergence is that Go
// has only basic and post. Every ClientAuthMethod value in a generous range is
// sent to a recorder and the wire shape of the client authentication is
// classified; more than two shapes means a further method exists.
func probeClientAuthMethods(t *testing.T) []string {
	shapes := map[string]bool{}
	for m := range 16 {
		var seen atomic.Value
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = r.ParseForm()
			shape := []string{}
			if auth := r.Header.Get("Authorization"); auth != "" {
				shape = append(shape, "header:"+strings.SplitN(auth, " ", 2)[0])
			}
			for _, k := range []string{"client_id", "client_secret", "client_assertion", "client_assertion_type"} {
				if r.PostForm.Has(k) {
					shape = append(shape, "form:"+k)
				}
			}
			seen.Store(strings.Join(shape, ","))
			http.Error(w, `{"error":"invalid_client"}`, http.StatusUnauthorized)
		}))
		_, _ = token.ClientCredentials(ctx(t), srv.URL+"/token", "cid", "secret",
			token.WithInsecureAllowHTTP(), token.WithClientAuth(token.ClientAuthMethod(m)))
		srv.Close()
		if s, ok := seen.Load().(string); ok {
			shapes[s] = true
		}
	}
	if len(shapes) <= 2 {
		return []string{fmt.Sprintf("only %d client authentication presentations: %v", len(shapes), sortedKeys(shapes))}
	}
	return nil
}

// probeDPoPAlgorithms generates a key for every algorithm Python's
// generate_dpop_key accepts.
func probeDPoPAlgorithms(*testing.T) []string {
	verdicts := map[string]string{}
	for _, alg := range []dpop.Algorithm{"ES256", "ES384", "ES512", "RS256", "PS256", "EdDSA"} {
		if _, err := dpop.GenerateKey(alg); err != nil {
			verdicts[string(alg)] = err.Error()
		}
	}
	return collect(verdicts)
}

// dpopProof returns a fresh ES256 proof for POST https://rs.example.com/r.
func dpopProof(t *testing.T) string {
	t.Helper()
	key, err := dpop.GenerateKey(dpop.ES256)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	p, err := key.Proof(http.MethodPost, "https://rs.example.com/r")
	if err != nil {
		t.Fatalf("proof: %v", err)
	}
	return p
}

// probeDPoPReplayDetected verifies one proof twice; jti replay detection
// rejects the second (RFC 9449 §11.1). The other half of the note (no
// expected jkt) is an absent option, which cannot be observed at run time;
// this probe covers the replay half.
func probeDPoPReplayDetected(t *testing.T) []string {
	p := dpopProof(t)
	if _, err := dpop.VerifyProof(p, http.MethodPost, "https://rs.example.com/r"); err != nil {
		return []string{"first verification failed: " + err.Error()}
	}
	if _, err := dpop.VerifyProof(p, http.MethodPost, "https://rs.example.com/r"); err == nil {
		return []string{"a replayed proof (same jti) is accepted"}
	}
	return nil
}

// discoveryOP is a TLS server standing in for an OP; it counts connections,
// so a validator that resolves keys through discovery is seen trying even if
// it refuses the test certificate.
func discoveryOP(t *testing.T) (*httptest.Server, *atomic.Int64) {
	t.Helper()
	var conns atomic.Int64
	srv := httptest.NewUnstartedServer(http.NotFoundHandler())
	srv.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			conns.Add(1)
		}
	}
	srv.Config.ErrorLog = log.New(io.Discard, "", 0) // the validator may refuse the test certificate
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS12}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv, &conns
}

// probeJWTDiscoveryMode: Python validates with perform_disco, resolving keys
// from the issuer's discovery document. Go is in discovery mode when, given no
// key set and only an issuer, it reaches out to that issuer.
func probeJWTDiscoveryMode(t *testing.T) []string {
	srv, conns := discoveryOP(t)
	tok := signToken(t, idClaims(map[string]any{"iss": srv.URL}))
	_, err := jwt.Validate(ctx(t), tok, nil, jwt.WithExpectedIssuer(srv.URL))
	if conns.Load() == 0 {
		return []string{fmt.Sprintf("with no key set and an issuer, no discovery is attempted (%v)", err)}
	}
	return nil
}

func probeIDTokenDiscoveryMode(t *testing.T) []string {
	srv, conns := discoveryOP(t)
	tok := signToken(t, idClaims(map[string]any{"iss": srv.URL}))
	_, err := idtoken.ValidateIDToken(ctx(t), tok, nil, idtoken.SentNonce(idNonce),
		idtoken.WithIssuer(srv.URL), idtoken.WithClientID(idClientID))
	if conns.Load() == 0 {
		return []string{fmt.Sprintf("with no key set and an issuer, no discovery is attempted (%v)", err)}
	}
	return nil
}

// ---- Input probes (inputs that are always required but not must) ----

var inputProbes = map[string]probe{
	// Required positional; the manifest gives empty no error meaning, so only
	// omission is checked.
	"authorization-code/inputs/address": {check: func(*testing.T) []string {
		return pinned[func(context.Context, string, string, string, string, ...token.Option) (*token.TokenResponse, error)](token.AuthorizationCode)
	}},
	// Empty is equivalent to omitted (RFC 6749 §3.2): omission only.
	"authorization-code/inputs/redirect_uri": {check: func(*testing.T) []string {
		return pinned[func(context.Context, string, string, string, string, ...token.Option) (*token.TokenResponse, error)](token.AuthorizationCode)
	}},
	// Required positional. An empty endpoint is invalid_argument
	// (ErrInvalidAuthorizationRequest), which the manifest checks as an error
	// kind, not as a must input.
	"authorization-url/inputs/authorization_endpoint": {check: func(*testing.T) []string {
		return pinned(pinAuthorizationURL)
	}},
	// Required positional; the manifest gives empty no error meaning.
	"authorization-url/inputs/client_id": {check: func(*testing.T) []string {
		return pinned(pinAuthorizationURL)
	}},
	"claims-validators/inputs/names / scopes": {check: func(*testing.T) []string {
		_, errClaims := jwt.RequireClaims()
		_, errScopes := jwt.RequireScopes()
		return collect(map[string]string{
			"RequireClaims()": untyped(nil, errClaims),
			"RequireScopes()": untyped(nil, errScopes),
		})
	}},
	"client-credentials/inputs/address": {check: func(*testing.T) []string {
		return pinned[func(context.Context, string, string, string, ...token.Option) (*token.TokenResponse, error)](token.ClientCredentials)
	}},
	"dpop/inputs/method / uri": {check: func(t *testing.T) []string {
		key, err := dpop.GenerateKey(dpop.ES256)
		if err != nil {
			t.Fatalf("generate key: %v", err)
		}
		_, errMethod := key.Proof("", "https://rs.example.com/r")
		_, errURI := key.Proof(http.MethodPost, "")
		return collect(map[string]string{
			"empty method": untyped(nil, errMethod),
			"empty uri":    untyped(nil, errURI),
		})
	}},
	// Python requires replay_cache on DPoPVerificationOptions: verification
	// cannot be configured without one. Go is satisfied when VerifyProof
	// without any replay store refuses to verify.
	"dpop/inputs/replay_cache": {check: func(t *testing.T) []string {
		_, err := dpop.VerifyProof(dpopProof(t), http.MethodPost, "https://rs.example.com/r")
		if why := untyped(nil, err); why != "" {
			return []string{"VerifyProof with no replay store: " + why}
		}
		return nil
	}},
	"id-token-validation/inputs/id_token": {check: func(t *testing.T) []string {
		set, rec := keySetRecorder(t)
		_, err := idtoken.ValidateIDToken(ctx(t), "", set, idtoken.SentNonce(idNonce),
			idtoken.WithIssuer(idIssuer), idtoken.WithClientID(idClientID))
		return collect(map[string]string{"empty rawToken": refusedAs[*jwt.MalformedTokenError](rec, err)})
	}},
	"jwks/inputs/address": {check: func(t *testing.T) []string {
		rec := newRecorder(t)
		_, err := jwks.FetchKeySet(ctx(t), "", jwks.WithInsecureAllowHTTP(), jwks.WithHTTPClient(rec.client()))
		return collect(map[string]string{"empty jwksURI": shared[*jwks.ParseError](rec, err)})
	}},
	"jwt-validation/inputs/jwt": {check: func(t *testing.T) []string {
		set, rec := keySetRecorder(t)
		_, err := jwt.Validate(ctx(t), "", set, jwt.WithExpectedIssuer(idIssuer), jwt.WithExpectedAudience(idClientID))
		return collect(map[string]string{"empty rawToken": refusedAs[*jwt.MalformedTokenError](rec, err)})
	}},
	"jwt-validation/inputs/perform_disco": {check: probeJWTDiscoveryMode},
	"refresh-token/inputs/address": {
		static: "No refresh token grant exists to call (no symbol to reference).",
	},
	"refresh-token/inputs/refresh_token": {
		static: "No refresh token grant exists to call (no symbol to reference).",
	},
	"token-exchange/inputs/client_id": {check: func(t *testing.T) []string {
		rec := newRecorder(t)
		_, err := token.TokenExchange(ctx(t), rec.url("/token"), "", "secret", "subject", token.TokenTypeAccessToken,
			token.WithInsecureAllowHTTP(), token.WithHTTPClient(rec.client()))
		return collect(map[string]string{"empty clientID": refusedIs(rec, err, token.ErrClientIDRequired)})
	}},
	// Required positional; the manifest gives empty no meaning, so only
	// omission is checked.
	"userinfo/inputs/address": {check: func(*testing.T) []string {
		return pinned[func(context.Context, string, string, string, ...userinfo.Option) (*userinfo.UserInfoResponse, error)](userinfo.Fetch)
	}},
}

// ---- Configuration-error cases (must inputs) ----

func authCode(t *testing.T, code string, check func(*recorder, error) string, opts ...token.Option) string {
	rec := newRecorder(t)
	opts = append(opts, token.WithInsecureAllowHTTP(), token.WithHTTPClient(rec.client()))
	_, err := token.AuthorizationCode(ctx(t), rec.url("/token"), "cid", code, redirectURI, opts...)
	return check(rec, err)
}

func clientCredentials(t *testing.T, clientID, secret string, check func(*recorder, error) string, opts ...token.Option) string {
	rec := newRecorder(t)
	opts = append(opts, token.WithInsecureAllowHTTP(), token.WithHTTPClient(rec.client()))
	_, err := token.ClientCredentials(ctx(t), rec.url("/token"), clientID, secret, opts...)
	return check(rec, err)
}

// refusedIsCheck is a check for authCode/clientCredentials/tokenExchange that
// passes only for a refusal before any request matching sentinel.
func refusedIsCheck(sentinel error) func(*recorder, error) string {
	return func(r *recorder, err error) string { return refusedIs(r, err, sentinel) }
}

func tokenExchange(t *testing.T, subject, subjectType string, check func(*recorder, error) string, opts ...token.Option) string {
	rec := newRecorder(t)
	opts = append(opts, token.WithInsecureAllowHTTP(), token.WithHTTPClient(rec.client()))
	_, err := token.TokenExchange(ctx(t), rec.url("/token"), "cid", "secret", subject, subjectType, opts...)
	return check(rec, err)
}

func refusedExchange(r *recorder, err error) string {
	return refusedIs(r, err, token.ErrInvalidTokenExchange)
}

// validateIDToken validates a token minted over claims against the fixture key
// set. Each ID Token vector passes a token that the configuration, taken at
// face value, accepts, so only a refusal of the configuration itself rejects
// it (a token-content rejection would otherwise pass the vector falsely).
func validateIDToken(t *testing.T, claims map[string]any, nonce idtoken.Nonce, opts ...idtoken.Option) string {
	set, rec := keySetRecorder(t)
	_, err := idtoken.ValidateIDToken(ctx(t), signToken(t, claims), set, nonce, opts...)
	return untyped(rec, err)
}

// validateIDTokenRefusedIs validates a genuine ID Token (it would otherwise
// pass) and requires a refusal matching sentinel before any request.
func validateIDTokenRefusedIs(t *testing.T, sentinel error, nonce idtoken.Nonce, opts ...idtoken.Option) string {
	set, rec := keySetRecorder(t)
	_, err := idtoken.ValidateIDToken(ctx(t), signToken(t, idClaims(nil)), set, nonce, opts...)
	return refusedIs(rec, err, sentinel)
}

// fetchUserInfoRefusedIs calls userinfo.Fetch with accessToken and expectedSub
// against a recorder that would serve a matching sub, and requires a refusal
// matching sentinel before any request.
func fetchUserInfoRefusedIs(t *testing.T, accessToken, expectedSub string, sentinel error) string {
	rec := newRecorder(t)
	rec.body = []byte(`{"sub":"` + idSubject + `"}`)
	_, err := userinfo.Fetch(ctx(t), rec.url("/userinfo"), accessToken, expectedSub,
		userinfo.WithInsecureAllowHTTP(), userinfo.WithHTTPClient(rec.client()))
	return refusedIs(rec, err, sentinel)
}

// Typed function values of the entry points whose omitted vector is a
// required positional argument; the explicit type argument pins the signature
// at compile time.
var (
	pinAuthCode          = pin[func(context.Context, string, string, string, string, ...token.Option) (*token.TokenResponse, error)](token.AuthorizationCode)
	pinClientCredentials = pin[func(context.Context, string, string, string, ...token.Option) (*token.TokenResponse, error)](token.ClientCredentials)
	pinTokenExchange     = pin[func(context.Context, string, string, string, string, string, ...token.Option) (*token.TokenResponse, error)](token.TokenExchange)
	pinIntrospect        = pin[func(context.Context, string, string, string, string, ...introspection.Option) (*introspection.Introspection, error)](introspection.Introspect)
	pinRevoke            = pin[func(context.Context, string, string, string, string, ...revocation.Option) error](revocation.Revoke)
	pinUserInfo          = pin[func(context.Context, string, string, string, ...userinfo.Option) (*userinfo.UserInfoResponse, error)](userinfo.Fetch)
	pinDiscovery         = pin[func(context.Context, string, ...discovery.Option) (*discovery.ProviderConfiguration, error)](discovery.FetchConfiguration)
	pinValidateIDToken   = pin[func(context.Context, string, *jwks.JSONWebKeySet, idtoken.Nonce, ...idtoken.Option) (*jwt.Claims, error)](idtoken.ValidateIDToken)
	// WithActorToken takes the actor token and its type together: an actor
	// token without a type cannot be expressed.
	pinActorToken = pin[func(string, string) token.Option](token.WithActorToken)
)

// pin returns f; called with an explicit type argument it makes the compiler
// check f's signature.
func pin[F any](f F) F { return f }

var contractCases = map[string]contractCase{
	"discovery/inputs/issuer": {vectors: map[string]vectorFunc{
		ModeOmitted: cannotOmit(pinDiscovery),
		ModeEmpty: func(t *testing.T) string {
			rec := newRecorder(t)
			_, err := discovery.FetchConfiguration(ctx(t), "",
				discovery.WithInsecureAllowHTTP(), discovery.WithHTTPClient(rec.client()))
			return shared[*discovery.ParseError](rec, err)
		},
	}},
	"authorization-code/inputs/code": {vectors: map[string]vectorFunc{
		ModeOmitted: cannotOmit(pinAuthCode),
		ModeEmpty: func(t *testing.T) string {
			return authCode(t, "", refusedIsCheck(token.ErrCodeRequired), token.WithCodeVerifier(validVerifier))
		},
	}},
	// A public client: no WithClientSecret.
	"authorization-code/inputs/code_verifier": {vectors: map[string]vectorFunc{
		ModeOmitted: func(t *testing.T) string { return authCode(t, "code", untyped) },
		ModeEmpty:   func(t *testing.T) string { return authCode(t, "code", untyped, token.WithCodeVerifier("")) },
	}},
	// A pure builder sends no request; an empty redirect_uri is not an
	// absolute URI (RFC 6749 §3.1.2).
	"authorization-url/inputs/redirect_uri": {vectors: map[string]vectorFunc{
		ModeOmitted: cannotOmit(pinAuthorizationURL),
		ModeEmpty: func(*testing.T) string {
			_, err := token.AuthorizationURL("https://op.example.com/authorize", "client", "")
			return refusedAs[*token.ProtocolParameterError](nil, err)
		},
	}},
	// Both presentations: Basic (default) and client_secret_post.
	"client-authentication/inputs/client_id": {vectors: map[string]vectorFunc{
		ModeOmitted: cannotOmit(pinClientCredentials),
		ModeEmpty: func(t *testing.T) string {
			return strings.Join(collect(map[string]string{
				"client_secret_basic": clientCredentials(t, "", "secret", refusedIsCheck(token.ErrClientIDRequired)),
				"client_secret_post": clientCredentials(t, "", "secret", refusedIsCheck(token.ErrClientIDRequired),
					token.WithClientAuth(token.ClientSecretPost)),
			}), "; ")
		},
	}},
	"client-credentials/inputs/client credential": {vectors: map[string]vectorFunc{
		ModeOmitted: cannotOmit(pinClientCredentials),
		ModeEmpty: func(t *testing.T) string {
			return clientCredentials(t, "cid", "", refusedIsCheck(token.ErrClientSecretRequired))
		},
	}},
	"id-token-validation/inputs/issuer": {vectors: map[string]vectorFunc{
		ModeOmitted: func(t *testing.T) string {
			return validateIDTokenRefusedIs(t, idtoken.ErrIssuerRequired, idtoken.SentNonce(idNonce),
				idtoken.WithClientID(idClientID))
		},
		ModeEmpty: func(t *testing.T) string {
			return validateIDTokenRefusedIs(t, idtoken.ErrIssuerRequired, idtoken.SentNonce(idNonce),
				idtoken.WithIssuer(""), idtoken.WithClientID(idClientID))
		},
	}},
	// Without a client_id the base validation expects no audience, so a
	// token naming one fails on aud after the key set is used, not with a
	// typed configuration error up front (the manifest note's divergence).
	"id-token-validation/inputs/client_id": {vectors: map[string]vectorFunc{
		ModeOmitted: func(t *testing.T) string {
			return validateIDToken(t, idClaims(nil), idtoken.SentNonce(idNonce), idtoken.WithIssuer(idIssuer),
				idtoken.WithTrustedAudiences(idClientID))
		},
	}},
	"id-token-validation/inputs/client_id empty value": {vectors: map[string]vectorFunc{
		ModeEmpty: func(t *testing.T) string {
			return validateIDToken(t, idClaims(nil), idtoken.SentNonce(idNonce), idtoken.WithIssuer(idIssuer),
				idtoken.WithClientID(""), idtoken.WithTrustedAudiences(idClientID))
		},
	}},
	// The nonce is a required positional idtoken.Nonce, so a call without one
	// cannot be made; the zero Nonce, the one value that names no case, is
	// refused like an empty one.
	"id-token-validation/inputs/nonce": {vectors: map[string]vectorFunc{
		ModeOmitted: func(t *testing.T) string {
			return strings.Join(collect(map[string]string{
				"call without a nonce": cannotOmit(pinValidateIDToken)(t),
				"zero Nonce": validateIDTokenRefusedIs(t, idtoken.ErrNonceRequired, idtoken.Nonce{},
					idtoken.WithIssuer(idIssuer), idtoken.WithClientID(idClientID)),
			}), "; ")
		},
		ModeEmpty: func(t *testing.T) string {
			return strings.Join(collect(map[string]string{
				"SentNonce(\"\")": validateIDTokenRefusedIs(t, idtoken.ErrNonceRequired, idtoken.SentNonce(""),
					idtoken.WithIssuer(idIssuer), idtoken.WithClientID(idClientID)),
				"RefreshNonce(\"\")": validateIDTokenRefusedIs(t, idtoken.ErrNonceRequired, idtoken.RefreshNonce(""),
					idtoken.WithIssuer(idIssuer), idtoken.WithClientID(idClientID)),
			}), "; ")
		},
	}},
	"introspection/inputs/token": {vectors: map[string]vectorFunc{
		ModeOmitted: cannotOmit(pinIntrospect),
		ModeEmpty: func(t *testing.T) string {
			rec := newRecorder(t)
			_, err := introspection.Introspect(ctx(t), rec.url("/introspect"), "cid", "secret", "",
				introspection.WithInsecureAllowHTTP(), introspection.WithHTTPClient(rec.client()))
			return refusedIs(rec, err, introspection.ErrTokenRequired)
		},
	}},
	"revocation/inputs/token": {vectors: map[string]vectorFunc{
		ModeOmitted: cannotOmit(pinRevoke),
		ModeEmpty: func(t *testing.T) string {
			rec := newRecorder(t)
			err := revocation.Revoke(ctx(t), rec.url("/revoke"), "cid", "secret", "",
				revocation.WithInsecureAllowHTTP(), revocation.WithHTTPClient(rec.client()))
			return refusedIs(rec, err, revocation.ErrTokenRequired)
		},
	}},
	"token-exchange/inputs/subject_token": {vectors: map[string]vectorFunc{
		ModeOmitted: cannotOmit(pinTokenExchange),
		ModeEmpty: func(t *testing.T) string {
			return tokenExchange(t, "", token.TokenTypeAccessToken, refusedExchange)
		},
	}},
	"token-exchange/inputs/subject_token_type": {vectors: map[string]vectorFunc{
		ModeOmitted: cannotOmit(pinTokenExchange),
		ModeEmpty: func(t *testing.T) string {
			return tokenExchange(t, "subject", "", refusedExchange)
		},
	}},
	"token-exchange/inputs/actor_token_type": {vectors: map[string]vectorFunc{
		ModeOmitted: cannotOmit(pinActorToken),
		ModeEmpty: func(t *testing.T) string {
			return tokenExchange(t, "subject", token.TokenTypeAccessToken, refusedExchange, token.WithActorToken("actor", ""))
		},
	}},
	"userinfo/inputs/token": {vectors: map[string]vectorFunc{
		ModeOmitted: cannotOmit(pinUserInfo),
		ModeEmpty: func(t *testing.T) string {
			return fetchUserInfoRefusedIs(t, "", idSubject, userinfo.ErrAccessTokenRequired)
		},
	}},
	"userinfo/inputs/expected_sub": {vectors: map[string]vectorFunc{
		ModeOmitted: cannotOmit(pinUserInfo),
		ModeEmpty: func(t *testing.T) string {
			return fetchUserInfoRefusedIs(t, "access-token", "", userinfo.ErrExpectedSubRequired)
		},
	}},
}

// runCase runs every vector of a case through its implementation and returns
// the failures, labelled by vector name. A vector whose mode the case does not
// implement is a failure of the harness, reported through t.Errorf.
func runCase(t *testing.T, c VectorCase, impl contractCase) []string {
	t.Helper()
	if impl.static != "" {
		return []string{"static gap: " + impl.static}
	}
	verdicts := map[string]string{}
	for _, v := range c.Vectors {
		fn, ok := impl.vectors[v.Mode]
		if !ok {
			t.Errorf("%s/%s: no implementation for mode %q", c.ID, v.Name, v.Mode)
			continue
		}
		verdicts[v.Name] = fn(t)
	}
	modes := make([]string, 0, len(c.Vectors))
	for _, v := range c.Vectors {
		modes = append(modes, v.Mode)
	}
	for mode := range impl.vectors {
		if !slices.Contains(modes, mode) {
			t.Errorf("%s: implements mode %q, which the case has no vector for", c.ID, mode)
		}
	}
	return collect(verdicts)
}
