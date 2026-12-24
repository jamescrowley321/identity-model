package jwt

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"testing"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/jamescrowley321/identity-model/go/internal/jwtprofile"
	"github.com/jamescrowley321/identity-model/go/pkg/jwks"
)

// signWithTyp mints a fixture-signed token over validClaims whose typ header
// is typ; a nil typ leaves the header without one.
func signWithTyp(t *testing.T, typ any) string {
	t.Helper()
	opts := &jose.SignerOptions{}
	if typ != nil {
		opts = opts.WithHeader("typ", typ)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: loadSigningKey(t)}, opts)
	if err != nil {
		t.Fatalf("new signer: %v", err)
	}
	payload, err := json.Marshal(validClaims())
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

func validateAccessToken(t *testing.T, token string, keySet *jwks.JSONWebKeySet, extra ...Option) (*Claims, error) {
	t.Helper()
	opts := append([]Option{
		WithExpectedIssuer(testIssuer),
		WithExpectedAudience(testAudience),
		withFixedNow(),
	}, extra...)
	return Validate(context.Background(), token, keySet, opts...)
}

// JWT-016 (RFC 9701 §8.1): a typ naming another JWT kind is rejected with the
// kind it names, case-insensitively and with or without "application/".
func TestValidate_AccessTokenType_Rejected(t *testing.T) {
	cases := map[string]AccessTokenTypeKind{
		"token-introspection+jwt":               AccessTokenTypeTokenIntrospection,
		"logout+jwt":                            AccessTokenTypeLogout,
		"secevent+jwt":                          AccessTokenTypeSecurityEvent,
		"dpop+jwt":                              AccessTokenTypeDPoPProof,
		"oauth-authz-req+jwt":                   AccessTokenTypeAuthorizationRequest,
		"client-authentication+jwt":             AccessTokenTypeClientAuthentication,
		"Application/Logout+JWT":                AccessTokenTypeLogout,
		"application/token-introspection+jwt":   AccessTokenTypeTokenIntrospection,
		"DPoP+JWT":                              AccessTokenTypeDPoPProof,
		"APPLICATION/CLIENT-AUTHENTICATION+JWT": AccessTokenTypeClientAuthentication,
	}
	keySet := fixtureKeySet(t)
	for typ, want := range cases {
		t.Run(typ, func(t *testing.T) {
			_, err := validateAccessToken(t, signWithTyp(t, typ), keySet)
			var ate *AccessTokenTypeError
			if !errors.As(err, &ate) {
				t.Fatalf("err = %v (%T), want *AccessTokenTypeError", err, err)
			}
			if *ate != (AccessTokenTypeError{Kind: want}) {
				t.Fatalf("err = %#v, want kind %q", *ate, want)
			}
			if !errors.Is(err, ErrAccessTokenType) {
				t.Fatalf("errors.Is(err, ErrAccessTokenType) = false for %v", err)
			}
		})
	}
}

// A typ of an access token, a generic JWT, none, a non-string or another kind
// the rule does not name passes (parity with Python).
func TestValidate_AccessTokenType_Accepted(t *testing.T) {
	cases := map[string]any{
		"at+jwt":             "at+jwt",
		"application/at+jwt": "application/at+jwt",
		"JWT":                "JWT",
		"absent":             nil,
		"non-string":         7,
		"empty":              "",
		"prefix only":        "application/",
		"suffix of a kind":   "xlogout+jwt",
		"kind with a space":  " logout+jwt",
		"double prefix":      "application/application/logout+jwt",
		"other media type":   "text/logout+jwt",
	}
	keySet := fixtureKeySet(t)
	for name, typ := range cases {
		t.Run(name, func(t *testing.T) {
			claims, err := validateAccessToken(t, signWithTyp(t, typ), keySet)
			if err != nil {
				t.Fatalf("typ %#v: unexpected error %v", typ, err)
			}
			if claims.Subject != "user-123" {
				t.Fatalf("sub = %q, want user-123", claims.Subject)
			}
		})
	}
}

// The typ check runs before key resolution: a foreign typ never drives a JWKS
// refresh, even when its kid is unknown (parity with Python, which checks typ
// before any network call).
func TestValidate_AccessTokenType_BeforeKeyResolution(t *testing.T) {
	// A key set without the token's kid: resolving the key would force a refresh.
	placeholder, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	keySet, fetches := countingKeySet(t, jwksJSON(t, jose.JSONWebKey{Key: &placeholder.PublicKey, KeyID: "other-key", Algorithm: "RS256", Use: "sig"}))
	before := *fetches
	_, err = validateAccessToken(t, signWithTyp(t, "logout+jwt"), keySet)
	if !errors.Is(err, ErrAccessTokenType) {
		t.Fatalf("err = %v, want ErrAccessTokenType", err)
	}
	if *fetches != before {
		t.Fatalf("JWKS fetched %d more times, want none", *fetches-before)
	}
}

// The module-internal profile option (used by idtoken) is the only way to skip
// the access-token typ rule; it does not loosen any other check.
func TestValidate_NotAccessTokenProfile(t *testing.T) {
	notAT, ok := jwtprofile.NotAccessToken.(Option)
	if !ok {
		t.Fatalf("jwtprofile.NotAccessToken = %T, want jwt.Option", jwtprofile.NotAccessToken)
	}
	keySet := fixtureKeySet(t)
	if _, err := validateAccessToken(t, signWithTyp(t, "logout+jwt"), keySet, notAT); err != nil {
		t.Fatalf("not-access-token profile: unexpected error %v", err)
	}
	_, err := Validate(context.Background(), signWithTyp(t, "logout+jwt"), keySet,
		WithExpectedIssuer("https://other.example.com"), WithExpectedAudience(testAudience), withFixedNow(), notAT)
	var cve *ClaimValidationError
	if !errors.As(err, &cve) || cve.Claim != "iss" {
		t.Fatalf("not-access-token profile, wrong issuer: err = %v, want iss ClaimValidationError", err)
	}
}

func TestAccessTokenTypeError_Error(t *testing.T) {
	cases := map[AccessTokenTypeKind]string{
		AccessTokenTypeTokenIntrospection:   "token-introspection+jwt",
		AccessTokenTypeLogout:               "logout+jwt",
		AccessTokenTypeSecurityEvent:        "secevent+jwt",
		AccessTokenTypeDPoPProof:            "dpop+jwt",
		AccessTokenTypeAuthorizationRequest: "oauth-authz-req+jwt",
		AccessTokenTypeClientAuthentication: "client-authentication+jwt",
	}
	for kind, typ := range cases {
		if got := kind.String(); got != typ {
			t.Errorf("kind %d: String() = %q, want %q", int(kind), got, typ)
		}
		want := "jwt: typ \"" + typ + "\" is not an access token (RFC 9701 §8.1)"
		if got := (&AccessTokenTypeError{Kind: kind}).Error(); got != want {
			t.Errorf("kind %d: Error() = %q, want %q", int(kind), got, want)
		}
	}
	if len(accessTokenTypeKinds) != len(cases) {
		t.Errorf("accessTokenTypeKinds has %d kinds, want %d", len(accessTokenTypeKinds), len(cases))
	}
	if got := AccessTokenTypeKind(0).String(); got != "" {
		t.Errorf("AccessTokenTypeKind(0).String() = %q, want empty", got)
	}
}
