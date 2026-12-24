package idtoken_test

import (
	"context"
	"errors"
	"testing"

	"github.com/jamescrowley321/identity-model/go/pkg/idtoken"
	"github.com/jamescrowley321/identity-model/go/pkg/jwt"
)

const sentNonce = "n-0S6_WzA2Mj"

// TestValidateClaims_Nonce covers the three nonce cases (OIDC Core 1.0 §2,
// §3.1.3.7 step 11, §12.2) on the claim-only validator.
func TestValidateClaims_Nonce(t *testing.T) {
	cases := []struct {
		name       string
		claims     map[string]any
		nonce      idtoken.Nonce
		wantReason string // "" => accept
	}{
		{"sent, token nonce equal", with(map[string]any{"nonce": sentNonce}), idtoken.SentNonce(sentNonce), ""},
		{"sent, token nonce different", with(map[string]any{"nonce": "other"}), idtoken.SentNonce(sentNonce), idtoken.ReasonNonceMismatch},
		{"sent, token nonce a prefix", with(map[string]any{"nonce": "n-0S6"}), idtoken.SentNonce(sentNonce), idtoken.ReasonNonceMismatch},
		{"sent, token nonce absent", baseClaims(), idtoken.SentNonce(sentNonce), idtoken.ReasonNonceMismatch},
		{"sent, token nonce not a string", with(map[string]any{"nonce": float64(1)}), idtoken.SentNonce(sentNonce), idtoken.ReasonNonceMismatch},
		{"none sent, token nonce absent", baseClaims(), idtoken.NoNonce(), ""},
		{"none sent, token carries a nonce", with(map[string]any{"nonce": sentNonce}), idtoken.NoNonce(), idtoken.ReasonNonceMismatch},
		{"none sent, token carries an empty nonce", with(map[string]any{"nonce": ""}), idtoken.NoNonce(), idtoken.ReasonNonceMismatch},
		{"refresh, token nonce absent", baseClaims(), idtoken.RefreshNonce(sentNonce), ""},
		{"refresh, token nonce equal", with(map[string]any{"nonce": sentNonce}), idtoken.RefreshNonce(sentNonce), ""},
		{"refresh, token nonce different", with(map[string]any{"nonce": "other"}), idtoken.RefreshNonce(sentNonce), idtoken.ReasonNonceMismatch},
		{"refresh, token nonce empty", with(map[string]any{"nonce": ""}), idtoken.RefreshNonce(sentNonce), idtoken.ReasonNonceMismatch},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := idtoken.ValidateClaims(tc.claims, "RS256", tc.nonce,
				idtoken.WithNow(fixedNow), idtoken.WithClientID(testClientID))
			assertReason(t, err, tc.wantReason)
		})
	}

	// A JSON null nonce is a present claim: with none sent it is rejected, and
	// with a refresh it is not the original. (with() deletes nil values, so the
	// map is built here.)
	nullNonce := baseClaims()
	nullNonce["nonce"] = nil
	for name, n := range map[string]idtoken.Nonce{"none sent": idtoken.NoNonce(), "refresh": idtoken.RefreshNonce(sentNonce)} {
		t.Run(name+", token nonce null", func(t *testing.T) {
			err := idtoken.ValidateClaims(nullNonce, "RS256", n,
				idtoken.WithNow(fixedNow), idtoken.WithClientID(testClientID))
			assertReason(t, err, idtoken.ReasonNonceMismatch)
		})
	}
}

// TestValidateClaims_NonceMessages pins the message of each nonce rejection.
func TestValidateClaims_NonceMessages(t *testing.T) {
	cases := []struct {
		name   string
		claims map[string]any
		nonce  idtoken.Nonce
		want   string
	}{
		{"unexpected", with(map[string]any{"nonce": sentNonce}), idtoken.NoNonce(),
			"idtoken: id-token profile violation (nonce_mismatch): ID token carries a 'nonce' claim but no nonce was sent"},
		{"different", with(map[string]any{"nonce": "other"}), idtoken.SentNonce(sentNonce),
			"idtoken: id-token profile violation (nonce_mismatch): ID token 'nonce' claim does not match the expected value"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := idtoken.ValidateClaims(tc.claims, "RS256", tc.nonce,
				idtoken.WithNow(fixedNow), idtoken.WithClientID(testClientID))
			if err == nil || err.Error() != tc.want {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}
}

// TestNonceRequired pins the configuration error: an empty sent nonce, an
// empty refresh original and the zero Nonce are refused before any claim is
// read, by both entry points, and never as an ID-Token profile violation.
func TestNonceRequired(t *testing.T) {
	cases := map[string]idtoken.Nonce{
		"empty sent nonce":       idtoken.SentNonce(""),
		"empty refresh original": idtoken.RefreshNonce(""),
		"zero value":             {},
	}
	for name, n := range cases {
		t.Run(name, func(t *testing.T) {
			// Empty claims would fail every profile rule: the refusal comes first.
			err := idtoken.ValidateClaims(map[string]any{}, "RS256", n, idtoken.WithClientID(testClientID))
			assertNonceRequired(t, "ValidateClaims", err)

			// A genuine token that would otherwise validate, a nil key set and
			// a malformed token: the refusal comes before the token is parsed.
			_, err = idtoken.ValidateIDToken(context.Background(), "not-a-jwt", nil, n,
				idtoken.WithIssuer(wrapperIssuer), idtoken.WithClientID(testClientID))
			assertNonceRequired(t, "ValidateIDToken", err)
		})
	}
}

func assertNonceRequired(t *testing.T, entry string, err error) {
	t.Helper()
	if !errors.Is(err, idtoken.ErrNonceRequired) {
		t.Fatalf("%s: err = %v, want ErrNonceRequired", entry, err)
	}
	if errors.Is(err, idtoken.ErrIDTokenProfile) {
		t.Fatalf("%s: a configuration error must not match ErrIDTokenProfile", entry)
	}
}

// TestErrNonceRequiredMessage pins the sentinel's text.
func TestErrNonceRequiredMessage(t *testing.T) {
	want := "idtoken: nonce must be the non-empty nonce sent on the authorization request (SentNonce), " +
		"the original nonce of a refreshed ID Token (RefreshNonce), or NoNonce() when none was sent"
	if got := idtoken.ErrNonceRequired.Error(); got != want {
		t.Fatalf("ErrNonceRequired = %q, want %q", got, want)
	}
}

// TestValidateIDToken_ConfigurationOrder pins the order of the configuration
// checks, as in Python validate_id_token: the issuer, then the nonce, then azp
// without a client_id.
func TestValidateIDToken_ConfigurationOrder(t *testing.T) {
	_, err := idtoken.ValidateIDToken(context.Background(), "not-a-jwt", nil, idtoken.SentNonce(""),
		idtoken.WithAZPValidation())
	if !errors.Is(err, idtoken.ErrIssuerRequired) {
		t.Fatalf("no issuer and an empty nonce: err = %v, want ErrIssuerRequired", err)
	}
	_, err = idtoken.ValidateIDToken(context.Background(), "not-a-jwt", nil, idtoken.SentNonce(""),
		idtoken.WithIssuer(wrapperIssuer), idtoken.WithAZPValidation())
	if !errors.Is(err, idtoken.ErrNonceRequired) {
		t.Fatalf("an empty nonce and azp without client_id: err = %v, want ErrNonceRequired", err)
	}
}

// TestValidateClaims_ConfigurationOrder pins the order on the claim-only
// validator, as in Python core validate_id_token_claims: azp without a
// client_id, then the nonce.
func TestValidateClaims_ConfigurationOrder(t *testing.T) {
	err := idtoken.ValidateClaims(map[string]any{}, "RS256", idtoken.SentNonce(""), idtoken.WithAZPValidation())
	if !errors.Is(err, idtoken.ErrAZPRequiresClientID) {
		t.Fatalf("err = %v, want ErrAZPRequiresClientID", err)
	}
}

// TestValidateClaims_RequiresExpIat pins OIDC Core 1.0 §2: exp and iat are
// REQUIRED on an ID Token. The claim-only validator reports a missing (absent
// or null) one with the same *jwt.ClaimValidationError the full path returns,
// exp first, ahead of every profile rule.
func TestValidateClaims_RequiresExpIat(t *testing.T) {
	nullClaim := func(name string) map[string]any {
		c := baseClaims()
		c[name] = nil
		return c
	}
	cases := []struct {
		name   string
		claims map[string]any
		want   string
	}{
		{"exp absent", with(map[string]any{"exp": nil}), "exp"},
		{"iat absent", with(map[string]any{"iat": nil}), "iat"},
		{"exp null", nullClaim("exp"), "exp"},
		{"iat null", nullClaim("iat"), "iat"},
		{"both absent", with(map[string]any{"exp": nil, "iat": nil}), "exp"},
		{"iat absent, sub absent", with(map[string]any{"iat": nil, "sub": nil}), "iat"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := idtoken.ValidateClaims(tc.claims, "RS256", idtoken.NoNonce(),
				idtoken.WithNow(fixedNow), idtoken.WithClientID(testClientID))
			want := &jwt.ClaimValidationError{Claim: tc.want, Reason: "required claim is missing"}
			var cve *jwt.ClaimValidationError
			if !errors.As(err, &cve) || *cve != *want {
				t.Fatalf("err = %#v, want %#v", err, want)
			}
			if errors.Is(err, idtoken.ErrIDTokenProfile) {
				t.Fatalf("a missing %s must not be an ID-Token profile violation", tc.want)
			}
		})
	}
}

// TestValidateIDToken_NonceCases runs the three nonce cases end to end on a
// genuinely signed token.
func TestValidateIDToken_NonceCases(t *testing.T) {
	key := loadSigningKey(t)
	set := fixtureKeySet(t)
	claims := map[string]any{
		"iss": wrapperIssuer,
		"sub": "248289761001",
		"aud": testClientID,
		"iat": fixedNowUnix - 100,
		"exp": fixedNowUnix + 3600,
	}
	withNonce := map[string]any{"nonce": sentNonce}
	for k, v := range claims {
		withNonce[k] = v
	}
	plain := signIDToken(t, key, claims)
	nonced := signIDToken(t, key, withNonce)
	opts := []idtoken.Option{idtoken.WithIssuer(wrapperIssuer), idtoken.WithClientID(testClientID), idtoken.WithNow(fixedNow)}

	cases := []struct {
		name       string
		token      string
		nonce      idtoken.Nonce
		wantReason string
	}{
		{"sent nonce matches", nonced, idtoken.SentNonce(sentNonce), ""},
		{"sent nonce, token has none", plain, idtoken.SentNonce(sentNonce), idtoken.ReasonNonceMismatch},
		{"none sent, token has none", plain, idtoken.NoNonce(), ""},
		{"none sent, token has one", nonced, idtoken.NoNonce(), idtoken.ReasonNonceMismatch},
		{"refresh, token has none", plain, idtoken.RefreshNonce(sentNonce), ""},
		{"refresh, token has the original", nonced, idtoken.RefreshNonce(sentNonce), ""},
		{"refresh, token has another", nonced, idtoken.RefreshNonce("other"), idtoken.ReasonNonceMismatch},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := idtoken.ValidateIDToken(context.Background(), tc.token, set, tc.nonce, opts...)
			assertReason(t, err, tc.wantReason)
		})
	}
}
