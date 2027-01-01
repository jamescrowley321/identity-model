package spectest

import (
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/jamescrowley321/identity-model/go/pkg/idtoken"
	"github.com/jamescrowley321/identity-model/go/pkg/jwt"
)

// TestIDTokenSpec drives every vector in id-token.json through the pure,
// network-free idtoken.ValidateClaims and asserts the accept/reject outcome and
// the canonical reason. It is the Go leg of the cross-language ID-Token profile
// parity: every vector outside idTokenKnownGaps must meet its spec outcome.
func TestIDTokenSpec(t *testing.T) {
	suite, err := LoadIDTokenCapability(filepath.Join(specVectorsDir, "id-token.json"))
	if err != nil {
		t.Fatalf("load id-token capability: %v", err)
	}
	if len(suite.Tests) == 0 {
		t.Fatal("id-token capability defines no tests")
	}

	// Counted per VECTOR and only after each one passes. Stamping the case as
	// executed before its vectors ran reported full coverage for a case whose
	// vectors failed — runIDTokenVector calls t.Fatalf, which ends the subtest,
	// so the increment below is simply never reached for a failing vector.
	// Subtests here are sequential (no t.Parallel), so a plain map is safe.
	executed := make(map[string]int, len(suite.Tests))
	for _, tc := range suite.Tests {
		t.Run(tc.ID, func(t *testing.T) {
			if len(tc.Vectors) == 0 {
				t.Fatalf("%s: no vectors", tc.ID)
			}
			for i, v := range tc.Vectors {
				runIDTokenVector(t, tc.ID, i, v)
				executed[tc.ID]++
			}
		})
	}

	// Coverage: every case must have run every vector it declares.
	for _, tc := range suite.Tests {
		if executed[tc.ID] != len(tc.Vectors) {
			t.Errorf("case %s: Go id-token runner executed %d of %d vectors", tc.ID, executed[tc.ID], len(tc.Vectors))
		}
	}

}

// idTokenConfigurationError is the canonical family of vectors whose caller
// inputs are inconsistent; each reason maps to the idtoken sentinel returned
// before any profile rule runs.
const idTokenConfigurationError = "configuration"

var idTokenConfigurationErrors = map[string]error{
	"azp_requires_client_id": idtoken.ErrAZPRequiresClientID,
	"nonce_required":         idtoken.ErrNonceRequired,
	"client_id_required":     idtoken.ErrClientIDRequired,
}

// idTokenMissingClaim is the canonical family of vectors whose token lacks a
// claim OIDC Core 1.0 §2 marks REQUIRED (exp, iat). Go reports it as the
// *jwt.ClaimValidationError ValidateIDToken returns for the same token.
const idTokenMissingClaim = "missing_claim"

// idTokenKnownGaps lists reject vectors, keyed "<case id> (<vector name>)",
// that idtoken.ValidateClaims does not meet yet, with the issue tracking each.
// A listed vector must still be accepted: once the validator rejects it the
// runner fails, so the gap is removed and the vector claimed with its reason.
// The IDT-022 entries do not fail on their own: ValidateClaims has no typ input,
// so the runner does not pass header_typ. Whoever adds the check must pass it.
var idTokenKnownGaps = map[string]string{
	"IDT-021 (logout token without an explicit typ)":           idTokenKindGap,
	"IDT-021 (logout token presented as a refreshed ID Token)": idTokenKindGap,
	"IDT-022 (access token)":                                   idTokenKindGap,
	"IDT-022 (access token, media type form)":                  idTokenKindGap,
	"IDT-022 (logout token)":                                   idTokenKindGap,
	"IDT-022 (introspection response)":                         idTokenKindGap,
	"IDT-022 (security event token)":                           idTokenKindGap,
	"IDT-022 (DPoP proof)":                                     idTokenKindGap,
	"IDT-022 (request object)":                                 idTokenKindGap,
	"IDT-022 (client assertion)":                               idTokenKindGap,
}

const idTokenKindGap = "another kind of JWT is accepted as an ID Token (RFC 8725 §3.12): #1371"

func runIDTokenVector(t *testing.T, id string, idx int, v IDTokenVector) {
	t.Helper()
	label := id
	if v.Name != "" {
		label = id + " (" + v.Name + ")"
	}

	err := idtoken.ValidateClaims(v.Input.Claims, headerAlgOf(v.Input), nonceOf(t, label, v.Input), idTokenOptionsFor(v.Input)...)

	if gap, ok := idTokenKnownGaps[label]; ok {
		if err != nil {
			t.Fatalf("%s[%d]: known gap (%s) now rejects with %v: remove it from idTokenKnownGaps and claim the vector", label, idx, gap, err)
		}
		t.Logf("%s[%d]: known gap, still accepted: %s", label, idx, gap)
		return
	}

	switch v.Expect.Outcome {
	case OutcomeAccept:
		if err != nil {
			t.Fatalf("%s[%d]: expected accept, got error: %v", label, idx, err)
		}
	case OutcomeReject:
		if err == nil {
			t.Fatalf("%s[%d]: expected reject (%s), got nil", label, idx, v.Expect.Reason)
		}
		if v.Expect.Error == idTokenConfigurationError {
			want, ok := idTokenConfigurationErrors[v.Expect.Reason]
			if !ok {
				t.Fatalf("%s[%d]: unknown configuration reason %q", label, idx, v.Expect.Reason)
			}
			if !errors.Is(err, want) || errors.Is(err, idtoken.ErrIDTokenProfile) {
				t.Fatalf("%s[%d]: err = %v, want configuration error %v", label, idx, err, want)
			}
			return
		}
		if v.Expect.Error == idTokenMissingClaim {
			want := jwt.ClaimValidationError{Claim: v.Expect.Claim, Reason: "required claim is missing"}
			var cve *jwt.ClaimValidationError
			if v.Expect.Claim == "" || !errors.As(err, &cve) || *cve != want {
				t.Fatalf("%s[%d]: err = %#v, want %#v", label, idx, err, &want)
			}
			return
		}
		if !errors.Is(err, idtoken.ErrIDTokenProfile) {
			t.Fatalf("%s[%d]: error %v does not match ErrIDTokenProfile", label, idx, err)
		}
		var pe *idtoken.ProfileError
		if !errors.As(err, &pe) {
			t.Fatalf("%s[%d]: expected *idtoken.ProfileError, got %T (%v)", label, idx, err, err)
		}
		if pe.Reason != v.Expect.Reason {
			t.Fatalf("%s[%d]: reason = %q, want %q", label, idx, pe.Reason, v.Expect.Reason)
		}
		// The canonical error family is fixed for this capability.
		if v.Expect.Error != idtoken.CanonicalError {
			t.Fatalf("%s[%d]: vector carries unexpected canonical error family %q, want %q",
				label, idx, v.Expect.Error, idtoken.CanonicalError)
		}
	default:
		t.Fatalf("%s[%d]: unknown expected outcome %q", label, idx, v.Expect.Outcome)
	}
}

// idTokenOptionsFor maps the language-neutral vector input onto idtoken.Option
// values. The fixed POSIX-seconds clock is injected so the auth_time/max_age
// check is deterministic.
func idTokenOptionsFor(in IDTokenInput) []idtoken.Option {
	opts := []idtoken.Option{idtoken.WithNow(func() time.Time { return posixTime(in.Now) })}
	if in.ClientID != "" {
		opts = append(opts, idtoken.WithClientID(in.ClientID))
	}
	if in.TrustedAudiences != nil {
		opts = append(opts, idtoken.WithTrustedAudiences(in.TrustedAudiences...))
	}
	if in.ValidateAZP {
		opts = append(opts, idtoken.WithAZPValidation())
	}
	if in.AccessToken != nil {
		opts = append(opts, idtoken.WithAccessToken(*in.AccessToken))
	}
	if in.AccessTokenIssuedWithIDToken != nil {
		opts = append(opts, idtoken.WithAccessTokenIssuedWithIDToken(*in.AccessTokenIssuedWithIDToken))
	}
	if in.Code != nil {
		opts = append(opts, idtoken.WithCode(*in.Code))
	}
	if in.CodeIssuedWithIDToken != nil {
		opts = append(opts, idtoken.WithCodeIssuedWithIDToken(*in.CodeIssuedWithIDToken))
	}
	if in.MaxAge != nil {
		opts = append(opts, idtoken.WithMaxAge(time.Duration(*in.MaxAge)*time.Second))
	}
	if in.Leeway != nil {
		opts = append(opts, idtoken.WithClockSkew(secondsToDuration(*in.Leeway)))
	}
	return opts
}

// nonceOf maps the vector's nonce input onto the required idtoken.Nonce:
// nonce → SentNonce, refresh_nonce → RefreshNonce, neither → NoNonce.
func nonceOf(t *testing.T, label string, in IDTokenInput) idtoken.Nonce {
	t.Helper()
	if in.Nonce != nil && in.RefreshNonce != nil {
		t.Fatalf("%s: a vector sets nonce or refresh_nonce, not both", label)
	}
	if in.Nonce != nil {
		return idtoken.SentNonce(*in.Nonce)
	}
	if in.RefreshNonce != nil {
		return idtoken.RefreshNonce(*in.RefreshNonce)
	}
	return idtoken.NoNonce()
}

// headerAlgOf resolves the vector's header_alg, treating a JSON null (nil
// pointer) as a missing alg (empty string), which fails closed on a hash check.
func headerAlgOf(in IDTokenInput) string {
	if in.HeaderAlg == nil {
		return ""
	}
	return *in.HeaderAlg
}

// posixTime converts POSIX seconds (possibly fractional) into a UTC time.
func posixTime(sec float64) time.Time {
	return time.Unix(0, int64(sec*float64(time.Second))).UTC()
}

// secondsToDuration converts a fractional-seconds leeway into a time.Duration.
func secondsToDuration(sec float64) time.Duration {
	return time.Duration(sec * float64(time.Second))
}
