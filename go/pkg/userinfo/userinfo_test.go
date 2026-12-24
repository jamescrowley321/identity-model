package userinfo

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// fixtureSub is the "sub" claim in spec/test-fixtures/userinfo/standard-claims.json.
const fixtureSub = "248289761001"

// fixture reads a shared spec fixture from spec/test-fixtures/userinfo.
func fixture(t *testing.T, name string) []byte {
	t.Helper()
	// test file lives at go/pkg/userinfo; fixtures at <repo>/spec/test-fixtures.
	path := filepath.Join("..", "..", "..", "spec", "test-fixtures", "userinfo", name)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read fixture %s: %v", name, err)
	}
	return data
}

// claimsServer serves the standard-claims fixture and records the request's
// Authorization header so tests can assert the Bearer credential was sent.
func claimsServer(t *testing.T) (*httptest.Server, *string) {
	t.Helper()
	var gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(fixture(t, "standard-claims.json"))
	}))
	t.Cleanup(srv.Close)
	return srv, &gotAuth
}

// UI-001: Fetch sends Authorization: Bearer and decodes the typed §5.1 claims.
func TestFetch_StandardClaims(t *testing.T) {
	srv, gotAuth := claimsServer(t)

	resp, err := Fetch(context.Background(), srv.URL, "tok-abc", fixtureSub, WithInsecureAllowHTTP())
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if *gotAuth != "Bearer tok-abc" {
		t.Errorf("Authorization header = %q, want %q", *gotAuth, "Bearer tok-abc")
	}
	if resp.Sub != fixtureSub {
		t.Errorf("Sub = %q, want %q", resp.Sub, fixtureSub)
	}
	if resp.Email != "janedoe@example.com" {
		t.Errorf("Email = %q", resp.Email)
	}
	if resp.Name != "Jane Doe" || resp.GivenName != "Jane" || resp.FamilyName != "Doe" {
		t.Errorf("name fields wrong: %+v", resp)
	}
	if resp.EmailVerified == nil || !*resp.EmailVerified {
		t.Errorf("EmailVerified = %v, want true", resp.EmailVerified)
	}
	if resp.PhoneNumberVerified == nil || *resp.PhoneNumberVerified {
		t.Errorf("PhoneNumberVerified = %v, want false", resp.PhoneNumberVerified)
	}
	if resp.Address == nil || resp.Address.PostalCode != "90210" || resp.Address.Country != "USA" {
		t.Errorf("Address wrong: %+v", resp.Address)
	}
	if resp.UpdatedAt != 1700000000 {
		t.Errorf("UpdatedAt = %d", resp.UpdatedAt)
	}
}

// UI-002 (regression): a provider that serializes updated_at with a fractional
// or exponent part must not sink the whole decode and drop every claim — the
// value is truncated to whole seconds. Out-of-range values are rejected.
func TestFetch_UpdatedAt_FractionalAndExponent(t *testing.T) {
	serve := func(body string) (*UserInfoResponse, error) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(body))
		}))
		defer srv.Close()
		return Fetch(context.Background(), srv.URL, "tok", "abc", WithInsecureAllowHTTP())
	}

	for _, tc := range []struct {
		name string
		raw  string
		want int64
	}{
		{"exponent", `1.7e9`, 1700000000},
		{"fractional", `1700000000.9`, 1700000000},
		{"integer", `1700000000`, 1700000000},
		{"numeric_string", `"1700000000"`, 1700000000},
		{"null", `null`, 0},
		{"empty_string", `""`, 0},
		{"negative", `-100`, -100},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp, err := serve(`{"sub":"abc","updated_at":` + tc.raw + `}`)
			if err != nil {
				t.Fatalf("Fetch: %v", err)
			}
			if resp.Sub != "abc" {
				t.Errorf("Sub dropped: %q", resp.Sub)
			}
			if resp.UpdatedAt != tc.want {
				t.Errorf("UpdatedAt = %d, want %d", resp.UpdatedAt, tc.want)
			}
		})
	}

	// Out-of-range values must be rejected rather than silently wrapping: an
	// exponent that overflows to +Inf, and a finite integer just past MaxInt64.
	for _, bad := range []string{`1e400`, `9223372036854775808`} {
		if _, err := serve(`{"sub":"abc","updated_at":` + bad + `}`); err == nil {
			t.Errorf("updated_at %s: expected out-of-range error, got nil", bad)
		}
	}
}

// UI-002: the call passes when the response sub equals expectedSub.
func TestFetch_SubjectMatch(t *testing.T) {
	srv, _ := claimsServer(t)

	resp, err := Fetch(context.Background(), srv.URL, "tok", fixtureSub, WithInsecureAllowHTTP())
	if err != nil {
		t.Fatalf("Fetch with matching sub: %v", err)
	}
	if resp.Sub != fixtureSub {
		t.Errorf("Sub = %q", resp.Sub)
	}
}

// UI-003: a different response sub is a SubjectError of kind SubjectMismatch.
func TestFetch_SubjectMismatch(t *testing.T) {
	srv, _ := claimsServer(t)

	_, err := Fetch(context.Background(), srv.URL, "tok", "someone-else", WithInsecureAllowHTTP())
	var se *SubjectError
	if !errors.As(err, &se) {
		t.Fatalf("error = %T (%v), want *SubjectError", err, err)
	}
	want := SubjectError{Kind: SubjectMismatch, Expected: "someone-else", Actual: fixtureSub}
	if !reflect.DeepEqual(*se, want) {
		t.Errorf("SubjectError = %+v, want %+v", *se, want)
	}
	assertSubjectSentinels(t, err, ErrSubjectMismatch)
}

// UI-003: the §5.3.2 comparison uses the exact "sub" key. encoding/json
// matches struct fields case-insensitively (last key wins), so a "Sub" or
// "SUB" key carrying the expected subject must not mask a different "sub".
func TestFetch_SubjectMismatch_CaseVariantKey(t *testing.T) {
	for name, body := range map[string]string{
		"Sub_after":  `{"sub":"attacker","Sub":"` + fixtureSub + `"}`,
		"SUB_after":  `{"sub":"attacker","SUB":"` + fixtureSub + `"}`,
		"Sub_before": `{"Sub":"` + fixtureSub + `","sub":"attacker"}`,
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(body))
			}))
			defer srv.Close()

			_, err := Fetch(context.Background(), srv.URL, "tok", fixtureSub, WithInsecureAllowHTTP())
			var se *SubjectError
			if !errors.As(err, &se) {
				t.Fatalf("error = %T (%v), want *SubjectError", err, err)
			}
			want := SubjectError{Kind: SubjectMismatch, Expected: fixtureSub, Actual: "attacker"}
			if !reflect.DeepEqual(*se, want) {
				t.Errorf("SubjectError = %+v, want %+v", *se, want)
			}
			assertSubjectSentinels(t, err, ErrSubjectMismatch)
		})
	}
}

// The typed Sub field is the exact "sub" claim: a case-variant key, whatever
// its value, neither replaces it nor fails the decode.
func TestFetch_SubIgnoresCaseVariantKey(t *testing.T) {
	for name, body := range map[string]string{
		"string_variant": `{"sub":"` + fixtureSub + `","Sub":"attacker"}`,
		"number_variant": `{"sub":"` + fixtureSub + `","SUB":123}`,
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(body))
			}))
			defer srv.Close()

			resp, err := Fetch(context.Background(), srv.URL, "tok", fixtureSub, WithInsecureAllowHTTP())
			if err != nil {
				t.Fatalf("Fetch: %v", err)
			}
			if resp.Sub != fixtureSub || resp.Claims()["sub"] != fixtureSub {
				t.Errorf("Sub = %q, Claims()[sub] = %v, want %q", resp.Sub, resp.Claims()["sub"], fixtureSub)
			}
		})
	}
}

// assertSubjectSentinels checks err matches ErrSubject and exactly the one
// per-kind sentinel want, and none of the generic request/response sentinels.
func assertSubjectSentinels(t *testing.T, err, want error) {
	t.Helper()
	got := map[string]bool{}
	for name, sentinel := range map[string]error{
		"ErrSubject":             ErrSubject,
		"ErrSubjectMissing":      ErrSubjectMissing,
		"ErrSubjectMismatch":     ErrSubjectMismatch,
		"ErrSubjectUnverifiable": ErrSubjectUnverifiable,
		"ErrRequest":             ErrRequest,
		"ErrUserInfoResponse":    ErrUserInfoResponse,
	} {
		got[name] = errors.Is(err, sentinel)
	}
	expect := map[string]bool{
		"ErrSubject":             true,
		"ErrSubjectMissing":      want == ErrSubjectMissing,
		"ErrSubjectMismatch":     want == ErrSubjectMismatch,
		"ErrSubjectUnverifiable": want == ErrSubjectUnverifiable,
		"ErrRequest":             false,
		"ErrUserInfoResponse":    false,
	}
	if !reflect.DeepEqual(got, expect) {
		t.Errorf("errors.Is matches = %v, want %v", got, expect)
	}
}

// UI-004: a 401 yields a UserInfoError carrying the status and WWW-Authenticate
// challenge (RFC 6750 §3).
func TestFetch_Unauthorized_CapturesChallenge(t *testing.T) {
	const challenge = `Bearer realm="example", error="invalid_token", error_description="token expired"`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("WWW-Authenticate", challenge)
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()

	_, err := Fetch(context.Background(), srv.URL, "expired", fixtureSub, WithInsecureAllowHTTP())
	var ue *UserInfoError
	if !errors.As(err, &ue) {
		t.Fatalf("error = %T (%v), want *UserInfoError", err, err)
	}
	if ue.StatusCode != http.StatusUnauthorized {
		t.Errorf("StatusCode = %d, want 401", ue.StatusCode)
	}
	if ue.WWWAuthenticate != challenge {
		t.Errorf("WWWAuthenticate = %q, want %q", ue.WWWAuthenticate, challenge)
	}
	if !errors.Is(err, ErrUserInfoResponse) {
		t.Errorf("errors.Is(err, ErrUserInfoResponse) = false")
	}
}

// UI-005: a 403 yields a UserInfoError carrying the status.
func TestFetch_Forbidden(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	}))
	defer srv.Close()

	_, err := Fetch(context.Background(), srv.URL, "tok", fixtureSub, WithInsecureAllowHTTP())
	var ue *UserInfoError
	if !errors.As(err, &ue) {
		t.Fatalf("error = %T (%v), want *UserInfoError", err, err)
	}
	if ue.StatusCode != http.StatusForbidden {
		t.Errorf("StatusCode = %d, want 403", ue.StatusCode)
	}
}

// UI-006: a 5xx response surfaces as a UserInfoError carrying the status.
func TestFetch_ServerError_NonJSON(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("upstream is down"))
	}))
	defer srv.Close()

	_, err := Fetch(context.Background(), srv.URL, "tok", fixtureSub, WithInsecureAllowHTTP())
	var ue *UserInfoError
	if !errors.As(err, &ue) {
		t.Fatalf("error = %T (%v), want *UserInfoError", err, err)
	}
	if ue.StatusCode != http.StatusInternalServerError {
		t.Errorf("StatusCode = %d, want 500", ue.StatusCode)
	}
}

// UI-006 (decode half): a 2xx body that is not valid JSON yields a RequestError.
func TestFetch_DecodeError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte("not json"))
	}))
	defer srv.Close()

	_, err := Fetch(context.Background(), srv.URL, "tok", fixtureSub, WithInsecureAllowHTTP())
	var re *RequestError
	if !errors.As(err, &re) {
		t.Fatalf("error = %T (%v), want *RequestError", err, err)
	}
	if re.StatusCode != http.StatusOK {
		t.Errorf("StatusCode = %d, want 200", re.StatusCode)
	}
	if !errors.Is(err, ErrRequest) {
		t.Errorf("errors.Is(err, ErrRequest) = false")
	}
}

// UI-007: non-standard claims remain reachable via Claims(); standard claims
// stay typed.
func TestFetch_CustomClaimsPreserved(t *testing.T) {
	srv, _ := claimsServer(t)

	resp, err := Fetch(context.Background(), srv.URL, "tok", fixtureSub, WithInsecureAllowHTTP())
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	claims := resp.Claims()
	if got := claims["department"]; got != "Engineering" {
		t.Errorf("Claims()[\"department\"] = %v, want Engineering", got)
	}
	// Standard claims are present in the raw map too and not lost from typed fields.
	if claims["sub"] != fixtureSub {
		t.Errorf("Claims()[\"sub\"] = %v", claims["sub"])
	}
	if resp.PreferredUsername != "j.doe" {
		t.Errorf("PreferredUsername = %q", resp.PreferredUsername)
	}
}

// spec/capabilities.md (UserInfo): WithHTTPClient routes the request through the supplied client and
// WithTimeout bounds a slow endpoint.
func TestFetch_FunctionalOptions(t *testing.T) {
	srv, _ := claimsServer(t)

	marker := &markerTransport{base: http.DefaultTransport}
	client := &http.Client{Transport: marker}
	if _, err := Fetch(context.Background(), srv.URL, "tok", fixtureSub,
		WithInsecureAllowHTTP(), WithHTTPClient(client)); err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if !marker.used {
		t.Error("WithHTTPClient transport was not used")
	}

	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(200 * time.Millisecond)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(fixture(t, "standard-claims.json"))
	}))
	defer slow.Close()

	start := time.Now()
	_, err := Fetch(context.Background(), slow.URL, "tok", fixtureSub,
		WithInsecureAllowHTTP(), WithTimeout(20*time.Millisecond))
	if err == nil {
		t.Fatal("expected timeout error, got nil")
	}
	if elapsed := time.Since(start); elapsed > 150*time.Millisecond {
		t.Errorf("timeout not enforced; took %v", elapsed)
	}
}

// https-gate: an http endpoint without WithInsecureAllowHTTP is rejected before
// any request is made.
func TestFetch_RequiresHTTPS(t *testing.T) {
	_, err := Fetch(context.Background(), "http://userinfo.example.com", "tok", fixtureSub)
	var re *RequestError
	if !errors.As(err, &re) {
		t.Fatalf("error = %T (%v), want *RequestError", err, err)
	}
	if !errors.Is(err, ErrRequest) {
		t.Errorf("errors.Is(err, ErrRequest) = false")
	}
}

// An empty access token is refused with ErrAccessTokenRequired before any
// request: a Bearer token has at least one character (RFC 6750 §2.1).
func TestFetch_RequiresAccessToken(t *testing.T) {
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(fixture(t, "standard-claims.json"))
	}))
	defer srv.Close()

	_, err := Fetch(context.Background(), srv.URL, "", fixtureSub, WithInsecureAllowHTTP())
	if !errors.Is(err, ErrAccessTokenRequired) {
		t.Fatalf("error = %v, want ErrAccessTokenRequired", err)
	}
	if errors.Is(err, ErrRequest) || errors.Is(err, ErrSubject) || errors.Is(err, ErrExpectedSubRequired) {
		t.Errorf("error %v also matches another sentinel", err)
	}
	if n := requests.Load(); n != 0 {
		t.Errorf("server saw %d request(s), want 0", n)
	}
}

// CFG-016: an empty expectedSub is refused with ErrExpectedSubRequired before
// any request; OIDC Core 1.0 §5.3.2 requires the sub comparison.
func TestFetch_RequiresExpectedSub(t *testing.T) {
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(fixture(t, "standard-claims.json"))
	}))
	defer srv.Close()

	_, err := Fetch(context.Background(), srv.URL, "tok", "", WithInsecureAllowHTTP())
	if !errors.Is(err, ErrExpectedSubRequired) {
		t.Fatalf("error = %v, want ErrExpectedSubRequired", err)
	}
	if errors.Is(err, ErrRequest) || errors.Is(err, ErrSubject) {
		t.Errorf("error %v also matches a response-time sentinel", err)
	}
	if n := requests.Load(); n != 0 {
		t.Errorf("server saw %d request(s), want 0", n)
	}
}

// A 2xx response without a non-empty string sub is a SubjectError of kind
// SubjectMissing, so a subject substitution cannot slip through as an
// empty-but-valid response.
func TestFetch_MissingSub(t *testing.T) {
	for name, body := range map[string]string{
		"absent": `{"name":"No Sub"}`,
		"empty":  `{"sub":"","name":"No Sub"}`,
		"null":   `{"sub":null,"name":"No Sub"}`,
		// The expected subject's digits as a number: a client that coerced
		// it to a string would wrongly match.
		"number": `{"sub":248289761001,"name":"No Sub"}`,
		"bool":   `{"sub":true,"name":"No Sub"}`,
		"array":  `{"sub":["248289761001"],"name":"No Sub"}`,
		"object": `{"sub":{"id":"248289761001"},"name":"No Sub"}`,
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(body))
			}))
			defer srv.Close()

			_, err := Fetch(context.Background(), srv.URL, "tok", fixtureSub, WithInsecureAllowHTTP())
			var se *SubjectError
			if !errors.As(err, &se) {
				t.Fatalf("error = %T (%v), want *SubjectError", err, err)
			}
			want := SubjectError{Kind: SubjectMissing, Expected: fixtureSub}
			if !reflect.DeepEqual(*se, want) {
				t.Errorf("SubjectError = %+v, want %+v", *se, want)
			}
			assertSubjectSentinels(t, err, ErrSubjectMissing)
		})
	}
}

// UI-009: a signed (application/jwt) UserInfo response is a SubjectError of
// kind SubjectUnverifiable carrying the JWT as received; neither Error() nor
// any fmt verb prints it (§5.3.2: its sub cannot be compared until verified).
func TestFetch_SignedResponseUnverifiable(t *testing.T) {
	const jwtBody = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIyNDgyODk3NjEwMDEifQ.c2ln"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/jwt; charset=utf-8")
		_, _ = w.Write([]byte(jwtBody))
	}))
	defer srv.Close()

	_, err := Fetch(context.Background(), srv.URL, "tok", fixtureSub, WithInsecureAllowHTTP())
	var se *SubjectError
	if !errors.As(err, &se) {
		t.Fatalf("error = %T (%v), want *SubjectError", err, err)
	}
	want := SubjectError{Kind: SubjectUnverifiable, Expected: fixtureSub, UnverifiedJWT: jwtBody}
	if !reflect.DeepEqual(*se, want) {
		t.Errorf("SubjectError = %+v, want %+v", *se, want)
	}
	assertSubjectSentinels(t, err, ErrSubjectUnverifiable)
	// Neither the error nor a value copy of the struct prints the JWT.
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q"} {
		if out := fmt.Sprintf(verb, err); strings.Contains(out, jwtBody) {
			t.Errorf("fmt %s of the error printed the JWT: %s", verb, out)
		}
		if out := fmt.Sprintf(verb, *se); strings.Contains(out, jwtBody) {
			t.Errorf("fmt %s of a SubjectError value printed the JWT: %s", verb, out)
		}
	}
}

// The kind names are stable, so logs and callers can rely on them.
func TestSubjectErrorKind_String(t *testing.T) {
	got := map[SubjectErrorKind]string{}
	for _, k := range []SubjectErrorKind{SubjectMissing, SubjectMismatch, SubjectUnverifiable, SubjectErrorKind(0)} {
		got[k] = k.String()
	}
	want := map[SubjectErrorKind]string{
		SubjectMissing:      "missing",
		SubjectMismatch:     "mismatch",
		SubjectUnverifiable: "unverifiable",
		SubjectErrorKind(0): "unknown",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("kind names = %v, want %v", got, want)
	}
}

// Every fmt verb has a pinned output: %#v is GoString (JWT redacted), %q is
// the quoted Error, and every other verb is Error, for the error and a value
// copy alike.
func TestSubjectError_FormatVerbs(t *testing.T) {
	se := SubjectError{Kind: SubjectUnverifiable, Expected: fixtureSub, UnverifiedJWT: "a.b.c"}
	msg := se.Error()
	goStr := `userinfo.SubjectError{Kind:unverifiable, Expected:"` + fixtureSub + `", Actual:"", UnverifiedJWT:"<redacted>"}`
	want := map[string]string{
		"%v":  msg,
		"%+v": msg,
		"%s":  msg,
		"%#v": goStr,
		"%q":  strconv.Quote(msg),
	}
	for verb, w := range want {
		if got := fmt.Sprintf(verb, se); got != w {
			t.Errorf("fmt %s of a SubjectError value = %q, want %q", verb, got, w)
		}
		if got := fmt.Sprintf(verb, &se); got != w {
			t.Errorf("fmt %s of a *SubjectError = %q, want %q", verb, got, w)
		}
	}
}

// The kinds have stable values and the zero value is no kind: it matches only
// ErrSubject, never a kind sentinel, and its message is the generic one.
func TestSubjectErrorKind_ValuesAndZero(t *testing.T) {
	got := map[SubjectErrorKind]int{
		SubjectMissing:      int(SubjectMissing),
		SubjectMismatch:     int(SubjectMismatch),
		SubjectUnverifiable: int(SubjectUnverifiable),
	}
	want := map[SubjectErrorKind]int{SubjectMissing: 1, SubjectMismatch: 2, SubjectUnverifiable: 3}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("kind values = %v, want %v", got, want)
	}
	var zero SubjectError
	gotIs := map[error]bool{}
	for _, target := range []error{ErrSubject, ErrSubjectMissing, ErrSubjectMismatch, ErrSubjectUnverifiable} {
		gotIs[target] = errors.Is(zero, target)
	}
	wantIs := map[error]bool{ErrSubject: true, ErrSubjectMissing: false, ErrSubjectMismatch: false, ErrSubjectUnverifiable: false}
	if !reflect.DeepEqual(gotIs, wantIs) {
		t.Errorf("errors.Is of a zero-kind SubjectError = %v, want %v", gotIs, wantIs)
	}
	if got, w := zero.Error(), "userinfo: subject check failed"; got != w {
		t.Errorf("zero-kind Error() = %q, want %q", got, w)
	}
}

// markerTransport records whether it round-tripped a request.
type markerTransport struct {
	base http.RoundTripper
	used bool
}

func (m *markerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	m.used = true
	return m.base.RoundTrip(r)
}
