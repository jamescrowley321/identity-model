package contract

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/jamescrowley321/identity-model/go/pkg/jwks"
)

// specRoot is the repo's spec/ directory, relative to this package (the same
// way internal/spectest locates it).
var specRoot = filepath.Join("..", "..", "..", "spec")

func loadManifest(t *testing.T) []Capability {
	t.Helper()
	caps, err := LoadManifest(os.DirFS(filepath.Join(specRoot, "contract")))
	if err != nil {
		t.Fatalf("load manifest: %v", err)
	}
	return caps
}

func loadVectors(t *testing.T) *VectorFile {
	t.Helper()
	f, err := LoadVectors(os.DirFS(filepath.Join(specRoot, "vectors")), "configuration-errors.json")
	if err != nil {
		t.Fatalf("load vectors: %v", err)
	}
	return f
}

// recorder is a local HTTP server that counts every attempt to reach it: TCP
// connections, requests its handler serves, and requests sent through its
// client (whatever their host), so "no request was sent" covers an entry point
// that would send to an empty or wrong URL as well.
type recorder struct {
	srv       *httptest.Server
	conns     atomic.Int64
	served    atomic.Int64
	roundTrip atomic.Int64
	body      []byte
}

func newRecorder(t *testing.T) *recorder {
	t.Helper()
	r := &recorder{}
	r.srv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		r.served.Add(1)
		if r.body != nil {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(r.body)
			return
		}
		http.Error(w, `{"error":"invalid_request"}`, http.StatusBadRequest)
	}))
	r.srv.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			r.conns.Add(1)
		}
	}
	r.srv.Start()
	t.Cleanup(r.srv.Close)
	return r
}

func (r *recorder) url(p string) string { return r.srv.URL + p }

type countingTransport struct{ r *recorder }

func (c countingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	c.r.roundTrip.Add(1)
	return http.DefaultTransport.RoundTrip(req)
}

func (r *recorder) client() *http.Client {
	return &http.Client{Transport: countingTransport{r}, Timeout: 5 * time.Second}
}

func (r *recorder) attempts() int64 {
	return r.conns.Load() + r.served.Load() + r.roundTrip.Load()
}

func (r *recorder) reset() {
	r.conns.Store(0)
	r.served.Store(0)
	r.roundTrip.Store(0)
}

// beforeRequest is the request half of a configuration-error verdict: "" when
// err is non-nil and nothing reached the recorder, otherwise why the call was
// not refused before any request. It never passes a verdict on its own: the
// contract requires a typed configuration error, so every passing verdict
// comes from refusedAs or refusedIs.
func beforeRequest(r *recorder, err error) string {
	n := int64(0)
	if r != nil {
		n = r.attempts()
	}
	switch {
	case err == nil && n > 0:
		return fmt.Sprintf("accepted and sent %d request attempt(s)", n)
	case err == nil:
		return "accepted (no error)"
	case n > 0:
		return fmt.Sprintf("refused only after %d request attempt(s): %v", n, err)
	}
	return ""
}

// untyped is the verdict of a call whose refusal the library does not type:
// it never passes. A refusal before any request still fails, because an error
// the caller can only match by message is not a typed configuration error
// (spec/contract/README.md). The story that closes the gap gives the library a
// typed error and moves the probe to refusedAs/refusedIs.
func untyped(r *recorder, err error) string {
	if why := beforeRequest(r, err); why != "" {
		return why
	}
	return fmt.Sprintf("refused before any request, but with an untyped error %T (%v): no library error type to match", err, err)
}

// shared is the verdict of a call refused before any request with a library
// error type T that the same entry point also returns for response or
// transport failures (a catch-all such as *discovery.ParseError). It never
// passes: a caller can tell this refusal from a bad response only by message
// text, so T is not a typed configuration error (spec/contract/README.md). It
// still checks T, so a library change to the refusal's type is noticed. The
// story that gives the refusal its own type moves the probe to refusedAs.
func shared[T error](r *recorder, err error) string {
	if why := refusedAs[T](r, err); why != "" {
		return why
	}
	return fmt.Sprintf("refused before any request with %s, a type shared with response/transport failures: not a typed configuration error", reflect.TypeFor[T]())
}

// refusedAs is beforeRequest plus a typed-error check: the error must match T via
// errors.As.
func refusedAs[T error](r *recorder, err error) string {
	if why := beforeRequest(r, err); why != "" {
		return why
	}
	var target T
	if !errors.As(err, &target) {
		return fmt.Sprintf("refused with %T (%v), want %s", err, err, reflect.TypeFor[T]())
	}
	return ""
}

// refusedIs is beforeRequest plus a sentinel check via errors.Is.
func refusedIs(r *recorder, err, sentinel error) string {
	if why := beforeRequest(r, err); why != "" {
		return why
	}
	if !errors.Is(err, sentinel) {
		return fmt.Sprintf("refused with %v, want errors.Is %v", err, sentinel)
	}
	return ""
}

// collect turns labelled per-call verdicts into the failure list of a probe.
func collect(verdicts map[string]string) []string {
	var out []string
	for _, label := range sortedKeys(verdicts) {
		if why := verdicts[label]; why != "" {
			out = append(out, label+": "+why)
		}
	}
	return out
}

func ctx(t *testing.T) context.Context { return t.Context() }

// ---- ID Token fixtures ----

const (
	idIssuer   = "https://op.example.com"
	idClientID = "s6BhdRkqt3"
	idSubject  = "248289761001"
	idNonce    = "n-0S6_WzA2Mj"
)

var fixtureDir = filepath.Join(specRoot, "test-fixtures", "validation")

func readFixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(fixtureDir, name))
	if err != nil {
		t.Fatalf("read fixture %s: %v", name, err)
	}
	return b
}

// idClaims is a valid ID Token claim set; overrides replace claims and a nil
// override deletes one.
func idClaims(overrides map[string]any) map[string]any {
	now := time.Now()
	c := map[string]any{
		"iss":   idIssuer,
		"sub":   idSubject,
		"aud":   idClientID,
		"iat":   now.Add(-time.Minute).Unix(),
		"exp":   now.Add(time.Hour).Unix(),
		"nonce": idNonce,
	}
	for k, v := range overrides {
		if v == nil {
			delete(c, k)
			continue
		}
		c[k] = v
	}
	return c
}

// signToken mints an RS256 JWS over claims with the shared fixture key.
func signToken(t *testing.T, claims map[string]any) string {
	t.Helper()
	var key jose.JSONWebKey
	if err := key.UnmarshalJSON(readFixture(t, "signing-key.jwk.json")); err != nil {
		t.Fatalf("parse signing key: %v", err)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: &key}, (&jose.SignerOptions{}).WithType("JWT"))
	if err != nil {
		t.Fatalf("signer: %v", err)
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

// keySetRecorder serves the fixture JWKS from a recorder, fetches it through
// the real jwks client, then zeroes the counters so the call under test starts
// from no requests (a JWKS refresh would show up as one).
func keySetRecorder(t *testing.T) (*jwks.JSONWebKeySet, *recorder) {
	t.Helper()
	rec := newRecorder(t)
	rec.body = readFixture(t, "jwks.json")
	set, err := jwks.FetchKeySet(ctx(t), rec.url("/jwks"), jwks.WithInsecureAllowHTTP(), jwks.WithHTTPClient(rec.client()))
	if err != nil {
		t.Fatalf("fetch fixture key set: %v", err)
	}
	rec.reset()
	return set, rec
}
