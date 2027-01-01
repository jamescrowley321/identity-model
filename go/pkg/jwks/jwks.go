package jwks

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// maxBodyBytes caps the JWKS response read into memory. A key set is a small
// JSON object; this guards against a malicious or misconfigured provider
// streaming an unbounded body (memory-exhaustion DoS).
const maxBodyBytes = 1 << 20 // 1 MiB

// defaultRequestTimeout bounds a fetch when neither [WithTimeout] nor the
// caller's context supplies a deadline, so a hung server cannot block forever.
const defaultRequestTimeout = 30 * time.Second

// JSONWebKey is a single JSON Web Key (RFC 7517 §4). The common signing-key
// parameters are modelled as fields; key-type-specific material is exposed as
// strings (base64url-encoded per RFC 7518) for a later verifier to decode into
// a crypto.PublicKey. Parameters not modelled here are preserved in Extra.
type JSONWebKey struct {
	Kty string `json:"kty"`           // key type (RFC 7517 §4.1, required)
	Kid string `json:"kid,omitempty"` // key ID (RFC 7517 §4.5)
	Use string `json:"use,omitempty"` // public key use, e.g. "sig" (§4.2)
	Alg string `json:"alg,omitempty"` // algorithm, e.g. "RS256" (§4.4)

	// RSA parameters (RFC 7518 §6.3.1).
	N string `json:"n,omitempty"` // modulus
	E string `json:"e,omitempty"` // exponent

	// EC parameters (RFC 7518 §6.2.1).
	Crv string `json:"crv,omitempty"` // curve
	X   string `json:"x,omitempty"`   // x coordinate
	Y   string `json:"y,omitempty"`   // y coordinate

	// Extra holds any key parameters not modelled above (e.g. x5c, x5t).
	Extra map[string]json.RawMessage `json:"-"`
}

// modelledKeyFields is the set of JSON names decoded into named [JSONWebKey]
// fields. They are excluded from Extra so Extra holds only unmodelled
// parameters, honouring its documented contract.
var modelledKeyFields = map[string]struct{}{
	"kty": {}, "kid": {}, "use": {}, "alg": {},
	"n": {}, "e": {},
	"crv": {}, "x": {}, "y": {},
}

// validate enforces the required parameters for a key (JWKS-002, RFC 7517 §4).
// Per §4, kty is the only universally required member; kid/use/alg are optional
// and omitted by some providers, so they are not hard-required here (see the
// package decision record). Key-type-specific material is required so a later
// verifier can construct a public key: RSA needs n and e, EC needs crv/x/y.
func (k *JSONWebKey) validate() error {
	if k.Kty == "" {
		return &InvalidKeyError{Kid: k.Kid, Reason: "missing required parameter \"kty\""}
	}
	switch k.Kty {
	case "RSA":
		if k.N == "" || k.E == "" {
			return &InvalidKeyError{Kid: k.Kid, Reason: "RSA key missing modulus \"n\" or exponent \"e\""}
		}
	case "EC":
		if k.Crv == "" || k.X == "" || k.Y == "" {
			return &InvalidKeyError{Kid: k.Kid, Reason: "EC key missing curve \"crv\", \"x\" or \"y\""}
		}
	}
	// Other key types (e.g. oct, OKP) are accepted without parameter checks;
	// their material is not modelled and is preserved in Extra.
	return nil
}

// JSONWebKeySet is a parsed JWK Set (RFC 7517 §5) plus the state needed to
// refresh it. Keys holds the keys in document order. The handle remembers the
// source URI and configuration so [JSONWebKeySet.ForceRefresh] and
// [JSONWebKeySet.ResolveKeyWithRefresh] can re-fetch on demand.
type JSONWebKeySet struct {
	Keys []JSONWebKey

	mu    sync.RWMutex
	uri   string
	cfg   *config
	cache *cache

	// bindings holds the algorithm each key with no alg is bound to; it is
	// shared with the cache entry the keys came from (see BindAlgorithm).
	bindings *algBindings
}

// FetchKeySet fetches, parses and caches the JWK Set at jwksURI (typically the
// jwks_uri from discovery). It returns a [JSONWebKeySet] of the usable keys
// (JWKS-001, RFC 7517 §5); a key that fails validation is skipped (JWKS-008).
//
// Results are cached with a configurable TTL (default 24h, see [WithCacheTTL]);
// a cache hit within the TTL makes no HTTP request (JWKS-005), and concurrent
// calls for the same URI are deduplicated to a single in-flight request
// (singleflight).
func FetchKeySet(ctx context.Context, jwksURI string, opts ...Option) (*JSONWebKeySet, error) {
	cfg := newConfig(opts...)
	keys, bindings, err := globalCache.fetch(ctx, jwksURI, cfg)
	if err != nil {
		return nil, err
	}
	return &JSONWebKeySet{Keys: keys, uri: jwksURI, cfg: cfg, cache: globalCache, bindings: bindings}, nil
}

// ClearCache drops every cached JWK Set and refresh-cooldown record from the
// package-level cache used by [FetchKeySet], forcing the next fetch for any URI
// to re-request it. It is intended for tests and long-lived processes that need
// to discard keys deterministically (e.g. a provider key rotation between
// unrelated operations); normal callers rely on the TTL and
// [JSONWebKeySet.ForceRefresh].
func ClearCache() { globalCache.clear() }

// ResolveKey returns the key whose kid matches and reports whether one was
// found, scanning the in-memory set only (JWKS-003, RFC 7517 §4.5). It makes no
// network request; use [JSONWebKeySet.ResolveKeyWithRefresh] to re-fetch on a
// miss. It returns a key whatever its use; to pick a key that verifies a
// signature, use [JSONWebKeySet.ResolveSigningKey].
func (s *JSONWebKeySet) ResolveKey(kid string) (*JSONWebKey, bool) {
	return s.lookup(kid)
}

// lookup returns a copy of the first key whose kid matches, scanning the
// in-memory set only.
func (s *JSONWebKeySet) lookup(kid string) (*JSONWebKey, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for i := range s.Keys {
		if s.Keys[i].Kid == kid {
			k := cloneKey(s.Keys[i])
			return &k, true
		}
	}
	return nil, false
}

// lookupSigning returns a copy of the signing key whose kid matches, scanning
// the in-memory set only. When several share the kid (RFC 7517 §4.5) it is the
// first that fits alg (see [keyFitsAlg]), else the first of them, so a key
// that cannot verify the token still reaches the alg check in
// [JSONWebKeySet.ResolveSigningKey] (JWKS-012).
func (s *JSONWebKeySet) lookupSigning(kid, alg string) (*JSONWebKey, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var first *JSONWebKey
	for i := range s.Keys {
		k := &s.Keys[i]
		if k.Kid != kid || !isSigningKey(k) {
			continue
		}
		if keyFitsAlg(k, alg) {
			c := cloneKey(*k)
			return &c, true
		}
		if first == nil {
			first = k
		}
	}
	if first == nil {
		return nil, false
	}
	c := cloneKey(*first)
	return &c, true
}

// keyFitsAlg reports whether k can verify a token signed with alg: its kty is
// the one alg needs (RFC 7518 §3.1), it declares no alg or alg (RFC 7517
// §4.4), and for an ECDSA alg or a fully specified EdDSA alg its crv is the
// curve alg is defined on (RFC 7518 §3.4, RFC 8812 §3.2, RFC 9864). No key
// fits an empty alg.
func keyFitsAlg(k *JSONWebKey, alg string) bool {
	if alg == "" {
		return false
	}
	if kty, ok := algKty[alg]; ok && k.Kty != kty {
		return false
	}
	if k.Alg != "" && k.Alg != alg {
		return false
	}
	if crv, ok := algCrv[alg]; ok && k.Crv != crv {
		return false
	}
	return true
}

// isSigningKey reports whether k may verify a signature: its use is "sig" or
// absent (RFC 7517 §4.2). A use "enc" key is for encryption only.
func isSigningKey(k *JSONWebKey) bool { return k.Use == "" || k.Use == "sig" }

// ResolveKeyWithRefresh resolves kid, and on a miss performs one forced refresh
// and retries before returning a [KeyNotFoundError] (JWKS-004). This handles
// key rotation: a token signed with a freshly published key whose kid is not
// yet cached triggers a re-fetch.
//
// The automatic refresh is rate-limited per jwks_uri by the refresh cooldown
// (see [WithRefreshCooldown]): because kid is taken from an untrusted token
// header, an attacker presenting tokens with random kid values would otherwise
// drive an unbounded number of outbound JWKS fetches. Within the cooldown a miss
// returns [KeyNotFoundError] without re-fetching.
//
// Like [JSONWebKeySet.ResolveKey] it returns a key whatever its use; to pick a
// key that verifies a signature, use [JSONWebKeySet.ResolveSigningKey].
func (s *JSONWebKeySet) ResolveKeyWithRefresh(ctx context.Context, kid string) (*JSONWebKey, error) {
	return s.resolveWithRefresh(ctx, kid, func() (*JSONWebKey, bool) { return s.lookup(kid) })
}

// resolveWithRefresh resolves kid with find, with the throttled forced refresh
// on a miss described on [JSONWebKeySet.ResolveKeyWithRefresh].
func (s *JSONWebKeySet) resolveWithRefresh(ctx context.Context, kid string, find func() (*JSONWebKey, bool)) (*JSONWebKey, error) {
	if k, ok := find(); ok {
		return k, nil
	}
	if s.cache.refreshThrottled(s.uri, s.cfg.refreshCooldown) {
		return nil, &KeyNotFoundError{Kid: kid}
	}
	if err := s.ForceRefresh(ctx); err != nil {
		return nil, err
	}
	if k, ok := find(); ok {
		return k, nil
	}
	return nil, &KeyNotFoundError{Kid: kid}
}

// ResolveSigningKey resolves the key that verifies a token whose JOSE header
// carries kid and alg.
//
// Only signing keys are candidates: keys whose use is "sig" or absent
// (RFC 7517 §4.2). A use "enc" key is never returned (JWKS-011).
//
// With a kid it is [JSONWebKeySet.ResolveKeyWithRefresh] over the signing keys:
// a kid that names no signing key, including one that names only an enc key,
// is a miss that gets the throttled forced refresh, then a [KeyNotFoundError].
// When several signing keys share the kid (RFC 7517 §4.5) it is the first whose
// kty is the one alg needs, whose alg is absent or equals alg, and, for an
// ECDSA alg or a fully specified EdDSA alg (Ed25519, Ed448), whose crv is the
// curve alg is defined on; when none fits, the first of them (JWKS-012). The
// same choice is made in the set a forced refresh fetches.
// With no kid (an OP may omit it when its set holds a single key, OIDC Core 1.0
// §10.1) it scans the in-memory signing keys only, with no forced refresh:
// while more than one remains, they are narrowed to keys whose alg is absent or
// equals alg (§4.4) and to keys whose kty matches alg, each step applied only
// when it leaves a key. The one remaining key is returned; more than one is an
// [AmbiguousKeyError] (JWKS-009), and none is a [KeyNotFoundError] with an
// empty Kid. Callers must reject alg "none" before calling it.
//
// Either way, a key that declares an alg other than a non-empty alg is not
// returned: that is a [KeyAlgorithmMismatchError] (JWKS-010, RFC 7517 §4.4).
func (s *JSONWebKeySet) ResolveSigningKey(ctx context.Context, kid, alg string) (*JSONWebKey, error) {
	var key *JSONWebKey
	var err error
	if kid != "" {
		key, err = s.resolveWithRefresh(ctx, kid, func() (*JSONWebKey, bool) { return s.lookupSigning(kid, alg) })
	} else {
		key, err = s.resolveKidless(alg)
	}
	if err != nil {
		return nil, err
	}
	if alg != "" && key.Alg != "" && key.Alg != alg {
		return nil, &KeyAlgorithmMismatchError{Kid: key.Kid, KeyAlg: key.Alg, Alg: alg}
	}
	return key, nil
}

// resolveKidless selects the key for a token with no kid from the in-memory
// set, as described on [JSONWebKeySet.ResolveSigningKey].
func (s *JSONWebKeySet) resolveKidless(alg string) (*JSONWebKey, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	candidates := kidlessCandidates(s.Keys, alg)
	switch len(candidates) {
	case 0:
		return nil, &KeyNotFoundError{}
	case 1:
		k := cloneKey(*candidates[0])
		return &k, nil
	}
	kids := make([]string, 0, len(candidates))
	for _, k := range candidates {
		if k.Kid != "" {
			kids = append(kids, k.Kid)
		}
	}
	return nil, &AmbiguousKeyError{Alg: alg, Kids: kids, Count: len(candidates)}
}

// algKty maps a JWS alg to the JWK kty that can verify it (RFC 7518 §3.1).
var algKty = map[string]string{
	"RS256": "RSA", "RS384": "RSA", "RS512": "RSA",
	"PS256": "RSA", "PS384": "RSA", "PS512": "RSA",
	"ES256": "EC", "ES384": "EC", "ES512": "EC", "ES256K": "EC",
	"EdDSA": "OKP", "Ed25519": "OKP", "Ed448": "OKP",
	"HS256": "oct", "HS384": "oct", "HS512": "oct",
}

// algCrv maps an ECDSA or fully specified EdDSA alg to the curve it is defined
// on (RFC 7518 §3.4, RFC 8812 §3.2, RFC 9864). Plain EdDSA names no curve.
var algCrv = map[string]string{
	"ES256": "P-256", "ES384": "P-384", "ES512": "P-521", "ES256K": "secp256k1",
	"Ed25519": "Ed25519", "Ed448": "Ed448",
}

// kidlessCandidates narrows keys to the signing keys that could verify a token
// with no kid, in the order and with the fallbacks described on
// [JSONWebKeySet.ResolveSigningKey].
func kidlessCandidates(keys []JSONWebKey, alg string) []*JSONWebKey {
	// RFC 7517 §4.2: a hard filter, with no fallback to non-signing keys.
	candidates := make([]*JSONWebKey, 0, len(keys))
	for i := range keys {
		if isSigningKey(&keys[i]) {
			candidates = append(candidates, &keys[i])
		}
	}
	if len(candidates) > 1 && alg != "" {
		candidates = narrow(candidates, func(k *JSONWebKey) bool { return k.Alg == "" || k.Alg == alg })
		if kty, ok := algKty[alg]; ok {
			candidates = narrow(candidates, func(k *JSONWebKey) bool { return k.Kty == kty })
		}
	}
	return candidates
}

// narrow returns the keys that satisfy keep, or keys unchanged when none does.
func narrow(keys []*JSONWebKey, keep func(*JSONWebKey) bool) []*JSONWebKey {
	kept := make([]*JSONWebKey, 0, len(keys))
	for _, k := range keys {
		if keep(k) {
			kept = append(kept, k)
		}
	}
	if len(kept) == 0 {
		return keys
	}
	return kept
}

// ForceRefresh invalidates the cached set for this URI and re-fetches it,
// replacing Keys with the fresh set (JWKS-006), which starts with no algorithm
// bindings (see [JSONWebKeySet.BindAlgorithm]). Callers invoke it after a
// signature verification failure that may indicate the provider has rotated its
// keys. Unlike the automatic refresh in [JSONWebKeySet.ResolveKeyWithRefresh],
// an explicit ForceRefresh is never throttled, but it does start the cooldown
// window that gates subsequent automatic refreshes.
func (s *JSONWebKeySet) ForceRefresh(ctx context.Context) error {
	s.cache.invalidate(s.uri)
	keys, bindings, err := s.cache.fetch(ctx, s.uri, s.cfg)
	if err != nil {
		return err
	}
	s.cache.markRefresh(s.uri, s.cfg.maxEntries)
	s.mu.Lock()
	s.Keys = keys
	s.bindings = bindings
	s.mu.Unlock()
	return nil
}

// fetchAndParse performs the HTTP request, parses the body and validates each
// key. It contains no caching logic so it can be invoked once per singleflight
// group.
func fetchAndParse(ctx context.Context, jwksURI string, cfg *config) ([]JSONWebKey, error) {
	uri := strings.TrimSpace(jwksURI)
	if uri == "" {
		return nil, &ParseError{Err: fmt.Errorf("jwks URI is empty")}
	}

	parsed, err := url.Parse(uri)
	if err != nil {
		return nil, &ParseError{Err: fmt.Errorf("invalid jwks URI %q: %w", jwksURI, err)}
	}
	// Require HTTPS in production; http:// only with WithInsecureAllowHTTP.
	if parsed.Scheme != "https" && !(cfg.allowHTTP && parsed.Scheme == "http") {
		return nil, &HTTPSRequiredError{URI: jwksURI}
	}

	// Always bound the request: the configured timeout, or a default so a hung
	// server cannot block indefinitely.
	timeout := cfg.timeout
	if timeout <= 0 {
		timeout = defaultRequestTimeout
	}
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, uri, nil)
	if err != nil {
		return nil, fmt.Errorf("jwks: build request: %w", err)
	}
	req.Header.Set("Accept", "application/json")

	resp, err := cfg.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("jwks: fetch %s: %w", uri, err)
	}
	defer resp.Body.Close()

	// Cap the body to guard against an unbounded response (memory-exhaustion
	// DoS). Read one extra byte so an oversized body can be detected below.
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBodyBytes+1))
	if err != nil {
		return nil, fmt.Errorf("jwks: read body: %w", err)
	}

	// A non-2xx response is a transport error carrying the status code. Check
	// this before the size check so a large error page still surfaces as an
	// HTTPError (with its status) rather than a misleading parse error.
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, &HTTPError{StatusCode: resp.StatusCode, URL: uri}
	}

	if len(body) > maxBodyBytes {
		return nil, &ParseError{Err: fmt.Errorf("jwks document exceeds %d bytes", maxBodyBytes)}
	}

	return parseKeySet(body, uri)
}

// parseKeySet decodes a JWK Set body into validated keys (JWKS-001/002/007).
func parseKeySet(body []byte, uri string) ([]JSONWebKey, error) {
	// JWKS-007: a non-JSON body, or one whose "keys" member is not an array,
	// is a parse error.
	var doc struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, &ParseError{Err: err}
	}

	// JWKS-008 (RFC 7517 §5): a key that fails validation or has a mistyped
	// parameter is skipped, so an unusable key cannot block resolution of a
	// usable one. A member that is not a JSON object still fails the document.
	keys := make([]JSONWebKey, 0, len(doc.Keys))
	var firstInvalid error
	for _, raw := range doc.Keys {
		k, err := parseKey(raw)
		var iErr *InvalidKeyError
		if errors.As(err, &iErr) {
			if firstInvalid == nil {
				firstInvalid = err
			}
			continue
		}
		if err != nil {
			return nil, err
		}
		keys = append(keys, k)
	}

	// No usable key: report why the keys were rejected, else JWKS-007's
	// empty-set error.
	if len(keys) == 0 {
		if firstInvalid != nil {
			return nil, firstInvalid
		}
		return nil, &EmptyKeySetError{URI: uri}
	}
	return keys, nil
}

// cloneKey returns a deep copy of k, duplicating the Extra map so a caller that
// mutates the returned key cannot reach into a key set shared by the cache or by
// another handle. The json.RawMessage values are treated as read-only and are
// not themselves copied.
func cloneKey(k JSONWebKey) JSONWebKey {
	if k.Extra != nil {
		extra := make(map[string]json.RawMessage, len(k.Extra))
		for name, raw := range k.Extra {
			extra[name] = raw
		}
		k.Extra = extra
	}
	return k
}

// cloneKeys returns a deep copy of keys so every handle owns an isolated slice;
// mutating one handle's Keys never affects the cached master copy or another
// handle that resolved the same URI.
func cloneKeys(keys []JSONWebKey) []JSONWebKey {
	if keys == nil {
		return nil
	}
	out := make([]JSONWebKey, len(keys))
	for i := range keys {
		out[i] = cloneKey(keys[i])
	}
	return out
}

// parseKey decodes and validates a single JWK, preserving unmodelled parameters
// in Extra (RFC 7517 §4).
func parseKey(raw json.RawMessage) (JSONWebKey, error) {
	// A member that is not a JSON object leaves the document malformed
	// (JWKS-007).
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		return JSONWebKey{}, &ParseError{Err: err}
	}
	if m == nil { // JSON null decodes to a nil map without error
		return JSONWebKey{}, &ParseError{Err: errors.New("JWK Set member is null, not an object")}
	}
	// An object with a mistyped parameter (e.g. "use": 1) is one unusable key,
	// which parseKeySet skips (JWKS-008).
	var k JSONWebKey
	if err := json.Unmarshal(raw, &k); err != nil {
		var kid string
		_ = json.Unmarshal(m["kid"], &kid)
		return JSONWebKey{}, &InvalidKeyError{Kid: kid, Reason: "mistyped parameter: " + err.Error()}
	}
	// Preserve only unmodelled parameters in Extra. Decoding into a map then
	// dropping the modelled keys keeps Extra true to its contract.
	for name := range m {
		if _, modelled := modelledKeyFields[name]; modelled {
			delete(m, name)
		}
	}
	if len(m) > 0 {
		k.Extra = m
	}
	if err := k.validate(); err != nil {
		return JSONWebKey{}, err
	}
	return k, nil
}
