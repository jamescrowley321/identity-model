package jwks

import (
	"encoding/json"
	"sync"
)

// algBindings records the one algorithm each key with no alg is used with
// (RFC 8725 §3.1). One instance belongs to one cached key set, so a key set
// refetched by [JSONWebKeySet.ForceRefresh], by a TTL expiry or after
// [ClearCache] starts unbound. A key is identified by its material (kty, crv,
// n, e, x, y, k), not its kid or certificate metadata. Safe for concurrent
// use.
type algBindings struct {
	mu   sync.Mutex
	algs map[string]string
}

func newAlgBindings() *algBindings {
	return &algBindings{algs: make(map[string]string)}
}

// bind binds k to alg, or checks it against its earlier binding. A key that
// declares alg is checked when it is resolved and is not bound here.
func (b *algBindings) bind(k *JSONWebKey, alg string) error {
	if k.Alg != "" {
		return nil
	}
	id := keyMaterial(k)
	b.mu.Lock()
	bound, ok := b.algs[id]
	if !ok {
		b.algs[id] = alg
		bound = alg
	}
	b.mu.Unlock()
	if bound != alg {
		return &KeyAlgorithmMismatchError{Kid: k.Kid, KeyAlg: bound, Alg: alg, Bound: true}
	}
	return nil
}

// keyMaterial renders the members of k that carry public key material
// (RFC 7518 §6, RFC 8037 §2). Names, uses and certificate metadata (kid, x5c,
// x5t, ...) are left out, so two JWKs with the same material are one key.
func keyMaterial(k *JSONWebKey) string {
	m := make(map[string]any, 7)
	for name, v := range map[string]string{"kty": k.Kty, "n": k.N, "e": k.E, "crv": k.Crv, "x": k.X, "y": k.Y} {
		if v != "" {
			m[name] = v
		}
	}
	if raw, ok := k.Extra["k"]; ok {
		m["k"] = raw
	}
	b, _ := json.Marshal(m) // a map of strings and raw JSON always marshals
	return string(b)
}

// BindAlgorithm enforces RFC 8725 §3.1, "each key MUST be used with exactly
// one algorithm", for a key of this set that declares no alg: the first call
// binds key to alg, and a later call with another alg returns a
// [KeyAlgorithmMismatchError] with Bound set. A key that declares alg is held
// to it by [JSONWebKeySet.ResolveSigningKey] instead, and is not bound here.
//
// The binding is shared by every handle on the same cached key set (one
// jwks_uri, one fetch) and is dropped with it, so a key set refetched by
// [JSONWebKeySet.ForceRefresh], a TTL expiry or [ClearCache] starts unbound.
//
// [github.com/jamescrowley321/identity-model/go/pkg/jwt.Validate] calls it
// once a token has passed every check, so a refused token cannot bind a key.
// Call it the same way when verifying with a key from this set by other
// means.
func (s *JSONWebKeySet) BindAlgorithm(key *JSONWebKey, alg string) error {
	s.mu.Lock()
	if s.bindings == nil {
		s.bindings = newAlgBindings()
	}
	b := s.bindings
	s.mu.Unlock()
	return b.bind(key, alg)
}
