package jwt

import (
	"context"
	"crypto"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/jamescrowley321/identity-model/go/internal/jwtprofile"
	"github.com/jamescrowley321/identity-model/go/pkg/jwks"
)

// joseHeader is the subset of the JWS protected header this validator inspects
// before any cryptographic work (RFC 7515 §4.1).
type joseHeader struct {
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	// Typ is any JSON value: only a string typ names a JWT kind (RFC 7515
	// §4.1.9), so a typ of another JSON type is not read as one.
	Typ any `json:"typ"`
}

// mediaTypePrefix is the optional prefix of a typ value (RFC 7515 §4.1.9).
const mediaTypePrefix = "application/"

// checkAccessTokenType rejects a typ header that names another JWT kind (RFC
// 9701 §8.1), compared case-insensitively and with or without the
// "application/" prefix. Any other typ, such as "at+jwt" or "JWT", none, or a
// typ that is not a string passes, as in the Python reference.
func checkAccessTokenType(h *joseHeader) error {
	typ, ok := h.Typ.(string)
	if !ok {
		return nil
	}
	mediaType := strings.TrimPrefix(strings.ToLower(typ), mediaTypePrefix)
	for _, kind := range accessTokenTypeKinds {
		if kind.String() == mediaType {
			return &AccessTokenTypeError{Kind: kind}
		}
	}
	return nil
}

func init() {
	// The ID Token profile (package idtoken) runs its token through Validate
	// and must not apply the access-token typ rule; this module-internal option
	// is its only way to skip it.
	jwtprofile.NotAccessToken = Option(func(c *config) { c.notAccessToken = true })
}

// Validate verifies the signature and claims of a compact-serialized JWT and
// returns its typed [Claims].
//
// Validate is the access-token validator: a token whose typ header names
// another JWT kind (a signed introspection response, Logout Token, Security
// Event Token, DPoP proof, request object or client assertion) is rejected
// with an *[AccessTokenTypeError] before any key is resolved (JWT-016, RFC 9701
// §8.1). No option turns that check off.
//
// The flow is: parse the compact JWS, reject the "none" algorithm before any
// crypto (JWT-003), confirm the header alg is in the allowlist (defeating
// algorithm-confusion attacks), resolve the signing key from keySet by the
// header kid — forcing one JWKS refresh on a miss (JWKS-004) — verify the
// signature (JWT-001/009), then validate the registered and configured claims
// (JWT-002/004/005/006/007/008/011/012/013). A validated token binds a key with
// no alg to its algorithm for the life of the cached key set, and a later
// token with another algorithm and the same key is a
// [jwks.KeyAlgorithmMismatchError] (RFC 8725 §3.1, see
// [jwks.JSONWebKeySet.BindAlgorithm]).
//
// Behaviour is configured with the With* options; see [Option].
func Validate(ctx context.Context, rawToken string, keySet *jwks.JSONWebKeySet, opts ...Option) (*Claims, error) {
	cfg := newConfig(opts...)

	if keySet == nil {
		return nil, &MalformedTokenError{Reason: "nil key set"}
	}

	token := strings.TrimSpace(rawToken)
	header, err := parseHeader(token)
	if err != nil {
		return nil, err
	}

	// JWT-016: an access token's typ must not name another JWT kind (RFC 9701
	// §8.1), checked before any key resolution or JWKS fetch.
	if !cfg.notAccessToken {
		if err := checkAccessTokenType(header); err != nil {
			return nil, err
		}
	}

	// JWT-003: reject the unsecured "none" algorithm unconditionally, before any
	// key resolution or signature work (RFC 7519 §7.2).
	if strings.EqualFold(header.Alg, "none") {
		return nil, &AlgNoneError{}
	}
	if header.Alg == "" {
		return nil, &MalformedTokenError{Reason: "header is missing the \"alg\" parameter"}
	}
	if !algAllowed(header.Alg, cfg.allowedAlgs) {
		return nil, &UnsupportedAlgorithmError{Alg: header.Alg}
	}

	// JWT-001/010: resolve the verification key among the signing keys (a use
	// "enc" key never verifies, RFC 7517 §4.2) by kid, forcing one JWKS refresh
	// and retry if no cached signing key has the kid (RFC 7515 §4.1, RFC 7517
	// §4.5). A genuine miss surfaces the descriptive jwks key-not-found error.
	// With no kid, the single signing key left after narrowing by alg and kty
	// is used, with no refresh; more than one is a jwks ambiguous-key error
	// (JWKS-009) and none is key-not-found. Either
	// way, a key declaring an alg other than the header alg is a jwks
	// key-alg-mismatch error (JWKS-010).
	key, err := keySet.ResolveSigningKey(ctx, header.Kid, header.Alg)
	if err != nil {
		return nil, err
	}

	// RFC 7518 §3.3 / FAPI 2.0 SP §5.4.1: a weak RSA or EC key never verifies
	// (JWT-014). An EC key is first measured on the JWK, so the rule holds for
	// curves go-jose can't convert; the converted key is then measured, so the
	// floor applies to the key that actually verifies.
	if err := checkKeyStrength(key); err != nil {
		return nil, err
	}

	pub, err := toPublicKey(key)
	if err != nil {
		return nil, &KeyConversionError{Kid: header.Kid, Err: err}
	}
	if err := checkConvertedKeyStrength(key, pub); err != nil {
		return nil, err
	}

	// JWT-001/009: parse and verify the signature. ParseSigned re-enforces the
	// algorithm allowlist as a second line of defence against alg confusion, and
	// jws.Verify cross-checks the header alg against the resolved key's type — a
	// token claiming RS256 while resolving to an EC key (or vice versa) is
	// rejected — so an alg/key-type mismatch cannot slip through.
	jws, err := jose.ParseSigned(token, toSignatureAlgorithms(cfg.allowedAlgs))
	if err != nil {
		return nil, &MalformedTokenError{Reason: fmt.Sprintf("parse compact JWS: %v", err)}
	}
	payload, err := jws.Verify(pub)
	if err != nil {
		return nil, &SignatureError{Err: err}
	}

	claims, err := parseClaims(payload)
	if err != nil {
		return nil, err
	}
	if err := claims.validate(cfg); err != nil {
		return nil, err
	}
	// Run the caller-supplied claims validator last, after every standard check
	// has passed, so application policy sees only otherwise-valid tokens. A
	// rejection is logged server-side and returned.
	if cfg.claimsValidator != nil {
		if err := runClaimsValidator(ctx, cfg, claims); err != nil {
			return nil, err
		}
	}
	// RFC 8725 §3.1: a key with no alg is bound to the algorithm of the first
	// token it validates; a token with another algorithm is a jwks
	// key-alg-mismatch error. Only a validated token binds; a caller with
	// checks of its own commits the binding after them.
	if d := cfg.deferredBinding; d != nil {
		*d = DeferredAlgorithmBinding{keySet: keySet, key: key, alg: header.Alg}
		return claims, nil
	}
	if err := keySet.BindAlgorithm(key, header.Alg); err != nil {
		return nil, err
	}
	return claims, nil
}

// parseHeader decodes the protected header of a compact JWS without verifying
// it, so the algorithm and kid can be inspected first (JWT-003).
func parseHeader(token string) (*joseHeader, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, &MalformedTokenError{Reason: fmt.Sprintf("compact JWS must have 3 segments, got %d", len(parts))}
	}
	if parts[0] == "" {
		return nil, &MalformedTokenError{Reason: "empty header segment"}
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, &MalformedTokenError{Reason: fmt.Sprintf("decode header: %v", err)}
	}
	var h joseHeader
	if err := json.Unmarshal(raw, &h); err != nil {
		return nil, &MalformedTokenError{Reason: fmt.Sprintf("parse header JSON: %v", err)}
	}
	return &h, nil
}

// toPublicKey converts a jwks.JSONWebKey into a crypto.PublicKey by re-encoding
// its standard JWK parameters and decoding them through go-jose's vetted JWK
// parser, reusing its base64url and curve handling.
func toPublicKey(k *jwks.JSONWebKey) (crypto.PublicKey, error) {
	fields := map[string]string{"kty": k.Kty}
	// Copy only the key material that belongs to the declared key type, so a
	// malformed JWKS entry carrying both RSA (n,e) and EC (crv,x,y) parameters
	// cannot present an ambiguous blob to the parser.
	switch k.Kty {
	case "RSA":
		fields["n"], fields["e"] = k.N, k.E
	case "EC":
		fields["crv"], fields["x"], fields["y"] = k.Crv, k.X, k.Y
	case "OKP":
		fields["crv"], fields["x"] = k.Crv, k.X
	default:
		return nil, fmt.Errorf("unsupported key type %q", k.Kty)
	}
	for name, val := range map[string]string{
		"kid": k.Kid, "use": k.Use, "alg": k.Alg,
	} {
		if val != "" {
			fields[name] = val
		}
	}
	b, err := json.Marshal(fields)
	if err != nil {
		return nil, fmt.Errorf("encode jwk: %w", err)
	}
	var jk jose.JSONWebKey
	if err := jk.UnmarshalJSON(b); err != nil {
		return nil, fmt.Errorf("decode jwk: %w", err)
	}
	if jk.Key == nil {
		return nil, fmt.Errorf("jwk produced no key material")
	}
	return jk.Key, nil
}

// algAllowed reports whether alg is in the configured allowlist.
func algAllowed(alg string, allowed []string) bool {
	for _, a := range allowed {
		if a == alg {
			return true
		}
	}
	return false
}

// toSignatureAlgorithms converts the allowlist into go-jose types, dropping the
// unsecured "none" algorithm which is never accepted (JWT-003).
func toSignatureAlgorithms(algs []string) []jose.SignatureAlgorithm {
	out := make([]jose.SignatureAlgorithm, 0, len(algs))
	for _, a := range algs {
		if a == "" || strings.EqualFold(a, "none") {
			continue
		}
		out = append(out, jose.SignatureAlgorithm(a))
	}
	return out
}
