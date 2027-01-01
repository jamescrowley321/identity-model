package idtoken

import (
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/jamescrowley321/identity-model/go/pkg/jwks"
	"github.com/jamescrowley321/identity-model/go/pkg/jwt"
)

// ValidateIDToken validates an OpenID Connect ID Token (OIDC Core §3.1.3.7 /
// §3.3.2.11). It runs the standard JWT validation via [jwt.Validate]
// (signature, iss, aud, iat and exp) — [WithIssuer] is required and the iss
// claim must exactly match it; supply [WithClientID] so the aud check binds the
// token to the RP (without it every token that names an audience fails that
// check) — then applies the ID-Token profile: required sub, rejection
// of any aud value that is neither the client_id nor listed via
// [WithTrustedAudiences], the nonce binding, and the opt-in azp / max_age /
// at_hash / c_hash checks, each run only when the corresponding option is
// supplied.
//
// nonce is required: [SentNonce] with the nonce sent on the authorization
// request, [NoNonce] when none was sent, or [RefreshNonce] for an ID Token
// returned by a refresh (§2, §3.1.3.7 step 11, §12.2).
//
// It returns the validated [jwt.Claims] on success. Base-validation failures
// surface the jwt package's error types; profile failures surface a
// *[ProfileError] (matched by errors.Is against [ErrIDTokenProfile]).
// Configuration errors come before the token is parsed or any key is used: a
// missing, empty or blank [WithIssuer] returns [ErrIssuerRequired] (§3.1.3.7
// step 2; no option turns the check off), then an empty or zero nonce returns
// [ErrNonceRequired], then [WithAZPValidation] without [WithClientID] returns
// [ErrAZPRequiresClientID], then an omitted or empty [WithClientID] returns
// [ErrClientIDRequired] (§3.1.3.7 step 3).
func ValidateIDToken(ctx context.Context, rawToken string, keySet *jwks.JSONWebKeySet, nonce Nonce, opts ...Option) (*jwt.Claims, error) {
	cfg := newConfig(opts...)
	if err := cfg.validateBase(); err != nil {
		return nil, err
	}
	if err := nonce.validate(); err != nil {
		return nil, err
	}
	if err := cfg.validate(); err != nil {
		return nil, err
	}

	// RFC 8725 §3.1: the key/alg binding is committed only after the profile
	// checks, so a token the profile refuses binds nothing.
	var binding jwt.DeferredAlgorithmBinding
	claims, err := jwt.Validate(ctx, rawToken, keySet,
		append(cfg.jwtOptions(), jwt.WithDeferredAlgorithmBinding(&binding))...)
	if err != nil {
		return nil, err
	}

	// The signature verified over the protected header and payload, so both the
	// header alg and the decoded claims are now authenticated. Re-reading the
	// alg from the verified header (rather than an option) mirrors the reference
	// implementation: the hash for at_hash/c_hash MUST be the one the signature
	// was verified with, never an unauthenticated caller-supplied value.
	claimsMap, headerAlg, err := decodeVerified(rawToken)
	if err != nil {
		return nil, err
	}

	if err := validateProfile(claimsMap, headerAlg, nonce, cfg); err != nil {
		return nil, err
	}
	if err := binding.Commit(); err != nil {
		return nil, err
	}
	return claims, nil
}

// ValidateClaims applies the ID-Token profile rules to an already-decoded claim
// set, without any network or signature work. It assumes the JWT signature,
// iss and the exp/iat values have ALREADY been verified (e.g. by
// [jwt.Validate]). It still requires exp and iat to be present (§2) and
// applies §3.1.3.7 step 3 in full: the client_id is required and aud must list
// it, whatever [WithTrustedAudiences] lists.
//
// claims is the decoded claim set (as produced by json.Unmarshal into a
// map[string]any: JSON numbers are float64, arrays are []any). headerAlg is the
// verified alg of the ID Token's JOSE header, used to select the SHA-2 variant
// for at_hash/c_hash. nonce is required, as for [ValidateIDToken].
//
// Before any claim is read it returns [ErrAZPRequiresClientID] when
// [WithAZPValidation] is set without [WithClientID], then [ErrClientIDRequired]
// when [WithClientID] is omitted or empty, then [ErrNonceRequired] for an empty
// or zero nonce. A missing (absent or null) exp or iat is a
// *[jwt.ClaimValidationError] naming the claim, exp first, as [ValidateIDToken]
// reports it. Every other violation is a *[ProfileError].
//
// This is the network-free entry point the cross-language spec vectors
// (spec/vectors/id-token.json) drive; it is the Go analog of the reference
// validate_id_token_claims.
func ValidateClaims(claims map[string]any, headerAlg string, nonce Nonce, opts ...Option) error {
	cfg := newConfig(opts...)
	if err := cfg.validate(); err != nil {
		return err
	}
	if err := nonce.validate(); err != nil {
		return err
	}
	return validateProfile(claims, headerAlg, nonce, cfg)
}

// requiredIDTokenClaims are the claims OIDC Core 1.0 §2 marks REQUIRED that
// RFC 7519 leaves optional, in the order they are checked.
var requiredIDTokenClaims = []string{"exp", "iat"}

// validateProfile is the shared core enforcing the ID-Token-specific rules, in
// the same order as the reference implementation so the first-reported reason
// matches across languages.
func validateProfile(claims map[string]any, headerAlg string, nonce Nonce, cfg *config) error {
	// §2 — exp and iat are REQUIRED. A JSON null is no value.
	for _, claim := range requiredIDTokenClaims {
		if claims[claim] == nil {
			return &jwt.ClaimValidationError{Claim: claim, Reason: "required claim is missing"}
		}
	}

	// §2 / §3.1.3.7 — sub is REQUIRED and must be a non-empty string.
	if sub, ok := claims["sub"].(string); !ok || sub == "" {
		return profileErr(ReasonMissingSub, "ID token is missing the required non-empty 'sub' claim")
	}

	// §3.1.3.7 step 3 — every audience must be one the client trusts.
	if err := validateAudiences(claims, cfg); err != nil {
		return err
	}

	// §3.1.3.7 steps 4-5 — authorized-party (azp) rules, opt-in only.
	if cfg.validateAZP {
		if err := validateAZP(claims, cfg.clientID); err != nil {
			return err
		}
	}

	// §2, §3.1.3.7 step 11, §12.2 — nonce binding.
	if err := nonce.check(claims); err != nil {
		return err
	}

	// §3.1.3.7 step 12 — auth_time freshness (only when max_age was requested).
	if cfg.maxAgeSet {
		if err := validateAuthTime(claims, cfg); err != nil {
			return err
		}
	}

	// §3.3.2.11 — at_hash binding (only when an access token was supplied).
	if cfg.accessTokenSet {
		if err := validateHashBinding(claims, headerAlg, atHashBinding, cfg.accessToken, cfg.accessTokenWithIDToken); err != nil {
			return err
		}
	}

	// §3.3.2.11 — c_hash binding (only when an authorization code was supplied).
	if cfg.codeSet {
		if err := validateHashBinding(claims, headerAlg, cHashBinding, cfg.code, cfg.codeWithIDToken); err != nil {
			return err
		}
	}

	return nil
}

// hashBinding describes one §3.3.2.11 hash claim and the value it binds to.
type hashBinding struct {
	claim          string
	subject        string
	missingReason  string
	mismatchReason string
}

var (
	atHashBinding = hashBinding{"at_hash", "the access token", ReasonAtHashMissing, ReasonAtHashMismatch}
	cHashBinding  = hashBinding{"c_hash", "the authorization code", ReasonCHashMissing, ReasonCHashMismatch}
)

// validateHashBinding checks that b.claim binds to value (§3.3.2.11). Presence
// is required only when value came in the same authorization response as the
// ID Token (required, §3.2.2.10 / §3.3.2.11); otherwise an absent claim is
// accepted. A present claim must match whatever its type. Presence is checked
// before the hash is computed, so an absent, unrequired claim never consults
// the alg.
func validateHashBinding(claims map[string]any, headerAlg string, b hashBinding, value string, required bool) error {
	raw, present := claims[b.claim]
	if !present {
		if required {
			return profileErr(b.missingReason, fmt.Sprintf("ID token missing required '%s' claim for %s issued with it", b.claim, b.subject))
		}
		return nil
	}
	expected, err := leftHalfHash(value, headerAlg)
	if err != nil {
		return err
	}
	if actual, ok := raw.(string); !ok || !constantTimeEqual(actual, expected) {
		return profileErr(b.mismatchReason, fmt.Sprintf("ID token '%s' claim does not match %s", b.claim, b.subject))
	}
	return nil
}

// validateAudiences enforces §3.1.3.7 step 3: the token MUST be rejected if aud
// contains an audience the client does not trust. The trusted set is the
// client_id (when set) plus the WithTrustedAudiences list, so with neither
// configured every aud value is untrusted (fail closed). aud may be a JSON
// string or array, and a non-string value is never trusted. aud is REQUIRED
// (§2): an absent or null aud, or one holding only empty strings, names no
// audience and is rejected first, with or without a client_id.
func validateAudiences(claims map[string]any, cfg *config) error {
	var audiences []any
	switch audRaw := claims["aud"].(type) {
	case nil:
	case []any:
		audiences = audRaw
	default:
		audiences = []any{audRaw}
	}
	if namesNoAudience(audiences) {
		return profileErr(ReasonMissingAud, "ID token missing required 'aud' claim")
	}
	listsClient := false
	for _, a := range audiences {
		aud, isString := a.(string)
		if !isString || !cfg.trustsAudience(aud) {
			return profileErr(ReasonUntrustedAudience, "ID token 'aud' contains an audience not trusted by the client")
		}
		listsClient = listsClient || aud == cfg.clientID
	}
	// Trusted additional audiences never stand in for the client_id: the token
	// MUST list the client itself. Checked after the untrusted-audience rule,
	// so a token failing both reports untrusted_audience.
	if !listsClient {
		return profileErr(ReasonClientIDNotInAud, "ID token 'aud' does not list the client_id")
	}
	return nil
}

// namesNoAudience reports whether every aud value is the empty string
// (vacuously true for none), matching the reference's all(a == "" ...).
func namesNoAudience(audiences []any) bool {
	for _, a := range audiences {
		if s, ok := a.(string); !ok || s != "" {
			return false
		}
	}
	return true
}

// validateAZP enforces the opt-in azp rules ([WithAZPValidation]). A JSON null
// azp is treated as absent, matching the reference (claims.get("azp") is None).
func validateAZP(claims map[string]any, clientID string) error {
	audMultiElement := false
	if arr, ok := claims["aud"].([]any); ok && len(arr) > 1 {
		audMultiElement = true
	}

	azpRaw, azpPresent := claims["azp"]
	azpStr, _ := azpRaw.(string)
	azpFalsy := !azpPresent || azpRaw == nil || azpStr == ""

	// Core 1.0 (2014) step 4 SHOULD: multiple audiences carry an azp.
	if audMultiElement && azpFalsy {
		return profileErr(ReasonAZPRequiredMultiAud, "ID token with multiple audiences must contain an 'azp' claim")
	}

	// Errata 2 step 5: a present azp identifies this client.
	if azpPresent && azpRaw != nil && azpStr != clientID {
		return profileErr(ReasonAZPMismatch, "ID token 'azp' claim does not match the configured client_id")
	}
	return nil
}

// validateAuthTime enforces §3.1.3.7 step 12. auth_time must be a JSON number
// (bool is excluded — a JSON bool decodes to Go bool, not float64) and recent
// enough. The comparison is done in float seconds to match the reference.
func validateAuthTime(claims map[string]any, cfg *config) error {
	authTime, ok := claims["auth_time"].(float64)
	if !ok {
		return profileErr(ReasonAuthTimeMissing, "ID token is missing the required numeric 'auth_time' claim for the max_age check")
	}
	nowSec := float64(cfg.now().UnixNano()) / 1e9
	if nowSec-authTime > cfg.maxAge.Seconds()+cfg.leeway.Seconds() {
		return profileErr(ReasonAuthTimeStale, "ID token 'auth_time' is older than the permitted max_age")
	}
	return nil
}

// leftHalfHash computes the OIDC §3.3.2.11 at_hash/c_hash of value under the ID
// Token's header alg: base64url-no-pad of the left-most half of H(value), where
// H is the SHA-2 variant implied by alg (RS/ES/PS/HS-256→SHA-256, -384→SHA-384,
// -512→SHA-512, EdDSA/Ed25519→SHA-512). value is an OAuth artifact (access token
// or authorization code) and thus ASCII, so its UTF-8 bytes are its ASCII octets.
//
// It fails closed: a missing alg is ReasonAlgRequired and an unmappable alg is
// ReasonUnsupportedAlg — an unknown alg is an error, never a skipped hash check.
func leftHalfHash(value, alg string) (string, error) {
	var digest []byte
	switch a := strings.TrimSpace(alg); {
	case a == "":
		return "", profileErr(ReasonAlgRequired, "ID token header 'alg' is required to validate at_hash/c_hash")
	case a == "EdDSA" || a == "Ed25519":
		// Assumes Ed25519 (SHA-512). Ed448 also carries alg "EdDSA" but hashes
		// with SHAKE256; it is unsupported here and fails closed on the mismatch.
		d := sha512.Sum512([]byte(value))
		digest = d[:]
	case strings.HasSuffix(a, "256"):
		d := sha256.Sum256([]byte(value))
		digest = d[:]
	case strings.HasSuffix(a, "384"):
		d := sha512.Sum384([]byte(value))
		digest = d[:]
	case strings.HasSuffix(a, "512"):
		d := sha512.Sum512([]byte(value))
		digest = d[:]
	default:
		return "", profileErr(ReasonUnsupportedAlg, fmt.Sprintf("unsupported ID token 'alg' %q for at_hash/c_hash validation", alg))
	}
	left := digest[:len(digest)/2]
	return base64.RawURLEncoding.EncodeToString(left), nil
}

// constantTimeEqual compares two ASCII strings in constant time, for the
// nonce/at_hash/c_hash bindings.
func constantTimeEqual(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// decodeVerified splits an already-verified compact JWT and returns its payload
// as a map[string]any (numbers as float64, matching the spec-vector loader) plus
// the header alg. It is only called after [jwt.Validate] has authenticated the
// token, so the header and payload it re-decodes are trusted.
func decodeVerified(rawToken string) (map[string]any, string, error) {
	parts := strings.Split(strings.TrimSpace(rawToken), ".")
	if len(parts) != 3 {
		return nil, "", fmt.Errorf("idtoken: verified token is not a 3-part compact JWS")
	}
	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, "", fmt.Errorf("idtoken: decode header: %w", err)
	}
	var header struct {
		Alg string `json:"alg"`
	}
	if err := json.Unmarshal(headerBytes, &header); err != nil {
		return nil, "", fmt.Errorf("idtoken: parse header: %w", err)
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, "", fmt.Errorf("idtoken: decode payload: %w", err)
	}
	var claims map[string]any
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return nil, "", fmt.Errorf("idtoken: parse payload: %w", err)
	}
	return claims, header.Alg, nil
}
