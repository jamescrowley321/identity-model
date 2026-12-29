// Package spectest is the shared, cross-language internal spec-vector harness for
// identity-model. It loads the language-neutral vector definitions in
// spec/vectors/*.json so every language binding validates against a single
// source of truth rather than a per-language copy of the tests.
//
// The vectors express expected outcomes with canonical, language-neutral error
// codes (see the Error* constants); each language executor maps them to its own
// error types. Expected behaviour tracks the OIDF-certified py-identity-model
// reference implementation.
package spectest

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
)

// Canonical, language-neutral error codes used in vector expectations.
const (
	ErrorMalformed       = "malformed"
	ErrorAlgNone         = "alg_none"
	ErrorUnsupportedAlg  = "unsupported_alg"
	ErrorSignature       = "signature"
	ErrorKeyConversion   = "key_conversion"
	ErrorWeakKey         = "weak_key"
	ErrorClaimValidation = "claim_validation"
	ErrorTokenType       = "token_type"
)

// Vector outcomes.
const (
	OutcomeAccept = "accept"
	OutcomeReject = "reject"
)

// Capability is one spec/vectors/<capability>.json file.
type Capability struct {
	Capability string `json:"capability"`
	Spec       string `json:"spec"`
	SpecURL    string `json:"spec_url"`
	Notes      string `json:"notes,omitempty"`
	Tests      []Case `json:"tests"`
}

// Case is one spec-vector test id. The prose fields (Given/When/Then) are the
// human contract; Vectors are the machine-executable form.
type Case struct {
	ID         string   `json:"id"`
	Title      string   `json:"title"`
	Given      string   `json:"given"`
	When       string   `json:"when"`
	Then       string   `json:"then"`
	References []string `json:"references,omitempty"`

	Vectors []Vector `json:"vectors,omitempty"`
}

// Vector is one executable check within a case.
type Vector struct {
	Name    string    `json:"name,omitempty"`
	Token   TokenSpec `json:"token"`
	Options Options   `json:"options"`
	Expect  Expect    `json:"expect"`
}

// TokenSpec describes the token under test: either a static fixture file or a
// freshly minted JWS. Time-based claims are minted at run time so they stay
// valid (see spec/test-fixtures/validation/README.md).
type TokenSpec struct {
	// Static is a fixture-relative path to a committed token (mutually
	// exclusive with the minting fields below).
	Static string `json:"static,omitempty"`

	// SigningKey selects the key used to sign a minted token: "fixture"
	// (default, the shared RSA signing key), "ed25519" (the shared Ed25519
	// signing key) or "ephemeral" (a throwaway key, so the signature will not
	// verify against the resolved public key).
	SigningKey string `json:"signing_key,omitempty"`
	// HeaderKid overrides the kid emitted in the JWS header. With an ephemeral
	// key this forges a header kid that resolves to a non-matching public key.
	HeaderKid string `json:"header_kid,omitempty"`
	// HeaderTyp is the typ emitted in the JWS header (default "JWT").
	HeaderTyp string `json:"header_typ,omitempty"`
	// Alg is the JWS signing algorithm (default RS256).
	Alg string `json:"alg,omitempty"`
	// Claims is the token payload. Keys exp/nbf/iat are duration strings
	// (Go time.ParseDuration) resolved relative to Options.Now; all other
	// values are literal.
	Claims map[string]any `json:"claims,omitempty"`
	// LiteralClaims are emitted verbatim, with no duration resolution, and
	// override Claims — so a vector can carry a non-numeric exp/nbf/iat.
	LiteralClaims map[string]any `json:"literal_claims,omitempty"`
	// ClientSecret is the secret whose UTF-8 octets MAC the token when
	// SigningKey is "client_secret" (JWT-021, not run yet).
	ClientSecret string `json:"client_secret,omitempty"`
}

// Options mirrors the language-neutral validation options.
type Options struct {
	Now               string   `json:"now,omitempty"` // RFC3339 fixed clock
	ExpectedIssuer    string   `json:"expected_issuer,omitempty"`
	ExpectedAudience  string   `json:"expected_audience,omitempty"`
	ClockSkew         string   `json:"clock_skew,omitempty"`
	RequiredClaims    []string `json:"required_claims,omitempty"`
	AllowedAlgorithms []string `json:"allowed_algorithms,omitempty"`
	// ClientSecretKey verifies a MAC-signed ID Token (JWT-021, not run yet).
	ClientSecretKey *ClientSecretKey `json:"client_secret_key,omitempty"`
}

// ClientSecretKey is a client secret and the id_token_signed_response_alg the
// client registered.
type ClientSecretKey struct {
	ClientSecret string `json:"client_secret"`
	Algorithm    string `json:"algorithm"`
}

// Expect is the asserted outcome of validating the token.
type Expect struct {
	Outcome string         `json:"outcome"`          // OutcomeAccept | OutcomeReject
	Error   string         `json:"error,omitempty"`  // canonical error code (reject)
	Claim   string         `json:"claim,omitempty"`  // offending claim for claim_validation
	Claims  map[string]any `json:"claims,omitempty"` // asserted claims (accept)
}

// LoadCapability reads and decodes a capability vector file. Unknown fields are
// rejected so a typo in a vector fails loudly instead of silently skipping a
// check.
func LoadCapability(path string) (*Capability, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read capability %s: %w", path, err)
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var c Capability
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("decode capability %s: %w", path, err)
	}
	return &c, nil
}
