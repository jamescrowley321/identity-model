package jwt

import (
	"log/slog"
	"time"

	"github.com/jamescrowley321/identity-model/go/pkg/jwks"
)

// defaultAllowedAlgorithms is the set of accepted JWS algorithms when
// [WithAllowedAlgorithms] is not supplied. Only asymmetric signature algorithms
// are permitted: the symmetric "HS*" family is intentionally excluded so a token
// signed with HMAC cannot be verified against a provider's public key
// (algorithm confusion). "none" is never accepted (JWT-003). EdDSA (Ed25519
// keys, RFC 8037) matches Python's DEFAULT_ALLOWED_ALGORITHMS.
var defaultAllowedAlgorithms = []string{
	"RS256", "RS384", "RS512",
	"PS256", "PS384", "PS512",
	"ES256", "ES384", "ES512",
	"EdDSA",
}

// config holds the resolved settings for a Validate call.
type config struct {
	expectedIssuer   string
	expectedAudience string
	clockSkew        time.Duration
	requiredClaims   []string
	allowedAlgs      []string
	now              func() time.Time
	claimsValidator  ClaimsValidator
	logger           *slog.Logger
	// notAccessToken skips the access-token typ rule (RFC 9701 §8.1). Only the
	// module-internal jwtprofile.NotAccessToken option sets it.
	notAccessToken  bool
	deferredBinding *DeferredAlgorithmBinding
}

// Option customises [Validate] via the functional-options pattern. The option
// surface mirrors the discovery and jwks clients so the packages compose
// consistently.
type Option func(*config)

// newConfig applies opts on top of the defaults.
func newConfig(opts ...Option) *config {
	cfg := &config{
		allowedAlgs: defaultAllowedAlgorithms,
		now:         time.Now,
	}
	for _, opt := range opts {
		opt(cfg)
	}
	if len(cfg.allowedAlgs) == 0 {
		cfg.allowedAlgs = defaultAllowedAlgorithms
	}
	if cfg.now == nil {
		cfg.now = time.Now
	}
	return cfg
}

// WithExpectedIssuer requires the token's iss claim to exactly match issuer
// (JWT-007, RFC 7519 §4.1.1). When unset, iss is not checked.
func WithExpectedIssuer(issuer string) Option {
	return func(c *config) { c.expectedIssuer = issuer }
}

// WithExpectedAudience requires the token's aud claim to contain audience
// (JWT-008, RFC 7519 §4.1.3). Unset or empty, the caller identifies with no
// audience: a token whose aud names one (a non-empty string or array) is
// rejected with a *[ClaimValidationError] on aud, and only a token whose aud is
// absent, null, "" or [] passes (JWT-019, RFC 8725 §3.9). No option turns the
// aud check off.
func WithExpectedAudience(audience string) Option {
	return func(c *config) { c.expectedAudience = audience }
}

// WithClockSkew tolerates up to d of clock drift when evaluating the time-based
// claims exp and nbf (JWT-011, RFC 7519 §4.1.4–4.1.5). The default is zero.
func WithClockSkew(d time.Duration) Option {
	return func(c *config) { c.clockSkew = d }
}

// WithRequiredClaims requires each named claim to be present (JWT-012, RFC 7519
// §4.1). Presence only — value checks for the registered claims use the
// dedicated options above.
func WithRequiredClaims(claims ...string) Option {
	return func(c *config) { c.requiredClaims = claims }
}

// WithAllowedAlgorithms overrides the accepted JWS algorithms. Supplying "none"
// has no effect: it is always rejected (JWT-003). Passing no algorithms keeps
// the default asymmetric allowlist.
func WithAllowedAlgorithms(algs ...string) Option {
	return func(c *config) { c.allowedAlgs = algs }
}

// WithNow overrides the clock used to evaluate exp/nbf, for deterministic
// tests. Production callers should leave the default ([time.Now]).
func WithNow(now func() time.Time) Option {
	return func(c *config) { c.now = now }
}

// WithClaimsValidator installs a [ClaimsValidator] that runs after the signature
// and the registered/required claim checks pass — the hook for application
// policy on the decoded claims (tenant, scope, role checks). A rejection
// (*[ClaimsValidationError]) fails the token; any other error from the validator
// fails it closed too, wrapped generically. Compose several rules with
// [CombineClaimsValidators] and the ready-made [RequireClaims],
// [RequireClaimValue], and [RequireScopes].
func WithClaimsValidator(v ClaimsValidator) Option {
	return func(c *config) { c.claimsValidator = v }
}

// WithDeferredAlgorithmBinding makes [Validate] record the key and algorithm a
// validated token would bind in d instead of binding them (RFC 8725 §3.1, see
// [jwks.JSONWebKeySet.BindAlgorithm]). A caller that runs further checks on
// the token calls [DeferredAlgorithmBinding.Commit] after its last check, so a
// token those checks refuse binds nothing.
func WithDeferredAlgorithmBinding(d *DeferredAlgorithmBinding) Option {
	return func(c *config) { c.deferredBinding = d }
}

// DeferredAlgorithmBinding holds the binding a [Validate] call made with
// [WithDeferredAlgorithmBinding] left for its caller to commit.
type DeferredAlgorithmBinding struct {
	keySet *jwks.JSONWebKeySet
	key    *jwks.JSONWebKey
	alg    string
}

// Commit binds the recorded key to the recorded algorithm. It does nothing
// when Validate recorded nothing (the token was refused).
func (d *DeferredAlgorithmBinding) Commit() error {
	if d.keySet == nil {
		return nil
	}
	return d.keySet.BindAlgorithm(d.key, d.alg)
}

// WithLogger enables server-side logging of claims-validator outcomes through
// logger: a rejection is logged at INFO with its structured reason, a
// programming error in a validator at ERROR. When unset (the default) the
// library logs nothing, keeping it quiet unless the application opts in.
func WithLogger(logger *slog.Logger) Option {
	return func(c *config) { c.logger = logger }
}
