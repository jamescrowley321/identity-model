package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"log/slog"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/jamescrowley321/identity-model/go/pkg/discovery"
	"github.com/jamescrowley321/identity-model/go/pkg/idtoken"
	"github.com/jamescrowley321/identity-model/go/pkg/jwks"
	"github.com/jamescrowley321/identity-model/go/pkg/jwt"
	"github.com/jamescrowley321/identity-model/go/pkg/token"
	"github.com/jamescrowley321/identity-model/go/pkg/userinfo"
)

const (
	statusSuccess  = "success"
	statusError    = "error"
	statusConflict = "conflict"

	defaultScope = "openid profile email address phone"
	// maxPending bounds the authorization flows awaiting a callback; the runner
	// drives one module at a time, so older flows are abandoned.
	maxPending = 64
	// maxTests bounds the tests whose outcome and flow generation are kept;
	// the runner reads a module's result as soon as it finishes, so only the
	// most recent tests' outcomes are ever asked for.
	maxTests = 256
	// maxCallbackBody bounds a form_post authorization response; a real one
	// (code, state, maybe session_state) is far smaller.
	maxCallbackBody = 64 << 10
	// flowTimeout bounds the OP calls one request makes.
	flowTimeout = 60 * time.Second
)

// serverConfig is the harness's environment.
type serverConfig struct {
	// rpBaseURL is the browser-facing base: redirect_uri is <rpBaseURL>/callback.
	rpBaseURL string
	// opFacingBaseURL is the base the OP would use server-to-server, reported by
	// /health so a hosted run can check it.
	opFacingBaseURL string
	// logDir is RP_LOG_DIR ("" disables per-test log files).
	logDir string
	// httpClient makes every request to the OP.
	httpClient *http.Client
	// allowedIssuers is the set of issuer origins the harness contacts
	// (RP_ALLOWED_ISSUER_ORIGINS); the zero value allows none.
	allowedIssuers issuerAllowlist
}

// result is a module's recorded outcome, served by /results/{test_id}.
type result struct {
	TestID string `json:"test_id"`
	Status string `json:"status"`
	Error  string `json:"error,omitempty"`
}

// session is one authorization flow between /authorize and /callback.
type session struct {
	state        string
	nonce        string
	codeVerifier string
	issuer       string
	clientID     string
	clientSecret string
	redirectURI  string
	skipUserInfo bool
	flow         flowRef
	testName     string
	profile      string
	provider     *discovery.ProviderConfiguration
}

// flowRef names one flow of a test: the test_id and the generation /authorize
// or /discover gave it. Only the test's current generation may record an
// outcome, so a stale flow that finishes after a newer one started cannot write
// into its slot. Generations come from one server-wide counter, so a test
// evicted and later started again never reuses an earlier flow's generation.
type flowRef struct {
	testID string
	gen    uint64
}

type server struct {
	cfg serverConfig

	mu      sync.Mutex
	pending []*session
	// consumed is the most recent flows whose state a callback has already
	// used, so a replay is attributed to its own test.
	consumed []*session
	results  map[string]result
	// gens is each test's current flow generation, set by /authorize and
	// /discover from nextGen.
	gens    map[string]uint64
	nextGen uint64
	// tests is the tests in gens, oldest first, capped at maxTests.
	tests []string
	// lastTestID is the test of the most recent /authorize or /discover: a
	// rejection that carries no known state is filed under it, and logged to
	// that test's rp-log (lastProfile, lastTestName).
	lastTestID   string
	lastProfile  string
	lastTestName string
}

func newServer(cfg serverConfig) *server {
	return &server{cfg: cfg, results: map[string]result{}, gens: map[string]uint64{}}
}

func (s *server) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", s.health)
	mux.HandleFunc("GET /health", s.health)
	mux.HandleFunc("POST /clear-cache", s.clearCache)
	mux.HandleFunc("GET /discover", s.discover)
	mux.HandleFunc("GET /authorize", s.authorize)
	mux.HandleFunc("GET /callback", s.callback)
	mux.HandleFunc("POST /callback", s.callback)
	mux.HandleFunc("GET /results/{test_id}", s.getResult)
	return mux
}

func (s *server) logger(profile, test string) *slog.Logger {
	return newTestLogger(s.cfg.logDir, profile, test)
}

func (s *server) health(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{
		"status":             "ok",
		"service":            "conformance-rp-go",
		"op_facing_base_url": s.cfg.opFacingBaseURL,
	})
}

// clearCache drops the library's discovery and JWKS caches; the runner calls
// it before every module because the suite reconfigures the OP between them.
// Nothing else clears them, so the two logins of a key-rotation module share
// the JWKS cache.
func (s *server) clearCache(w http.ResponseWriter, _ *http.Request) {
	discovery.ClearCache()
	jwks.ClearCache()
	slog.Info("cleared discovery and JWKS caches")
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "cleared": []string{"discovery", "jwks"}})
}

func (s *server) getResult(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	res, ok := s.results[r.PathValue("test_id")]
	s.mu.Unlock()
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not_found"})
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// currentFlow returns testID's current flow.
func (s *server) currentFlow(testID string) flowRef {
	s.mu.Lock()
	defer s.mu.Unlock()
	return flowRef{testID: testID, gen: s.gens[testID]}
}

// startFlowLocked starts a new flow for testID, called with s.mu held. The new
// flow has no recorded outcome, so it cannot be read as an earlier flow's
// result, and a new generation, so the test's earlier flows can no longer
// record. It becomes the flow an unattributed rejection is filed under.
func (s *server) startFlowLocked(testID, profile, testName string) flowRef {
	s.lastTestID, s.lastProfile, s.lastTestName = testID, profile, testName
	if testID == "" {
		return flowRef{}
	}
	if _, known := s.gens[testID]; !known {
		s.tests = append(s.tests, testID)
		if len(s.tests) > maxTests {
			evicted := s.tests[0]
			s.tests = s.tests[1:]
			delete(s.gens, evicted)
			delete(s.results, evicted)
		}
	}
	delete(s.results, testID)
	s.nextGen++
	s.gens[testID] = s.nextGen
	return flowRef{testID: testID, gen: s.nextGen}
}

// record merges an outcome of flow f into its test's result. It reports false,
// recording nothing, when f is no longer the test's current flow.
func (s *server) record(f flowRef, status, reason, detail string) bool {
	if f.testID == "" {
		return true
	}
	res := result{TestID: f.testID, Status: status}
	if reason != "" {
		res.Error = reason + ": " + detail
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.gens[f.testID] != f.gen {
		return false
	}
	s.mergeLocked(res)
	return true
}

// mergeLocked records res, called with s.mu held. Outcomes of one flow merge
// rather than overwrite, so the verdict does not depend on arrival order: the
// first rejection stands over later ones, and a success together with a
// rejection, in either order, is a conflict (which the runner always fails),
// keeping the rejection's reason. /authorize clears the slot for a new flow.
func (s *server) mergeLocked(res result) {
	prior, ok := s.results[res.TestID]
	switch {
	case !ok:
		s.results[res.TestID] = res
	case prior.Status == statusConflict, prior.Status == res.Status:
		// Keep the first outcome: a conflict stays a conflict, the first
		// rejection stands, and a repeated success changes nothing.
	case prior.Status == statusSuccess:
		s.results[res.TestID] = result{TestID: res.TestID, Status: statusConflict,
			Error: res.Error + " (after a recorded success)"}
	default:
		s.results[res.TestID] = result{TestID: res.TestID, Status: statusConflict,
			Error: prior.Error + " (then a success in the same flow)"}
	}
}

// errIssuerNotAllowed is fetchProvider's refusal of an issuer outside the
// allowlist; classify maps it to reasonIssuerNotAllowed.
var errIssuerNotAllowed = errors.New("issuer origin is not in RP_ALLOWED_ISSUER_ORIGINS")

// fetchProvider runs discovery for issuer, matching the document's issuer
// exactly (OIDC Discovery 1.0 §4.3). An issuer outside a configured allowlist
// is refused before any request is made, and so is a document whose
// endpoints the harness would follow leave the allowlist.
func (s *server) fetchProvider(ctx context.Context, issuer string) (*discovery.ProviderConfiguration, error) {
	allowed := s.cfg.allowedIssuers
	if !allowed.allows(issuer) {
		return nil, errIssuerNotAllowed
	}
	provider, err := discovery.FetchConfiguration(ctx, issuer, discovery.WithHTTPClient(s.cfg.httpClient))
	if err != nil {
		return nil, err
	}
	for _, ep := range []struct{ name, url string }{
		{"authorization_endpoint", provider.AuthorizationEndpoint},
		{"token_endpoint", provider.TokenEndpoint},
		{"jwks_uri", provider.JWKSURI},
		{"userinfo_endpoint", provider.UserInfoEndpoint},
	} {
		// An absent endpoint is left to the step that needs it.
		if ep.url != "" && !allowed.allows(ep.url) {
			return nil, fmt.Errorf("discovered %s %q: %w", ep.name, ep.url, errIssuerNotAllowed)
		}
	}
	return provider, nil
}

// discover fetches and validates discovery only (Config RP discovery modules).
func (s *server) discover(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	// Each /discover is its own flow, so a retry is judged on its own outcome.
	s.mu.Lock()
	flow := s.startFlowLocked(q.Get("test_id"), q.Get("profile"), q.Get("test_name"))
	s.mu.Unlock()
	log := s.logger(q.Get("profile"), q.Get("test_name"))
	ctx, cancel := context.WithTimeout(r.Context(), flowTimeout)
	defer cancel()

	provider, err := s.fetchProvider(ctx, q.Get("issuer"))
	if err != nil {
		s.refuse(w, log, flow, classify(err, reasonDiscoveryFailed), err.Error())
		return
	}
	s.recordSuccess(log, flow)
	log.Info("ACCEPTED: discovery document fetched and validated", "issuer", provider.Issuer)
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "issuer": provider.Issuer})
}

// authorize starts an authorization code flow and redirects to the OP.
func (s *server) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	testID := q.Get("test_id")
	sess := &session{
		issuer:       q.Get("issuer"),
		clientID:     q.Get("client_id"),
		clientSecret: q.Get("client_secret"),
		redirectURI:  strings.TrimRight(s.cfg.rpBaseURL, "/") + "/callback",
		skipUserInfo: q.Get("skip_userinfo") == "true",
		testName:     q.Get("test_name"),
		profile:      q.Get("profile"),
	}
	log := s.logger(sess.profile, sess.testName)

	// The test's earlier flows' pending states stay known, so a late callback
	// of one is turned away as stale instead of being read as a forged state
	// against this flow.
	s.mu.Lock()
	sess.flow = s.startFlowLocked(testID, sess.profile, sess.testName)
	s.mu.Unlock()

	for _, flag := range []string{"fapi2", "jarm", "mtls", "signed_request", "use_request_uri"} {
		if q.Get(flag) == "true" {
			s.reject(w, log, sess.flow, reasonUnsupportedFlow, flag+" flows are not driven by this harness")
			return
		}
	}

	ctx, cancel := context.WithTimeout(r.Context(), flowTimeout)
	defer cancel()
	provider, err := s.fetchProvider(ctx, sess.issuer)
	if err != nil {
		s.refuse(w, log, sess.flow, classify(err, reasonDiscoveryFailed), err.Error())
		return
	}
	sess.provider = provider

	if err := sess.newSecrets(q.Get("use_pkce") == "true"); err != nil {
		s.refuse(w, log, sess.flow, reasonRPError, err.Error())
		return
	}
	params := url.Values{
		"response_type": {"code"},
		"client_id":     {sess.clientID},
		"redirect_uri":  {sess.redirectURI},
		"scope":         {defaultScope},
		"state":         {sess.state},
		"nonce":         {sess.nonce},
	}
	if scope := q.Get("scope"); scope != "" {
		params.Set("scope", scope)
	}
	if sess.codeVerifier != "" {
		params.Set("code_challenge", token.S256Challenge(sess.codeVerifier))
		params.Set("code_challenge_method", token.ChallengeMethodS256)
	}

	// The browser is sent only to an absolute https endpoint (OIDC Discovery
	// 1.0 §3: authorization_endpoint is an https URL), never a relative
	// reference resolved against the harness or a cleartext URL.
	authURL, err := url.Parse(provider.AuthorizationEndpoint)
	if err != nil || authURL.Scheme != "https" || authURL.Host == "" || authURL.User != nil {
		s.refuse(w, log, sess.flow, reasonMissingEndpoint,
			fmt.Sprintf("discovery has no absolute https authorization_endpoint (got %q)", provider.AuthorizationEndpoint))
		return
	}
	merged := authURL.Query()
	for k, v := range params {
		merged[k] = v
	}
	authURL.RawQuery = merged.Encode()

	s.addPending(sess)
	log.Info("ACCEPTED: discovery issuer matches; redirecting to OP", "issuer", sess.issuer)
	http.Redirect(w, r, authURL.String(), http.StatusFound)
}

// callback handles the authorization response: query string (GET) or
// form_post body (POST).
func (s *server) callback(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxCallbackBody)
	if err := r.ParseForm(); err != nil {
		s.rejectUnattributed(w, reasonCallbackParse, err.Error())
		return
	}
	form := r.Form
	// An authorization response parameter MUST NOT be repeated (RFC 6749 §3.1).
	if len(form["state"]) > 1 {
		s.rejectUnattributed(w, reasonCallbackParse, "state parameter is repeated")
		return
	}
	sess, replayed := s.takePending(form.Get("state"))
	if replayed != nil {
		// A second callback for a flow whose state is already used: refused
		// and logged to that flow's test, but not that flow's outcome, which
		// its first callback decides.
		detail := "state was already used by an earlier callback"
		s.logger(replayed.profile, replayed.testName).Error("REJECTED: "+reasonStateValidation,
			"detail", detail, "replayed", true, "generation", replayed.flow.gen)
		writeError(w, reasonStateValidation, detail)
		return
	}
	if sess == nil {
		s.rejectUnattributed(w, reasonStateValidation, "unknown or missing state")
		return
	}
	log := s.logger(sess.profile, sess.testName)
	if s.currentFlow(sess.flow.testID) != sess.flow {
		log.Warn("DISCARDED: callback of a superseded flow", "generation", sess.flow.gen)
		writeError(w, reasonStaleFlow, "a newer flow for this test has started")
		return
	}
	for _, name := range []string{"code", "error"} {
		if len(form[name]) > 1 {
			s.reject(w, log, sess.flow, reasonCallbackParse, name+" parameter is repeated")
			return
		}
	}

	if opErr := form.Get("error"); opErr != "" {
		s.reject(w, log, sess.flow, opErr, "OP returned an error response: "+form.Get("error_description"))
		return
	}
	code := form.Get("code")
	if code == "" {
		s.reject(w, log, sess.flow, reasonMissingCode, "authorization response has no code")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), flowTimeout)
	defer cancel()
	provider := sess.provider

	tokenOpts := []token.Option{token.WithHTTPClient(s.cfg.httpClient)}
	if sess.clientSecret != "" {
		// client_secret_basic is the library default (RFC 6749 §2.3.1).
		tokenOpts = append(tokenOpts, token.WithClientSecret(sess.clientSecret))
	}
	if sess.codeVerifier != "" {
		tokenOpts = append(tokenOpts, token.WithCodeVerifier(sess.codeVerifier))
	}
	tokens, err := token.AuthorizationCode(ctx, provider.TokenEndpoint, sess.clientID, code, sess.redirectURI, tokenOpts...)
	if err != nil {
		s.reject(w, log, sess.flow, classify(err, reasonTokenExchange), err.Error())
		return
	}
	// token_type is REQUIRED (RFC 6749 §5.1) and this RP only uses Bearer
	// tokens (RFC 6750); the type name is case-insensitive (RFC 6749 §7.1).
	if !strings.EqualFold(tokens.TokenType, "Bearer") {
		s.reject(w, log, sess.flow, reasonTokenExchange, fmt.Sprintf("token_type %q is not Bearer", tokens.TokenType))
		return
	}
	if tokens.IDToken == "" {
		s.reject(w, log, sess.flow, reasonIDTokenValidation, "token response has no id_token")
		return
	}

	keySet, err := jwks.FetchKeySet(ctx, provider.JWKSURI, jwks.WithHTTPClient(s.cfg.httpClient))
	if err != nil {
		s.reject(w, log, sess.flow, classify(err, reasonJWKSFailed), err.Error())
		return
	}
	claims, err := idtoken.ValidateIDToken(ctx, tokens.IDToken, keySet,
		idtoken.WithIssuer(sess.issuer),
		idtoken.WithClientID(sess.clientID),
		// azp rules (§3.1.3.7 steps 4-5): a multi-audience token must carry
		// an azp, and a present azp must be this client.
		idtoken.WithAZPValidation(),
		idtoken.WithNonce(sess.nonce),
		// The suite's static clients register no id_token_signed_response_alg,
		// so the ID Token must be RS256 (OIDC Registration §2).
		idtoken.WithAllowedAlgorithms("RS256"),
		// A token-endpoint ID Token may omit at_hash (§3.1.3.6); a present one
		// must match the access token (§3.3.2.11).
		idtoken.WithAccessToken(tokens.AccessToken),
		idtoken.WithAccessTokenIssuedWithIDToken(false),
	)
	if err != nil {
		s.reject(w, log, sess.flow, classify(err, reasonIDTokenValidation), err.Error())
		return
	}
	log.Info("ACCEPTED: id_token validated (signature, iss, aud, iat, exp, sub, nonce)", "sub", claims.Subject)

	var userClaims map[string]any
	if !sess.skipUserInfo && provider.UserInfoEndpoint != "" && tokens.AccessToken != "" {
		info, err := userinfo.Fetch(ctx, provider.UserInfoEndpoint, tokens.AccessToken,
			userinfo.WithHTTPClient(s.cfg.httpClient),
			userinfo.WithSubjectValidation(claims.Subject),
		)
		if err != nil {
			s.reject(w, log, sess.flow, classify(err, reasonUserInfoValidation), err.Error())
			return
		}
		userClaims = info.Claims()
		log.Info("ACCEPTED: UserInfo fetched; sub matches the id_token")
	}

	if !s.recordSuccess(log, sess.flow) {
		writeError(w, reasonStaleFlow, "a newer flow for this test started before this one finished")
		return
	}
	log.Info("ACCEPTED: authentication successful", "issuer", sess.issuer, "sub", claims.Subject)
	writeSuccess(w, claims, userClaims)
}

// recordSuccess records flow f's success, logging when f is stale and the
// success is discarded.
func (s *server) recordSuccess(log *slog.Logger, f flowRef) bool {
	if s.record(f, statusSuccess, "", "") {
		return true
	}
	log.Warn("DISCARDED: success of a superseded flow", "generation", f.gen)
	return false
}

// recordError records flow f's rejection, logging when f is stale.
func (s *server) recordError(log *slog.Logger, f flowRef, reason, detail string) {
	log.Error("REJECTED: "+reason, "detail", detail)
	if !s.record(f, statusError, reason, detail) {
		log.Warn("DISCARDED: rejection of a superseded flow", "generation", f.gen)
	}
}

// reject records a rejection the RP decided and answers 400.
func (s *server) reject(w http.ResponseWriter, log *slog.Logger, f flowRef, reason, detail string) {
	s.recordError(log, f, reason, detail)
	writeError(w, reason, detail)
}

// refuse records a flow the RP deliberately refused (discovery failure, issuer
// mismatch, missing endpoint) and answers 502.
func (s *server) refuse(w http.ResponseWriter, log *slog.Logger, f flowRef, reason, detail string) {
	s.recordError(log, f, reason, detail)
	writeJSON(w, http.StatusBadGateway, map[string]string{"error": reason, "detail": detail})
}

// rejectUnattributed handles a rejection with no usable session (a state the
// harness never issued, or none). It is filed under the most recent flow's test and merged like any
// other outcome, so it never turns that test's verdict into a pass: nothing
// recorded → the rejection; a rejection recorded → the first stands; a success
// recorded, before or after → conflict.
func (s *server) rejectUnattributed(w http.ResponseWriter, reason, detail string) {
	s.mu.Lock()
	testID, profile, testName := s.lastTestID, s.lastProfile, s.lastTestName
	if testID != "" {
		s.mergeLocked(result{TestID: testID, Status: statusError, Error: reason + ": " + detail})
	}
	s.mu.Unlock()
	s.logger(profile, testName).Error("REJECTED: "+reason, "detail", detail, "unattributed", true)
	writeError(w, reason, detail)
}

func (s *server) addPending(sess *session) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pending = append(s.pending, sess)
	if len(s.pending) > maxPending {
		s.pending = s.pending[len(s.pending)-maxPending:]
	}
}

// takePending removes and returns the pending flow whose state equals state,
// moving it to the consumed flows. When no pending flow matches, it returns
// the consumed flow whose state equals state as replayed (a replay), or two
// nils (a state never issued). Every state is compared in constant time, with
// no early exit, so the comparison leaks nothing about a guessed state.
func (s *server) takePending(state string) (sess, replayed *session) {
	s.mu.Lock()
	defer s.mu.Unlock()
	match := matchState(s.pending, state)
	if match < 0 {
		if used := matchState(s.consumed, state); used >= 0 {
			return nil, s.consumed[used]
		}
		return nil, nil
	}
	sess = s.pending[match]
	s.pending = append(s.pending[:match], s.pending[match+1:]...)
	s.consumed = append(s.consumed, sess)
	if len(s.consumed) > maxPending {
		s.consumed = s.consumed[len(s.consumed)-maxPending:]
	}
	return sess, nil
}

// matchState returns the index of the session in sessions whose state equals
// state, or -1, comparing every one in constant time.
func matchState(sessions []*session, state string) int {
	match := -1
	for i, p := range sessions {
		if subtle.ConstantTimeCompare([]byte(p.state), []byte(state)) == 1 {
			match = i
		}
	}
	return match
}

// newSecrets generates the flow's state and nonce, and a PKCE code verifier
// when pkce is set.
func (sess *session) newSecrets(pkce bool) error {
	var err error
	if sess.state, err = randomToken(); err != nil {
		return err
	}
	if sess.nonce, err = randomToken(); err != nil {
		return err
	}
	if pkce {
		if sess.codeVerifier, err = token.GenerateCodeVerifier(); err != nil {
			return err
		}
	}
	return nil
}

// randomToken returns 32 bytes from crypto/rand, base64url-encoded.
func randomToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generate random value: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(body); err != nil && !errors.Is(err, http.ErrHandlerTimeout) {
		slog.Warn("write response", "error", err)
	}
}

// Pages are rendered with html/template: every value may come from the OP, so
// all of it is escaped.
var (
	errorTmpl = template.Must(template.New("error").Parse(
		`<h1>Rejected</h1><p>{{.Reason}}: {{.Detail}}</p>`))
	successTmpl = template.Must(template.New("success").Parse(
		`<h1>Authentication Successful</h1><p>Subject: {{.Subject}}</p><p>Issuer: {{.Issuer}}</p>` +
			`{{if .UserInfo}}<h2>UserInfo Claims</h2>{{range .UserInfo}}<p>{{.Name}}: {{.Value}}</p>{{end}}{{end}}`))
)

type claimLine struct {
	Name  string
	Value string
}

func writeHTML(w http.ResponseWriter, status int, tmpl *template.Template, data any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	if err := tmpl.Execute(w, data); err != nil {
		slog.Warn("write response", "error", err)
	}
}

func writeError(w http.ResponseWriter, reason, detail string) {
	writeHTML(w, http.StatusBadRequest, errorTmpl, map[string]string{"Reason": reason, "Detail": detail})
}

// writeSuccess shows the validated ID Token and UserInfo claims (the suite's
// scope-userinfo-claims module looks for the RP displaying them).
func writeSuccess(w http.ResponseWriter, claims *jwt.Claims, userClaims map[string]any) {
	lines := make([]claimLine, 0, len(userClaims))
	for k, v := range userClaims {
		lines = append(lines, claimLine{Name: k, Value: fmt.Sprint(v)})
	}
	sort.Slice(lines, func(i, j int) bool { return lines[i].Name < lines[j].Name })
	writeHTML(w, http.StatusOK, successTmpl, map[string]any{
		"Subject": claims.Subject, "Issuer": claims.Issuer, "UserInfo": lines,
	})
}
