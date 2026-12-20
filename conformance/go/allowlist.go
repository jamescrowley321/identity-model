package main

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
)

// reasonIssuerNotAllowed is recorded when the issuer a caller names (or an
// endpoint its discovery document lists) is outside RP_ALLOWED_ISSUER_ORIGINS;
// the harness then contacts nothing further.
const reasonIssuerNotAllowed = "issuer_not_allowed"

// allowAnyIssuer is the RP_ALLOWED_ISSUER_ORIGINS value that explicitly lifts
// the restriction (for a developer running the harness by hand).
const allowAnyIssuer = "*"

// issuerAllowlist is the set of issuer origins the harness may contact. The
// zero value allows none, so a harness built without one fails closed.
type issuerAllowlist struct {
	// anyIssuer is set only by the explicit "*" opt-in.
	anyIssuer bool
	origins   []string
}

// errAllowlistUnset is parseAllowedOrigins's refusal of an empty value.
var errAllowlistUnset = errors.New(
	"RP_ALLOWED_ISSUER_ORIGINS is required: comma-separated issuer origins (scheme://host[:port]), or * to allow any issuer")

// parseAllowedOrigins parses RP_ALLOWED_ISSUER_ORIGINS: a comma-separated list
// of origins (scheme://host[:port], a trailing "/" tolerated), or "*" alone to
// allow any issuer. An empty value is an error rather than "no restriction",
// and so is an entry with a path, query, fragment or user info, so a
// misconfiguration fails at start-up instead of silently allowing more.
func parseAllowedOrigins(raw string) (issuerAllowlist, error) {
	var a issuerAllowlist
	var wildcard bool
	for _, entry := range strings.Split(raw, ",") {
		entry = strings.TrimSpace(entry)
		switch entry {
		case "":
			continue
		case allowAnyIssuer:
			wildcard = true
			continue
		}
		u, err := url.Parse(entry)
		if err != nil {
			return issuerAllowlist{}, fmt.Errorf("RP_ALLOWED_ISSUER_ORIGINS entry %q: %w", entry, err)
		}
		if u.Scheme == "" || u.Host == "" || u.User != nil || (u.Path != "" && u.Path != "/") ||
			u.RawQuery != "" || u.Fragment != "" {
			return issuerAllowlist{}, fmt.Errorf("RP_ALLOWED_ISSUER_ORIGINS entry %q is not an origin (scheme://host[:port])", entry)
		}
		a.origins = append(a.origins, origin(u))
	}
	switch {
	case wildcard && len(a.origins) > 0:
		return issuerAllowlist{}, errors.New("RP_ALLOWED_ISSUER_ORIGINS: * cannot be combined with origins")
	case wildcard:
		return issuerAllowlist{anyIssuer: true}, nil
	case len(a.origins) == 0:
		return issuerAllowlist{}, errAllowlistUnset
	}
	return a, nil
}

// allows reports whether rawURL's origin is in the allowlist. The comparison
// is on the parsed scheme, host and port (case-insensitive, default port
// implied), never a string prefix, so "https://suite.example@evil.test" or
// "https://suite.example.evil.test" never match "https://suite.example". A URL
// with no scheme or host (a relative reference) never matches an origin.
func (a issuerAllowlist) allows(rawURL string) bool {
	if a.anyIssuer {
		return true
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme == "" || u.Host == "" || u.User != nil {
		return false
	}
	got := origin(u)
	for _, o := range a.origins {
		if o == got {
			return true
		}
	}
	return false
}

// defaultPorts are the ports a URL of each scheme implies when it names none
// (RFC 9110 §4.2), so "https://host:443" and "https://host" are one origin.
var defaultPorts = map[string]string{"https": "443", "http": "80"}

// origin is u's scheme://host[:port], lower-cased, with the scheme's default
// port (or an empty port) dropped.
func origin(u *url.URL) string {
	scheme := strings.ToLower(u.Scheme)
	host := strings.ToLower(u.Host)
	if port := u.Port(); port == "" || port == defaultPorts[scheme] {
		host = strings.TrimSuffix(strings.TrimSuffix(host, port), ":")
	}
	return scheme + "://" + host
}
