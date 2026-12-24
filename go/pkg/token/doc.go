// Package token is a token endpoint client for the OAuth 2.0 client
// credentials and authorization code grants, including PKCE.
//
// [ClientCredentials] performs the client credentials grant (RFC 6749 §4.4),
// authenticating with client_secret_basic (default) or client_secret_post
// (RFC 6749 §2.3). [AuthorizationCode] performs the authorization code grant
// (RFC 6749 §4.1.3) for public clients, with optional PKCE via
// [WithCodeVerifier]. [GenerateCodeVerifier] and [S256Challenge] implement the
// PKCE transform (RFC 7636 §4.1–4.2). [AuthorizationURL] builds the
// authorization request URL (RFC 6749 §4.1.1, OIDC Core 1.0 §3.1.2.1,
// RFC 7636 §4.3) and [ValidateState] checks the callback state in constant
// time (RFC 6749 §10.12). [TokenExchange] performs the token
// exchange grant (RFC 8693) for impersonation and delegation flows, with the
// exchange parameters supplied via [WithActorToken], [WithResource],
// [WithAudience], and [WithRequestedTokenType] and the TokenType* type URIs.
//
// Successful responses decode into a typed [TokenResponse] (RFC 6749 §5.1,
// plus RFC 8693 §2.2 issued_token_type for token exchange); error responses
// decode into a typed [TokenError] (RFC 6749 §5.2). Requests are customised
// with the functional With* options.
//
// Behavioural contract: spec/vectors/client-credentials.json (CC-001..006),
// spec/vectors/authorization-code.json (ACG-001..005, ACG-007..009), and
// spec/vectors/token-exchange.json (EXCH-001..006); see also
// spec/capabilities.md.
package token
