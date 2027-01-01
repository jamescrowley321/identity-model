# What 5.0 carries, and the switches

**Status: approved by the owner on 2026-12-27.** [`design.md`](design.md) says where each thing
lives and why. Neither document describes the code or lists signatures: running tests and
conformance plans are the source of truth, and each story settles its own signatures in its issue
and pull request.

## The stance

1. **The specification is the default.** Every check a specification requires of a client or
   a resource server is on unless the caller turns it off.
2. **The caller can turn a check off**, with a named switch, one check at a time. The library
   does not decide that a check cannot be relaxed.
3. **Where a specification leaves a choice to the application, the default is the strict
   reading**, and the caller relaxes it.
4. **A result says what was skipped**, so a relaxed check is visible to the code that reads it.

Three checks have no switch: signature verification; `alg: none` never accepted; the algorithm
must be in the caller's allowed set. Without these a token is not validated at all. The check
that a bound token comes with its proof or certificate was a candidate for this list; it has a
switch like the others (owner, 2026-12-27).

## What goes in which release

- **5.0**: anything that changes a default, a signature, or how a failure arrives. Doing it
  later would break callers.
- **Later, in a minor release**: anything that only adds: a function, a type, an optional
  field, an opt-in.
- A specification MUST the library does not enforce today is a default change, so 5.0. A
  SHOULD, or hardening of our own, is added later as an opt-in.

## The switches

Each is on by default. "Off" is what a caller gets by turning it off.

| Switch | Off means | The rule it enforces |
|---|---|---|
| `require_https` (on the HTTP client) | Plain-http addresses are accepted | RFC 7009 §2: "Clients MUST verify that the URL is an HTTPS URL." RFC 9126 §2, RFC 8414 §3, OIDC Core §3.1.3 say the same of their endpoints |
| `allow_http_on_loopback` (on the HTTP client, default off) | The narrower relaxation: http only to `127.0.0.1`, `[::1]`, `localhost` | Same rules; for local test servers |
| `check_state` | `state` is not compared at the callback | RFC 6749 §10.12: "The client MUST implement CSRF protection for its redirection URI." |
| `check_iss` | The callback's `iss` is neither required nor compared | RFC 9207 §2.4: "clients MUST reject the authorization response and MUST NOT proceed" |
| `check_nonce` | The ID Token's `nonce` is not compared | OIDC Core §3.1.3.7: "a nonce Claim MUST be present and its value checked" |
| `require_signed_response` | A plain response is parsed although a signed one was requested | FAPI 2.0 Message Signing §5.4.2 "shall verify signed authorization responses". No sentence in JARM itself was found |
| `code_challenge_method` (default `S256`) | `plain`, stated by the caller | RFC 7636 §4.2: "If the client is capable of using "S256", it MUST use "S256"" |
| `if_bearer` (default `reject`) | `accept`: a Bearer answer to a DPoP request is returned, marked not bound | RFC 9449 §5: "The client MUST discard the response in this case if this protection is deemed important" |
| `check_token_type` | Any non-empty `token_type` is returned | RFC 6749 §7.1: "The client MUST NOT use an access token if it does not understand the token type." |
| `check_token_kind` | An ID Token, access token or Logout Token is not told apart by `typ` and `events` | RFC 8725 §3.12: validation rules "MUST be written such that they are mutually exclusive" |
| `check_issuer` | `iss` is not compared | OIDC Core §3.1.3.7: "MUST exactly match the value of the iss (issuer) Claim" |
| `check_audience` | `aud` is not compared | RFC 9068 §4: "MUST be rejected if "aud" does not contain a resource indicator of the current resource server" |
| `strict_logout_claims` | An empty `sub` or `sid` and any event value pass | Back-Channel Logout §2.4: "MUST contain either a sub or a sid Claim" |
| `validate_issuer` (discovery) | The document's `issuer` is not compared with the one asked for | OIDC Discovery §4.3: "MUST be identical to the Issuer URL" |
| `one_algorithm_per_key` | A key without `alg` is limited only by the allowed set | RFC 8725 §3.1: "each key MUST be used with exactly one algorithm" |
| `check_token_binding` | A token that carries a binding is accepted without its proof or certificate | RFC 8705 §3: "MUST verify that the certificate matches". With it off, whoever steals a bound token can use it |
| `validate_uris` | `redirect_uri` and `resource` are sent as given | RFC 6749 §3.1.2: "MUST be an absolute URI" |
| `validate_extra_params` | `extra_params` pass through unchecked | OIDC Core §6: "the other MUST NOT be used in the same request" |
| `require_nonce` | A request for an ID Token from the authorization endpoint is built without `nonce` | OIDC Core §3.2.2.1 |
| `refuse_duplicate_parameters` | The first value of a repeated callback parameter is used | RFC 6749 §3.1: "Request and response parameters MUST NOT be included more than once" |
| `refuse_private_keys` | A key set with private keys in it is used, public parts only | No MUST; kept in 5.0 by the owner. The server has disclosed a key |
| `validate_code_verifier` | A PKCE verifier is sent as given | RFC 7636 §4.1: 43 to 128 characters of the unreserved set |
| `validate_registration_metadata` | A registration request is sent as given | RFC 7591 §2: `jwks` and `jwks_uri` "MUST NOT both be present" |

Also switches, all on by default (2026-12-27): `check_times` (`exp`, `iat`, `nbf`),
`check_required_claims`, `check_hashes` (`at_hash` in the flow), `check_sub` (UserInfo),
`refuse_internal_endpoints` (metadata), `require_pkce` (a public client's code exchange),
`check_response_mode` (`query` with a token in the authorization response) and
`check_request_object` (the URL's values against the request object's claims).

A client configuration that states the FAPI 2.0 profile and turns off a check the profile
requires is a configuration error.

Other defaults: `if_bearer` is `reject`; the callback parser's `response_mode` is `query`, the
specifications' named default; the two `*_issued_with_id_token` flags are `true`; a DPoP proof's
maximum age is 60 seconds; and `required_binding` is `none`, because no specification makes a
resource server demand bound tokens.

Inputs that stay required because no default can exist: the expected `audience`, `issuer` and
`client_id` on validation, `nonce` (a per-request value, or an explicit null), an assertion's
`audience` and `algorithm`, the `algorithm` of a request object, `cache`, a resource server's
replay cache, and `scope` on an authorization request (null leaves it out).

## Where the rule is not followed

Approved with this document on 2026-12-27.

1. **The authorization code flow stays in 5.0**, though by the rule a new function is
   additive. The fastapi package's login is rebuilt on it, and that rebuild is the breaking
   part. The form-post entry point comes with it.
2. **A success response missing what the caller came for is fixed in 5.0 as a defect**: a
   device poll answering `{}`, introspection with a non-boolean `active`, a callback with
   neither a code nor an error. The MUST binds the server, so the rule says "later opt-in",
   but an opt-in to reject an empty success makes no sense.
3. **`profile` on access token validation defaults to `generic`, not `rfc9068`.** RFC 9068
   binds a resource server only when its authorization server issues that format. On by
   default it would refuse every access token not typed `at+jwt`. It is one of the four
   exceptions to the strict reading that `design.md` 4.10 lists.
4. **A signed request by value sends `client_id` beside it, and `scope` and `response_type`
   when the caller gives them** (owner, 2026-12-27). RFC 9101 §5 needs `client_id` only; OIDC
   Core §6.1 asks an OpenID Connect request for the other two. A pushed request sends only
   `client_id` and `request_uri` (RFC 9126 §4).
5. **Discovery: a configured issuer that is ignored, and omitted metadata members reading as
   null, are fixed in 5.0.** Neither works as a later opt-in.
6. **A retry that resends a once-only signed assertion is a bug fix**, shipped in any patch.
7. **`max_future_seconds` for a DPoP proof defaults to 30, not 0.** Accepting
   a near-future timestamp is a MAY that exists for clock skew; 0 would fail real clients.
8. **`scope` keeps no default** (RFC 6749 §3.3: omitting it is allowed). Removing
   the `openid` default is a default change, so it belongs in 5.0 or never.

## The algorithm policy is in 5.0

Added by the owner on 2026-12-27. Fixed algorithm lists are replaced by one policy value
(`design.md` 4.5, identity-brain#191). It changes public signatures, so adding it later would
break callers. The default set of algorithms does not change.

## What leaves 5.0

- **New capability, later:** `client_secret_jwt`; DPoP on device and token exchange; the logout flow (`build_end_session_url` and `validate_post_logout_state`
  stay); reading the `Authorization` header and building challenges in the library
  (identity-model#1089); refresh and device flows.
- **Hardening with no MUST behind it**, dropped or a later opt-in: the period rule for
  private-use redirect schemes, URI strictness beyond the grammar, the leeway cap, enforcing
  `key_ops`, refusing the implicit grant and http redirect URIs, the logout request refusals,
  refusing a fragment on an endpoint address, checking `scope` syntax. A builder that joins a
  query to an endpoint drops the endpoint's fragment, so the query is not hidden behind it.
- **Stays, because the two-field split changes its signatures anyway:** the FAPI validators
  and profile.

**Kept in 5.0 by the owner, 2026-12-27**, although the rule would allow them later:

1. Verifying a signed UserInfo response in the library.
2. Checking a PKCE verifier's length and characters (identity-model#1337).
3. Refusing a duplicated callback parameter.
4. Refusing a key set that carries private keys.

**Added to 5.0 by the owner, 2027-01-01**, so that every FAPI 2.0 client combination the owner
claimed (identity-model#1329) can run:

1. DPoP on client credentials requests (RFC 9449 section 5), and the FAPI 2.0 client credentials
   plans (identity-model#1410).
2. RFC 8414's shorter list of required members, only when the caller asks for the RFC 8414
   location, and the `plain_oauth` plans (identity-model#1409). The OpenID location does not change.

Also in 5.0, for certification: `authorization_details` (identity-model#220), and WebFinger
discovery and an opt-in unsigned request object (identity-model#1330).

## Not established

- No sentence was found that names a default algorithm for a client assertion or a request
  object, nor one in JARM that tells a client to refuse a plain response.
- That the certified conformance plans pass with every switch at its default is expected and has
  not been run. If one fails, the owner decides what changes; a plan does not override a default
  set here.
