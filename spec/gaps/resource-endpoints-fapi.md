# Gap table: introspection, revocation, UserInfo, resource-server binding checks and the rest of FAPI 2.0

Rule-by-rule comparison of what the specifications require at the introspection, revocation
and UserInfo endpoints, of a resource server that checks DPoP and certificate-bound tokens,
and of the FAPI 2.0 rules the first two tables did not reach, against what `release/v5` does
and against the API design (`spec/design.md`, sections 4.1, 4.4, 4.7 and 4.10;
identity-brain#186, step 2). This document changes no code and proposes none.

| | |
|---|---|
| Measured | 2026-12-24 |
| Python read at | `release/v5` commit `4ec3b73802fc896a4c9e8b7841e91d706c2836e4` |
| Rules from | codecite corpus `identity`, indexed 2026-12-05T20:04:53Z (19.1 days old on the day of measurement; 59 sources). `codecite corpora` reports it stale only because the indexed identity-model checkout moved; the specification documents are pinned by content hash and every citation below carries that pin |
| Languages | Python only. Go and Rust were not examined |

**Scope.** Token introspection (RFC 7662) and its JWT response (RFC 9701); token revocation
(RFC 7009); the UserInfo request, response and its `sub` check (OpenID Connect Core 5.3);
bearer token usage and the `WWW-Authenticate` challenge as a resource server (RFC 6750); what
a resource server does with a DPoP proof and a certificate-bound token (RFC 9449, RFC 8705);
and the FAPI 2.0 Security Profile and Message Signing rules not already listed.

Two tables exist (each in its own pull request into `release/v5` on the day of measurement)
and are cited, not repeated:
`spec/gaps/client-auth-token-binding.md` (client authentication, DPoP
proof creation, the twelve checks of RFC 9449 section 4.3, RFC 8705 section 3, FAPI 2.0
section 5.3.3.1 items 1 to 3 and 5 to 8) and
`spec/gaps/authorization-callback.md` (FAPI 2.0 section 5.3.3.2 items 4
and 5, section 5.3.3.1 items 4 and 12, JARM). A rule they list appears here only where this
work measured something they did not.

Every document asked for is in the corpus. Three section numbers in the request did not match
it: the FAPI 2.0 Security Profile has no section 5.6 (the last is 5.5, a comparison table with
FAPI 1.0); its resource-server rules are section 5.3.4 and its client rules 5.3.3, not 5.3.2
(authorization servers); and its TLS rules are section 5.2, not 5.4. RFC 9701 section 5
defines what the server puts in the response; no section of it tells the resource server to
validate (see "Where codecite fell short").

**How to read the tables.**

- *Citation* is the pinned citation exactly as codecite prints it. A rule has no identifier of
  its own, so a row is the citation plus the rule's words.
- *Strength* is the keyword in the text. `prose` means the rule is written without an uppercase
  BCP 14 keyword and was found by reading the section. FAPI 2.0 writes `shall` in lower case.
- *Owner* is the layer the design assigns: **protocol** (decidable from one call's arguments),
  **flow** (needs a value from an earlier step, or decides whom to trust), **caller** (the
  application or its middleware: storage, deployment, HTTP requests and responses),
  **not ours** (a rule for the authorization server), **no owner** (neither the design nor the
  code places it). A FAPI rule the profile object checks says *flow (profile)*.
- *Today* is one of **met**, **not met**, **caller** (met only if the caller remembers to), or
  **cannot tell**. `(run)` means the behaviour was confirmed by running a throwaway
  `uv run python` check on the commit above; everything else was read, not run.
- Paths: `core/` is `py/src/py_identity_model/core/`, `sync/` is
  `py/src/py_identity_model/sync/`; `middleware.py`, `websocket.py`, `options.py`,
  `dependencies.py` and `login.py` are in
  `py/packages/fastapi-identity-model/fastapi_identity_model/`.

**Tally.** 107 rows: 50 protocol, 22 caller, 18 not ours, 13 flow and 4 with no owner, counted
by the first owner named in a row.

## RFC 7662

| Citation | Rule | Strength | Owner | Today | Differs from the design |
|---|---|---|---|---|---|
| `rfc7662@sha256:8c36ce524621#section-2` | The introspection endpoint MUST be protected by a transport-layer security mechanism | MUST | protocol: the scheme of the address is an argument of the call | **not met**: an `http` address is accepted and the token and the client secret are posted to it (run) | None; no check exists to move |
| `rfc7662@sha256:8c36ce524621#section-4` | The client or protected resource MUST perform a TLS server certificate check | MUST | protocol | **met** as read: verification is httpx's default and only the CA bundle can be changed (`core/mtls.py:193-195`, `HTTPConfig.ca_bundle`). Not run | None |
| `rfc7662@sha256:8c36ce524621#section-2.1` | The request is an HTTP POST with `application/x-www-form-urlencoded` parameters | prose | protocol | **met** (`sync/introspection.py:88-91`, `core/introspection_logic.py:46`) | None |
| `rfc7662@sha256:8c36ce524621#section-2.1` | `token` is REQUIRED | REQUIRED | protocol | **met**: an empty token is refused when the request is built, with `InvalidArgumentError` (`core/models.py:1197-1200`) | None |
| `rfc7662@sha256:8c36ce524621#section-2.1` | `token_type_hint` is OPTIONAL; the protected resource MAY pass it | MAY, OPTIONAL | protocol | **met**: sent when set, any string (`core/introspection_logic.py:43-44`) | None |
| `rfc7662@sha256:8c36ce524621#section-2.1` | The call is authorized by client authentication or by a separate access token | prose | protocol | Client authentication: **met**, through the shared function (`core/introspection_logic.py:51`; see the client authentication table). A separate bearer token for the call cannot be expressed: the request has no field for it (`core/models.py:1188-1195`). With `private_key_jwt` the assertion is built once, so a backoff retry resends the same assertion with the same `jti` (run). A blank `client_secret` is sent as HTTP Basic here and dropped by revocation (run) | None |
| `rfc7662@sha256:8c36ce524621#section-2.1` | The endpoint MUST require some form of authorization; an unlocatable token SHOULD be reported as not active | MUST, SHOULD | not ours | — | — |
| `rfc7662@sha256:8c36ce524621#section-2.2` | `active` is REQUIRED and is a boolean | REQUIRED | protocol: a response without it is not well-formed | **not met** for a plain JSON response: `{"sub": "x"}` and `{"active": "true"}` are both `is_successful=True` (`core/response_processors.py:731-741`) (run). The signed path requires a boolean (`core/introspection_jwt.py:202-208`), and `check_introspection_binding` accepts only `active is True` (`core/token_binding.py:348-349`) (run) | Two parsers, two answers; a malformed message reads as success |
| `rfc7662@sha256:8c36ce524621#section-2.2` | The other members (`scope`, `client_id`, `username`, `token_type`, `exp`, `iat`, `nbf`, `sub`, `aud`, `iss`, `jti`) are OPTIONAL | OPTIONAL | protocol | **met**: the response is an untyped `dict` (`core/models.py:1240`). identity-model#772 asks for typed members | None |
| `rfc7662@sha256:8c36ce524621#section-2.2` | For an inactive, unknown or forbidden token the server MUST answer `active` false, and SHOULD NOT add more | MUST, SHOULD NOT | not ours | — | — |
| `rfc7662@sha256:8c36ce524621#section-2.3` | Invalid credentials are answered with HTTP 401, as RFC 6749 section 5.2 or RFC 6750 section 3 describe | prose | protocol: the server said no, so a response with an error kind (design 4.4) | **not met**: the failure is returned with `error_kind=None`; `error` and `error_description` are not parsed; the message carries the whole response body as a bytes literal (`core/response_processors.py:743-747`) (run). A network failure has no kind either (`core/error_handlers.py:246-258`) | Design 4.4: every endpoint has a kind |
| `rfc7662@sha256:8c36ce524621#section-2.3` | A well-formed query about an inactive token is not an error; the server MUST answer `active` false | MUST | protocol | **met**: a 200 with `active` false is `is_successful=True`. The resource-server helper then raises `IntrospectedTokenError` (`INACTIVE`) (`core/token_binding.py:348-349`) (run) | Design 4.4 has no row for "the server answered, and the answer is that the token is no good"; see the design points |
| `rfc7662@sha256:8c36ce524621#section-4` | The authorization server MUST perform all applicable checks of the token's state (expiry, not-before, revocation, signature, audience) | MUST | not ours | The library does not repeat them: a response with `active` true and an `exp` in the past passes `check_introspection_binding` (run) | — |
| `rfc7662@sha256:8c36ce524621#section-4` | The server MUST authenticate protected resources and MUST support TLS 1.2 | MUST | not ours | — | — |
| `rfc7662@sha256:8c36ce524621#section-4` | A protected resource MAY cache the response; it MUST NOT be cached beyond its `exp` | MUST NOT, MAY | caller | **caller**: the library caches no introspection response | None |

## RFC 9701

| Citation | Rule | Strength | Owner | Today | Differs from the design |
|---|---|---|---|---|---|
| `rfc9701@sha256:6210addcc742#section-4` | A JWT response is requested with `Accept: application/token-introspection+jwt` | prose | protocol | **met** when `signed_response` is set (`core/introspection_logic.py:47-49`) (run) | None |
| `rfc9701@sha256:6210addcc742#section-4` | The authorization server MUST authenticate the caller | MUST | not ours | — | — |
| `rfc9701@sha256:6210addcc742#section-5` | The response has `Content-Type: application/token-introspection+jwt` and the `typ` header `token-introspection+jwt` | prose | protocol | **met**: both are checked; a JSON answer to a signed request is refused (`core/introspection_jwt.py:105-111`, `:141-144`) (run). The refusal is a returned response with `error_kind`, not an exception (`:264-265`) | Returned, where design 4.4 and section 7 say raise |
| `rfc9701@sha256:6210addcc742#section-5` | The JWT MUST include `iss` (the issuer URL), `aud` (identifying the resource server), `iat` and `token_introspection` | MUST | protocol: the expected issuer, audience and keys are arguments | **met**: `iss` equals the expected issuer, `aud` is or contains `client_id`, `iat` is present and not in the future, `token_introspection` is an object with a boolean `active` (`core/introspection_jwt.py:169-208`) (run). Each failure is returned, not raised (run) | Same as above |
| `rfc9701@sha256:6210addcc742#section-5` | `aud` MUST identify the resource server receiving the response | MUST | protocol | **met** only when the server names the resource server by its `client_id`: the expected audience is fixed to `request.client_id` (`core/introspection_jwt.py:180`). The RFC's own example uses a resource URL, which is refused (run, with another value) | None |
| `rfc9701@sha256:6210addcc742#section-5` | `iat` MUST be the time the response was created | MUST | not ours | A response whose `iat` is ten years old is accepted (run). No rule read here sets a maximum age for the client | — |
| `rfc9701@sha256:6210addcc742#section-5` | For an inactive token the server MUST set `active` false and MUST NOT include other members | MUST, MUST NOT | not ours | A verified response with `active` false and other members is returned as it is (run) | — |
| `rfc9701@sha256:6210addcc742#section-5` | The JWT SHOULD NOT include `sub` and `exp` | SHOULD NOT | protocol: must not require them | **met**: neither is required (run); an `exp` that is present and past refuses the response (run) | None |
| `rfc9701@sha256:6210addcc742#section-5` | The JWT is cryptographically secured as RFC 7519 specifies | prose | protocol | **met**: asymmetric algorithms only, `none` and `HS*` refused, the key found by `kid` (`core/introspection_jwt.py:121-150`, `:258`, `core/models.py:1153-1164`). In discovery mode the call also fetches the discovery document and the keys, through the process-wide default cache when none is passed (`sync/introspection.py:53-74`, `sync/token_validation.py:74-75`) | Fixed default list (design 4.5). A protocol call that reaches two more endpoints and a default cache (design 4.1; section 7 removes the default cache) |
| `rfc9701@sha256:6210addcc742#section-5` | A signed and encrypted response MUST be a Nested JWT | MUST | no owner | **not supported**: there is no decryption key to pass (`core/models.py:1127-1131`); a five-part body is refused as `MALFORMED` (run) | The design does not mention encrypted responses |
| `rfc9701@sha256:6210addcc742#section-5` | The server SHOULD narrow `scope`, MUST have a legal basis for the data, MUST refuse unauthenticated requests with 400 | MUST, SHOULD | not ours | — | — |
| `rfc9701@sha256:6210addcc742#section-8.1` | Resource servers MUST check the `typ` header of JWT access tokens | MUST | protocol | **met** as read: `validate_token` refuses a JWT typed as an introspection response or a logout token (`core/token_validation_logic.py:342-365`; identity-model#1156) | None |
| `rfc9701@sha256:6210addcc742#section-8.1` | Resource servers MUST additionally apply the countermeasures against access token replay of RFC 9700 | MUST | caller: the resource server's policy | **caller**: sender constraint is required only when `required_binding` is set, and its default is none (`core/models.py:1996`) | A silent default for a security choice (design 4.10) |

## RFC 7009

| Citation | Rule | Strength | Owner | Today | Differs from the design |
|---|---|---|---|---|---|
| `rfc7009@sha256:af01723527d5#section-2` | Clients MUST verify that the revocation endpoint URL is an HTTPS URL | MUST | protocol | **not met**: an `http` address is accepted and the token and client secret are posted to it (run) | None; no check exists to move |
| `rfc7009@sha256:af01723527d5#section-2` | The request is an HTTP POST | prose | protocol | **met** (`sync/revocation.py:30-33`) | None |
| `rfc7009@sha256:af01723527d5#section-2.1` | `token` is REQUIRED, form-encoded in the body | REQUIRED | protocol | **met**: an empty token is refused when the request is built (`core/models.py:1589-1592`, `core/revocation_logic.py:31-35`) | None |
| `rfc7009@sha256:af01723527d5#section-2.1` | `token_type_hint` is OPTIONAL; clients MAY pass it | MAY, OPTIONAL | protocol | **met** (`core/revocation_logic.py:32-33`) | None |
| `rfc7009@sha256:af01723527d5#section-2.1` | The client also includes its authentication credentials, as RFC 6749 section 2.3 describes | prose | protocol | **met**, through the shared function (`core/revocation_logic.py:43`). A blank or whitespace-only secret is dropped here and the request goes out as a public client's (`:37-42`) (run); introspection sends the same secret as HTTP Basic (run). With `private_key_jwt` a backoff retry resends the same assertion and `jti` (run) | Two endpoints, two answers to "is there a secret" |
| `rfc7009@sha256:af01723527d5#section-2.1` | The server validates the credentials, checks the token was issued to this client, invalidates it, and SHOULD invalidate related access tokens | SHOULD, prose | not ours | — | — |
| `rfc7009@sha256:af01723527d5#section-2.1` | Clients must not try to use the token after an HTTP 200 | prose (lower-case `must`) | caller: where the token is stored | **caller** | None |
| `rfc7009@sha256:af01723527d5#section-2.2` | The server answers 200 whether the token was revoked or was invalid; the client ignores the body | prose | protocol | **met**, more loosely than the text: any 2xx is a success (a 204 is, run) and the body is not read (`core/revocation_logic.py:58-60`) | None |
| `rfc7009@sha256:af01723527d5#section-2.2.1` | Errors follow RFC 6749 section 5.2; `unsupported_token_type` is added | prose | protocol: a response with an error kind (design 4.4) | **not met**: `TokenRevocationResponse` has no `error_kind` field (`core/models.py:1596-1603`) (run). The code is only inside a message that also carries the first 200 characters of the body (`core/revocation_logic.py:62-67`) (run) | Design 4.4 names revocation |
| `rfc7009@sha256:af01723527d5#section-2.2.1` | On a 503 the client must assume the token still exists and may retry; the server may send `Retry-After` | prose (lower-case `must`) | protocol | **met**: a 503 is retried, honouring `Retry-After`, and then returned as a failure (`sync/http_client.py:163-178`, `core/http_utils.py:105-118`) (run: two requests, `is_successful=False`) | One call, several requests (design 4.1 says "one call to one endpoint") |

## OpenID Connect Core

| Citation | Rule | Strength | Owner | Today | Differs from the design |
|---|---|---|---|---|---|
| `openid-connect-core-1_0@sha256:4d016752a645#section-5.3` | Communication with the UserInfo Endpoint MUST utilize TLS | MUST | protocol | **not met**: an `http` address is accepted and the access token is sent to it (run) | None; no check exists to move |
| `openid-connect-core-1_0@sha256:4d016752a645#section-5.3` | The endpoint MUST support GET and POST, MUST accept bearer tokens, SHOULD support CORS | MUST, SHOULD | not ours | — | — |
| `openid-connect-core-1_0@sha256:4d016752a645#section-5.3.1` | The access token MUST be sent as a Bearer Token; GET and the `Authorization` header are RECOMMENDED | MUST, RECOMMENDED | protocol | **met**: a GET with `Authorization: Bearer` (`core/userinfo_logic.py:53-54`, `sync/userinfo.py:35`). With a `dpop_key` the scheme is `DPoP` (`:64`), which this text predates and RFC 9449 section 7.1 and FAPI 2.0 section 5.3.3.1 item 3 allow | None |
| `openid-connect-core-1_0@sha256:4d016752a645#section-5.3.2` | The claims MUST be returned as a JSON object, with content type `application/json`, unless a signed or encrypted response was registered | MUST | protocol: is the message well-formed | Any content type other than `application/jwt` is parsed as JSON (`core/response_processors.py:769-778`). A body that is not JSON is reported as "Unexpected error" with no kind (`core/error_handlers.py:324-331`) (run) | No kind (design 4.4) |
| `openid-connect-core-1_0@sha256:4d016752a645#section-5.3.2` | The `sub` Claim MUST always be returned | MUST | protocol | **met**: a missing, empty or non-string `sub` fails with `MISSING_SUB` (`core/response_processors.py:780-786`). Returned, not raised | Design section 7: raise |
| `openid-connect-core-1_0@sha256:4d016752a645#section-5.3.2` | The `sub` MUST be verified to exactly match the `sub` of the ID Token; if it does not, the values MUST NOT be used | MUST, MUST NOT | flow: the expected value comes from an earlier step. *Tie* to the ID Token | **met** in value: `expected_sub` is required, compared exactly, and a mismatch blocks access to `claims` (`core/models.py:1647`, `core/userinfo_logic.py:138-145`) (run). It is **returned** as `SUB_MISMATCH`, not raised, and the failed response object is truthy (run) | Design section 7: raise. By the test in design 4.1 it is a flow check that sits in a protocol call |
| `openid-connect-core-1_0@sha256:4d016752a645#section-5.3.2` | A signed or encrypted response is a JWT with content type `application/jwt` | MUST | protocol | Recognised (`core/response_processors.py:771-775`), never verified: `get_userinfo` answers every such response with `UNVERIFIABLE_SUB` and the JWT on `unverified_jwt` (`core/userinfo_logic.py:111-120`) (run) | Returned; and see the next row |
| `openid-connect-core-1_0@sha256:4d016752a645#section-5.3.2` | If signed, the response MUST contain `iss` and `aud`; `iss` MUST be the OP's issuer and `aud` MUST be or include the client's ID | MUST | flow: decides which issuer, client and keys to trust | **caller**: the docstring tells the caller to run `validate_token` on `unverified_jwt` and compare `sub` (`core/models.py:1625-1635`). identity-model#1246; the fastapi login router refuses every signed response (`login.py:362-370`; identity-model#941) | No owner in the library |
| `openid-connect-core-1_0@sha256:4d016752a645#section-5.3.2` | A response both signed and encrypted MUST be signed then encrypted, a Nested JWT | MUST | no owner | **not supported**: nothing decrypts | The design does not mention encrypted responses |
| `openid-connect-core-1_0@sha256:4d016752a645#section-5.3.3` | An error is returned as RFC 6750 section 3 defines | prose | protocol: a response with an error kind | **not met**: an HTTP failure has `error_kind=None`; `WWW-Authenticate` is not read, so `invalid_token` and `insufficient_scope` are not told apart; the message carries the whole body as a bytes literal (`core/response_processors.py:765-770`) (run). identity-model#769 | Design 4.4 |
| `openid-connect-core-1_0@sha256:4d016752a645#section-5.3.4` | Step 1: verify the OP through a TLS server certificate check | MUST | protocol | **met** as read (httpx default verification). Not run | None |
| `openid-connect-core-1_0@sha256:4d016752a645#section-5.3.4` | Step 2: if the client registered `userinfo_encrypted_response_alg`, decrypt the response | MUST | no owner | **not supported** | — |
| `openid-connect-core-1_0@sha256:4d016752a645#section-5.3.4` | Step 3: if the response was signed, the client SHOULD validate the signature | SHOULD | flow | **caller**, as two rows above | No owner in the library |

## RFC 6750

Read as a resource server. The library has no HTTP layer for incoming requests, so most of
these are met by the fastapi package or not at all.

| Citation | Rule | Strength | Owner | Today | Differs from the design |
|---|---|---|---|---|---|
| `rfc6750@sha256:c458bb43ff32#section-2.1` | Clients SHOULD send the token in the `Authorization` header with the `Bearer` scheme | SHOULD | protocol | **met** for UserInfo, the only resource request the library makes (`core/userinfo_logic.py:53-54`) | None |
| `rfc6750@sha256:c458bb43ff32#section-2.1` | Resource servers MUST support this method; the credentials are `Bearer`, one or more spaces, a `b64token` | MUST | protocol: reading a header by a rule | **met** in the fastapi package only: `parse_authorization` splits on whitespace, matches the scheme without regard to case, and does not check the token's characters (`middleware.py:184-191`). The library takes an `AuthorizationScheme` and a token already separated (`core/token_binding.py:136-166`) | A rule applied in middleware (design 4.7). identity-model#1089 |
| `rfc6750@sha256:c458bb43ff32#section-2.3` | The URI query parameter SHOULD NOT be used unless the header and body cannot carry the token | SHOULD NOT | caller: the deployment decides | The HTTP middleware reads the header only (`middleware.py:459`). The WebSocket authenticator accepts a bearer token from the `access_token` query parameter when there is no `Authorization` header, by default (`websocket.py:109-110`, `:117`) | A security choice with a default, made in middleware (design 4.7, 4.10) |
| `rfc6750@sha256:c458bb43ff32#section-3` | Without credentials, or with a token that does not grant access, the resource server MUST include `WWW-Authenticate` | MUST | caller: the HTTP response belongs to the framework | **met** in the fastapi package (`middleware.py:439-453`, `dependencies.py:32-58`). The 503 and 500 answers carry none, which the rule does not ask for | None |
| `rfc6750@sha256:c458bb43ff32#section-3` | The challenge uses the scheme `Bearer`, has one or more auth-params, has `realm`, `scope` and `error` at most once, and keeps to the allowed characters | MUST, MUST NOT | protocol: building a value by a rule | **met** in the fastapi package: `AuthChallenge.header` (`middleware.py:163-181`), with `realm` checked (`options.py:199-203`), `scope` one scope-token (`dependencies.py:296-299`) and `error` from a fixed set (`middleware.py:138-147`) | Built in middleware. identity-model#1089 |
| `rfc6750@sha256:c458bb43ff32#section-3` | When a token was sent and failed, the server SHOULD include `error` | SHOULD | caller | **met** (`middleware.py:581-583`) | None |
| `rfc6750@sha256:c458bb43ff32#section-3.1` | `invalid_request` with 400, `invalid_token` with 401, `insufficient_scope` with 403 and optionally `scope` | SHOULD, MAY | caller | **met** (`middleware.py:469-475`, `:581-583`, `dependencies.py:46-58`, `:314-315`) | None |
| `rfc6750@sha256:c458bb43ff32#section-3.1` | A request with no authentication information SHOULD NOT get an error code | SHOULD NOT | caller | **met** (`middleware.py:460-461`, `:476-479`) | None |

## RFC 9449

Read as a resource server, plus the one client row the first table left open. Checks 1 to 12
of section 4.3, sections 6, 7.1 and 7.2 and the challenge are rows of the client
authentication table and are met, raising; they are not repeated.

| Citation | Rule | Strength | Owner | Today | Differs from the design |
|---|---|---|---|---|---|
| `rfc9449@sha256:2d8657f07291#section-4.3` | Check 1, more than one `DPoP` header, on a WebSocket handshake | MUST | caller: the library is given one string | **met** in the fastapi package, a second time: the WebSocket authenticator repeats the middleware's check (`websocket.py:203`, `middleware.py:481-482`) | Gap 12 of the client authentication table, in two places |
| `rfc9449@sha256:2d8657f07291#section-4.3` | Check 9: `htu` matches the URI of the request the proof was received in | MUST | caller: what the public origin is (design 4.7: deployment wiring, explicit) | **caller**: `AuthOptions.expected_origin` defaults to `None`, and the origin is then taken from the request's `Host` header and ASGI scheme (`options.py:154-160`, `:178`, `middleware.py:205-211`). The option's own docstring says a client that controls `Host` can make a proof for another origin pass | A default where design 4.7 says explicit |
| `rfc9449@sha256:2d8657f07291#section-4.3` | Check 12: with an access token, `ath` equals its hash | MUST | protocol | **met** through `validate_token` and `check_introspection_binding`, which always pass the token (`core/token_binding.py:209-215`). `verify_dpop_proof` called directly checks `ath` only when `access_token` is given: a proof without `ath` is accepted for a request without one, and refused with `ATH_MISMATCH` when the token is passed (`core/dpop_verify.py:752-755`) (run) | None |
| `rfc9449@sha256:2d8657f07291#section-6.2` | In an introspection response, `token_type`, if included, MUST be `DPoP` | MUST | not ours | Not looked at: a response with `token_type` `Bearer` and a `cnf.jkt` is treated as DPoP-bound and passes with a good proof (run). This settles an item the client authentication table left undetermined | — |
| `rfc9449@sha256:2d8657f07291#section-7.1` | A resource that accepts both schemes can send a challenge for each | prose | caller | **not done**: a resource without a required binding challenges with `Bearer` only, although it accepts `DPoP` (`middleware.py:393-401`). identity-model#1089, identity-model#1135 | None |
| `rfc9449@sha256:2d8657f07291#section-7.3` | It is RECOMMENDED that clients generate a unique proof for every attempt, retries included | RECOMMENDED | protocol | **not met** for UserInfo: the headers are built once, outside the retried function, so a retry after a 503 resends the identical proof, same `jti` (`sync/userinfo.py:54`, `:23-35`) (run). A resource server that tracks `jti` refuses it. The retry after a nonce challenge builds a new proof (`:70`) (run). identity-model#1117. This settles the "cannot tell" of the client authentication table | None |
| `rfc9449@sha256:2d8657f07291#section-8` | Nonces MUST be unpredictable | MUST | caller: issuing and storing nonces | **no code**: the library generates no nonce and stores none | — |
| `rfc9449@sha256:2d8657f07291#section-9` | A resource server asks for a nonce with 401, `WWW-Authenticate: DPoP error="use_dpop_nonce"` and a `DPoP-Nonce` header | prose | caller (the response) and protocol (the comparison and the error code) | **not met**: the comparison exists (`expected_nonce`, `core/dpop_verify.py:746-750`), but a missing or wrong nonce maps to `invalid_dpop_proof`, there is no `use_dpop_nonce` code (`core/dpop_verify.py:134-153`) (run), and the middleware never sets `expected_nonce` (`middleware.py:227-241`). identity-model#1115 | None |
| `rfc9449@sha256:2d8657f07291#section-11.1` | Servers MUST only accept proofs for a limited time after their creation | MUST | protocol | **met**: 60 s plus 30 s of leeway either side, both defaults of `DPoPVerificationOptions` (`core/dpop_verify.py:53-55`, `:415-416`, `:738-744`) (run) | The window is the server's choice and has a default; see the design points |
| `rfc9449@sha256:2d8657f07291#section-11.1` | Servers can store each `jti` for the acceptance window, in the context of the target URI, and decline a repeat | prose | protocol, with the store passed in (design 4.1) | **met**: the replay cache is a required argument with no default in the library; a repeat raises `REPLAYED_JTI`; a full cache refuses (`core/dpop_verify.py:413`, `:467-479`) (run). The key is the proof key's thumbprint and the `jti`, not the URI, which is stricter (`:338`). The fastapi package supplies a process-wide cache held in a module global when none is given (`options.py:97-124`, `:176`) | Module-level state, and a default, in the fastapi package |
| `rfc9449@sha256:2d8657f07291#section-11.1` | A server tracking `jti` values should reject unnecessarily large ones or store only a hash | prose (lower-case `should`) | protocol | **not met**: any non-empty string is accepted and stored whole (`core/dpop_verify.py:611-622`, `:338-347`) | None |

## RFC 8705

Read as a resource server. The comparison itself, the thumbprint and the introspection
confirmation are rows of the client authentication table and are met, raising.

| Citation | Rule | Strength | Owner | Today | Differs from the design |
|---|---|---|---|---|---|
| `rfc8705@sha256:f9ca7c82d30f#section-3` | The protected resource MUST obtain the client certificate from its TLS implementation layer | MUST | caller: which header carries the certificate (design 4.7) | **caller**: `AuthOptions.client_certificate`, or a header named in the settings; more than one copy of the header is refused (`options.py:76-91`, `:220-223`). Without either, every certificate-bound token is refused (`core/token_binding.py:394-396`) | None |
| `rfc8705@sha256:f9ca7c82d30f#section-3` | A mismatch MUST be rejected with HTTP 401 and `invalid_token` | MUST | caller: the HTTP response | **met** in the fastapi package (`middleware.py:561-565`) | None |
| `rfc8705@sha256:f9ca7c82d30f#section-3` | A token carrying both confirmations | prose | protocol | Both are checked: a token with `cnf.jkt` and `x5t#S256`, presented with a good proof and no certificate, raises `CERTIFICATE_REQUIRED` (`core/token_binding.py:385-403`) (run) | None |

## FAPI 2.0 Security Profile

`FAPI2ClientProfile` is a client profile. Nothing in `core/fapi.py` describes a resource
server, and the profile builds no introspection, revocation or UserInfo request.

| Citation | Rule | Strength | Owner | Today | Differs from the design |
|---|---|---|---|---|---|
| `fapi-security-profile-2_0@sha256:26a49ad19b1f#section-5.2.1` | Items 1 and 2: only TLS-protected endpoints; connections to other servers use TLS 1.2 or later | shall | protocol | Inside the profile the issuer and the authorization, PAR and token endpoints must be `https` (`core/fapi.py:1216-1244`); the introspection, revocation and UserInfo addresses are not the profile's and may be `http` (run). No minimum TLS version is set: the default context of Python's `ssl` module is used (`core/mtls.py:193-195`). Not run | None |
| `fapi-security-profile-2_0@sha256:26a49ad19b1f#section-5.2.1` | Items 3 and 5: follow BCP 195; perform a TLS server certificate check | shall | protocol | **met** as read, by defaults the library does not change. Not run | None |
| `fapi-security-profile-2_0@sha256:26a49ad19b1f#section-5.2.1` | Item 4: should use DNSSEC | should | caller | **caller** | None |
| `fapi-security-profile-2_0@sha256:26a49ad19b1f#section-5.2.2` | When using TLS 1.2, clients should only permit the BCP 195 cipher suites; servers shall | shall, should | caller: deployment | **caller**: no cipher configuration in the library | None |
| `fapi-security-profile-2_0@sha256:26a49ad19b1f#section-5.2.2.1` | Clients shall use the client metadata `use_mtls_endpoint_aliases`, if present, for endpoint communications | shall | no owner | **not met**: the name does not occur in the library or the fastapi package | The design does not mention it |
| `fapi-security-profile-2_0@sha256:26a49ad19b1f#section-5.3.2.1` | Items 1 to 3, 7, 9, 11, 13 and 14: metadata, no password grant, confidential clients only, no open redirectors, no refresh token rotation, code lifetime, clock tolerance, least privilege | shall, should | not ours | — | — |
| `fapi-security-profile-2_0@sha256:26a49ad19b1f#section-5.3.2.2` | Items 1 to 3, 5, 6 and 8 to 14: the authorization endpoint rules for servers | shall, should | not ours | `validate_fapi_discovery` reads the metadata for the response type, PAR, PKCE `S256` and the `iss` parameter (`core/fapi.py:693-725`, `:807-867`) | — |
| `fapi-security-profile-2_0@sha256:26a49ad19b1f#section-5.3.2.3` | To return the user's identifier in the token response the server shall support OpenID Connect | shall | not ours | — | — |
| `fapi-security-profile-2_0@sha256:26a49ad19b1f#section-5.3.3.1` | Item 9: clients shall only use authorization server metadata from the metadata document | shall | flow (profile) | **met** in the profile: the endpoints are read from the discovery response, never passed by the caller (`core/fapi.py:1160-1212`). Outside it every request model takes an `address` | Design section 7: the flow reads the metadata itself |
| `fapi-security-profile-2_0@sha256:26a49ad19b1f#section-5.3.3.1` | Item 10: the issuer URL comes from an authoritative source over a secure channel | shall | caller | **caller** | None |
| `fapi-security-profile-2_0@sha256:26a49ad19b1f#section-5.3.3.1` | Item 11: the issuer URL and the `issuer` in the metadata match | shall | flow | **cannot tell** from here: the comparison is made when a discovery document is fetched (`core/response_processors.py:166-176`, `:223`), which belongs to the discovery capability and was not worked through. The profile is handed a response, not the URL it came from, so it cannot repeat the check | — |
| `fapi-security-profile-2_0@sha256:26a49ad19b1f#section-5.3.3.1` | Item 13: should request the least privileges necessary | should | caller | **caller** | None |
| `fapi-security-profile-2_0@sha256:26a49ad19b1f#section-5.3.3.2` | Items 1 to 3: the authorization code grant, a pushed authorization request, PKCE with `S256` | shall | flow (profile) | **met**: the profile's builder fixes `response_type=code` and `S256` and addresses the PAR endpoint; anything else raises `FAPIProfileError` (`core/fapi.py:1340-1362`, `:396-440`) | The caller still passes `state` and the challenge (design 4.2: start generates them) |
| `fapi-security-profile-2_0@sha256:26a49ad19b1f#section-5.3.3.2` | Item 6: only `client_id` and `request_uri` are sent to the authorization endpoint | shall | flow (profile) | **met** (`core/fapi.py:1400-1420`) | None |
| `fapi-security-profile-2_0@sha256:26a49ad19b1f#section-5.3.3.2` | Item 7: should not use `nonce` values longer than 64 characters | should | flow (profile) | **met**, as a hard limit: a longer `nonce` is a violation (`core/fapi.py:72`, `:110`) | None |
| `fapi-security-profile-2_0@sha256:26a49ad19b1f#section-5.3.4` | Item 1: resource servers shall accept access tokens in the HTTP header, by RFC 6750 section 2.1 or RFC 9449 section 7.1 | shall | caller | **met** in the fastapi package (`middleware.py:184-191`, `:455-488`) | None |
| `fapi-security-profile-2_0@sha256:26a49ad19b1f#section-5.3.4` | Item 2: shall not accept access tokens in the query parameters | shall | caller | **met** by the HTTP middleware. **Not met** by the WebSocket authenticator, which accepts a query-parameter token by default (`websocket.py:109-110`, `:117`) | A choice made in middleware, with a default (design 4.7, 4.10) |
| `fapi-security-profile-2_0@sha256:26a49ad19b1f#section-5.3.4` | Item 3: shall verify the validity, integrity, expiration and revocation status of access tokens | shall | protocol (signature, claims) and caller (revocation) | Signature and expiry: `validate_token`, another capability. Revocation status: **caller**, by introspection; the fastapi middleware validates JWTs only and never introspects (`middleware.py:521-534`) | No profile owns it |
| `fapi-security-profile-2_0@sha256:26a49ad19b1f#section-5.3.4` | Item 4: shall verify the token's authorization is sufficient, and otherwise return the errors of RFC 6750 section 3.1 | shall | caller | **caller**: `require_scope` and `require_claim` are dependencies the application adds per route (`dependencies.py:220-317`) | None |
| `fapi-security-profile-2_0@sha256:26a49ad19b1f#section-5.3.4` | Item 5: shall support and verify sender-constrained access tokens, by one or both of MTLS and DPoP | shall | protocol (the check) and caller (the policy) | Listed in the client authentication table (its gap 16, identity-model#1088). Added here: the policy has a default of none in three places (`core/models.py:1996`, `core/token_binding.py:278`, `options.py:175`), so a FAPI resource server that leaves it out accepts unbound bearer tokens (run) | A silent default (design 4.10) |
| `fapi-security-profile-2_0@sha256:26a49ad19b1f#section-5.4.1` | Item 1, for a resource server: when processing JWTs, use PS256, ES256 or EdDSA (Ed25519) and never `none` | shall | flow (profile): a policy narrowed by the profile (design 4.5) | **caller**: `DPoPVerificationOptions.algorithms` defaults to ten algorithms, RS256 included (`core/dpop_verify.py:414`, `:726-728`) (run); the docstring says to pass `FAPI2_ALLOWED_SIGNING_ALGORITHMS`. The fastapi middleware builds its `TokenValidationConfig` without `algorithms` and `AuthOptions` has no field for them (`middleware.py:523-529`, `options.py:175-179`). `none` is always refused | No profile applies the policy on this side |
| `fapi-security-profile-2_0@sha256:26a49ad19b1f#section-5.4.1` | Item 1, for signed introspection: the same algorithms | shall | flow (profile) | **caller**: `SignedIntrospectionOptions.algorithms` defaults to the ten-algorithm list or what discovery advertises (`core/models.py:1110-1119`, `core/introspection_jwt.py:121-132`) | Same |
| `fapi-security-profile-2_0@sha256:26a49ad19b1f#section-5.4.1` | Items 2 and 3: RSA keys of 2048 bits or more; elliptic curve keys of 224 bits or more | shall | protocol | **met** for every key used to verify, profile or not (`core/key_strength.py:27-28`, `:87-112`; a DPoP proof key at `core/dpop_verify.py:595`), and for the client's signing keys (`core/fapi.py:294-326`) | Fixed floors (design 4.5) |
| `fapi-security-profile-2_0@sha256:26a49ad19b1f#section-5.4.1` | Item 1.1: adhere to RFC 8725 | shall | protocol | **cannot tell**: RFC 8725 was not worked through here | — |
| `fapi-security-profile-2_0@sha256:26a49ad19b1f#section-5.4.1` | Item 4: credentials not handled by end-users have at least 128 bits of entropy | shall | not ours | — | — |
| `fapi-security-profile-2_0@sha256:26a49ad19b1f#section-5.4.2` | A server with a `jwks_uri` shall serve it over TLS, should not use `x5u` and `jku`, should not serve two keys with one `kid` | shall, should | not ours | — | — |
| `fapi-security-profile-2_0@sha256:26a49ad19b1f#section-5.4.3` | With several keys sharing a `kid`, the verifier shall consider `kty`, `use`, `alg` and the like when selecting the key | shall | protocol | **met** as read: the first key whose `kty`, `alg` and curve fit the header is used (`core/parsers.py:366-378`). The key lookup belongs to the validation capability and was not run | None |

## FAPI 2.0 Message Signing

| Citation | Rule | Strength | Owner | Today | Differs from the design |
|---|---|---|---|---|---|
| `fapi-message-signing-2_0@sha256:dc59c7d55017#section-5.3.2` | Items 1 to 5: all authorization parameters go to the PAR endpoint in a signed request object, with `aud` the issuer, an `nbf`, an `exp` at most 60 minutes later, and (should) `typ` `oauth-authz-req+jwt` | shall, should | flow (profile) | **met** when the profile has a `request_object_key`: the parameters move into the object, `aud` is the issuer, `nbf` and `exp` are set and the lifetime is checked, `typ` is set (`core/fapi.py:1367-1398`, `:463-535`, `core/jar.py:185-213`). `core/jar.py` raises plain `ValueError` for a bad argument (`:77-103`) | `ValueError` (design 4.4) |
| `fapi-message-signing-2_0@sha256:dc59c7d55017#section-5.3.1` | The server requires, verifies and bounds signed request objects | shall | not ours | — | — |
| `fapi-message-signing-2_0@sha256:dc59c7d55017#section-5.4.2` | Clients shall set `response_mode` to `jwt` and shall verify signed authorization responses | shall | flow | The first: **met** by the profile (`core/fapi.py:1353`). The second is gap 8 of the callback table | See the callback table |
| `fapi-message-signing-2_0@sha256:dc59c7d55017#section-5.5.2` | Item 1: clients shall request signed token introspection responses according to RFC 9701 | shall | flow (profile) | **caller**: the profile has no introspection builder; the caller sets `signed_response` on the request (`core/models.py:1195`) | No profile owns it |
| `fapi-message-signing-2_0@sha256:dc59c7d55017#section-5.5.2` | Item 2: clients shall verify the signed token introspection responses | shall | protocol | **met** once requested: a 2xx answer that is not a verified JWT is refused (`core/introspection_logic.py:85-91`) (run). Returned, not raised | Design section 7: raise |
| `fapi-message-signing-2_0@sha256:dc59c7d55017#section-5.5.1` | The server shall sign introspection responses issued as JWTs | shall | not ours | — | — |
| `fapi-message-signing-2_0@sha256:dc59c7d55017#section-5.6.2` | Clients shall verify the signature of the signed ID Token | shall | protocol | The profile supplies the settings (`core/fapi.py:1301-1318`); ID Token validation is another capability and was not examined | — |

## Gaps

Each gap names the rules it breaks by citation. "Existing issue" was checked with
`gh issue list -R jamescrowley321/identity-model --state all --search` on 2026-12-24 for
`introspection`, `revocation`, `userinfo`, `raw response body`, `error_kind`, `RFC 9701`,
`DPoP nonce resource server`, `use_dpop_nonce`, `replay cache`, `retry jti`,
`client_assertion retry`, `required_binding`, `expected_origin`,
`query parameter access token`, `active claim`, `signed userinfo`, `ValueError`,
`FAPI resource server`, `Retry-After`, `https endpoint`, `websocket`, `duplicate kid`,
`WWW-Authenticate` and `encrypted`. Issue state was not used as evidence; the tree was.

1. **A failed UserInfo `sub` check is returned, not raised.** A mismatch, a missing `sub` and
   a signed response the library cannot verify all come back as a `UserInfoResponse` with an
   error kind. The values cannot be read from it, so
   `openid-connect-core-1_0@sha256:4d016752a645#section-5.3.2` ("MUST NOT be used") holds,
   but the object is truthy and a caller who tests only for an exception proceeds. Differs
   from design 4.4 and the decision in design section 7. **Breaking, 5.0.** No issue;
   identity-model#929 lists documentation follow-ups.
2. **A refused signed introspection response is returned, not raised.** Wrong content type,
   wrong `typ`, a disallowed algorithm, a bad signature and a wrong `iss`, `aud` or `iat` are
   five values of `IntrospectionErrorKind` on a returned response. The checks themselves
   meet `rfc9701@sha256:6210addcc742#section-5` and
   `fapi-message-signing-2_0@sha256:dc59c7d55017#section-5.5.2` item 2. Differs from design
   4.4 and section 7. **Breaking, 5.0.** No issue; identity-model#957 added the feature.
3. **Revocation has no error kind.** `TokenRevocationResponse` has two fields,
   `is_successful` and `error`. `unsupported_token_type`
   (`rfc7009@sha256:af01723527d5#section-2.2.1`), `invalid_client`, a 503 that outlasted the
   retries and a network failure are told apart only by reading a message. Differs from
   design 4.4, which names revocation. **Breaking, 5.0** (design section 5). No issue.
4. **Introspection and UserInfo have a kind only for the checks that gaps 1 and 2 turn into
   exceptions.** A 401, a 5xx, a network failure and an unparseable body all have
   `error_kind=None`, and the OAuth `error` code and the `WWW-Authenticate` challenge are
   not parsed (`rfc7662@sha256:8c36ce524621#section-2.3`,
   `openid-connect-core-1_0@sha256:4d016752a645#section-5.3.3`). Once gaps 1 and 2 are
   fixed, neither enum has a member left for a returned failure. Differs from design 4.4.
   **Breaking, 5.0** by the design's sorting. identity-model#1090 (introspection) sorts it
   after 5.0, identity-model#769 asks for the UserInfo challenge, identity-model#791 is the
   token endpoint. The two sortings disagree and a person has to pick.
5. **Raw response bodies are put into error messages.** Introspection and UserInfo format
   the whole body, as a Python bytes literal with no length limit, into `error`; revocation
   includes its first 200 characters. The token endpoint parser beside them leaves the body
   out, with the comment that it "may echo secrets" (`core/response_processors.py:722`).
   No rule is broken; it is one behaviour with three answers, and the text ends up in logs
   (`core/error_handlers.py:251-257`). **Breaking, 5.0**, with gap 4 (the error text is
   replaced by a kind and parsed fields). No issue; identity-model#1182 is the same finding
   in the fastapi token manager.
6. **A plain introspection response without a boolean `active` is a success.** Breaks
   `rfc7662@sha256:8c36ce524621#section-2.2` ("REQUIRED") as a reader: a caller who writes
   `claims.get("active")` on `{"active": "true"}` gets a truthy string. The signed path and
   `check_introspection_binding` are strict. **Breaking, 5.0** (a response accepted today
   would be refused). No issue; identity-model#772 asks for typed members.
7. **`http` addresses are accepted for all three endpoints.** Breaks
   `rfc7009@sha256:af01723527d5#section-2` ("Clients MUST verify that the URL is an HTTPS
   URL"), `openid-connect-core-1_0@sha256:4d016752a645#section-5.3` and
   `rfc7662@sha256:8c36ce524621#section-2`. The token, and with HTTP Basic the client
   secret, go out in the clear. **Breaking, 5.0** (input accepted today would be refused; a
   loopback test server is the case to decide). No issue. Gap 8 of the client authentication
   table is the same finding for DPoP.
8. **A backoff retry resends a JWT that is meant to be used once.** The DPoP proof of a
   UserInfo request (`rfc9449@sha256:2d8657f07291#section-7.3`; identity-model#1117) and the
   `private_key_jwt` assertion of an introspection or a revocation request
   (`openid-connect-core-1_0@sha256:4d016752a645#section-9`: "these tokens MUST only be used
   once"; no issue). The token and PAR requests rebuild both on every attempt
   (identity-model#1019). **Additive, 5.1**: no public name changes, so it can ship at any
   time.
9. **Whether a resource server requires a sender-constrained token has a default, and the
   default is no.** `TokenValidationConfig.required_binding`, the `required_binding`
   argument of `check_introspection_binding` and `AuthOptions.required_binding`. A bound
   token is always checked; an unbound one is accepted unless the caller says otherwise.
   The choice is the application's (`rfc9701@sha256:6210addcc742#section-8.1`,
   `fapi-security-profile-2_0@sha256:26a49ad19b1f#section-5.3.4` item 5), so under design
   4.10 it is stated with no default. **Breaking, 5.0.** No issue. identity-model#1088 adds
   the "either" value this choice will need.
10. **The public origin a DPoP proof is checked against defaults to the request's `Host`
    header.** `rfc9449@sha256:2d8657f07291#section-4.3` check 9 is met only if a proxy pins
    `Host` or the caller sets `expected_origin`. Design 4.7 lists the public origin as
    deployment wiring that "stays explicit". **Breaking for the fastapi package, 5.0.** No
    open issue found for the default.
11. **The fastapi package keeps a default DPoP replay cache in a module global.** The
    library refuses to verify a proof without a caller-supplied cache; the package supplies
    one for every middleware and authenticator built without `dpop` options, which is
    per-process and so does nothing across workers behind a load balancer
    (`rfc9449@sha256:2d8657f07291#section-11.1`). Module-level state and a silent default.
    **Breaking for the fastapi package, 5.0.** identity-model#1119 lists follow-ups on the
    option's typing, not on the default.
12. **A resource server cannot ask for a DPoP nonce.** No `use_dpop_nonce` code, no nonce
    generator, and the middleware never passes `expected_nonce`. The mechanism of
    `rfc9449@sha256:2d8657f07291#section-9` is optional for a server. **Additive, 5.1.**
    identity-model#1115.
13. **A signed UserInfo response is never verified by the library, and an encrypted one
    cannot be read.** `iss`, `aud` and the signature
    (`openid-connect-core-1_0@sha256:4d016752a645#section-5.3.2`, `#section-5.3.4`) are left
    to a recipe in a docstring. **Additive, 5.1.** identity-model#1246, identity-model#941.
    If the 5.0 flow calls UserInfo, the flow needs it in 5.0.
14. **The expected audience of a signed introspection response is fixed to `client_id`.**
    `rfc9701@sha256:6210addcc742#section-5` says only that `aud` identifies the resource
    server; a server that uses a resource URL is refused with no way to say so.
    **Additive, 5.1.** No issue.
15. **FAPI 2.0 has no resource-server profile, and the client profile stops at the token
    request.** The five items of `fapi-security-profile-2_0@sha256:26a49ad19b1f#section-5.3.4`
    and the algorithm rule of `#section-5.4.1` are each met only if the caller sets the
    matching option; the fastapi middleware has no option for access-token algorithms.
    `fapi-message-signing-2_0@sha256:dc59c7d55017#section-5.5.2` item 1 is the caller's.
    **Additive, 5.1.** No issue; identity-model#954 is the client epic.
16. **The fastapi package decides four more things a rule governs.** It parses the
    `Authorization` scheme, builds the `WWW-Authenticate` challenge, accepts a bearer token
    from a WebSocket query parameter by default
    (`fapi-security-profile-2_0@sha256:26a49ad19b1f#section-5.3.4` item 2,
    `rfc6750@sha256:c458bb43ff32#section-2.3`), and repeats the one-`DPoP`-header check in a
    second place. Differs from design 4.7. **Breaking for the fastapi package, 5.0.**
    identity-model#1089 covers the first two and sorts them after 5.0.
17. **Caller mistakes raise plain `TypeError` or `ValueError`.**
    `DPoPVerificationOptions` with an unusable replay cache (`core/dpop_verify.py:425`)
    (run); the request-object builder (`core/jar.py:77-103`); and in the fastapi package the
    middleware, the WebSocket authenticator and `AuthOptions` (`middleware.py:360-375`,
    `websocket.py:188-198`, `options.py:48-70`, `:191`, `:249-268`). Differs from design
    4.4. **Breaking, 5.0.** identity-model#1123. The certificate helpers of
    `core/mtls.py` are in gap 11 of the client authentication table.
18. **`introspect_token` in discovery mode is three calls and a default cache.** It posts to
    the introspection endpoint, then fetches the discovery document and the keys, through
    the process-wide cache unless one is passed, and has three channels: a returned
    response, a returned refusal and raised discovery failures
    (`sync/introspection.py:124-142`). No rule is broken. Differs from design 4.1 and from
    the decision to remove the default cache. **Breaking, 5.0.** No issue;
    identity-model#1318 is the layer move.
19. **Encrypted introspection and UserInfo responses, and `use_mtls_endpoint_aliases`, have
    no owner.** `rfc9701@sha256:6210addcc742#section-5`,
    `openid-connect-core-1_0@sha256:4d016752a645#section-5.3.4` step 2 and
    `fapi-security-profile-2_0@sha256:26a49ad19b1f#section-5.2.2.1`. **Additive, 5.1**, or a
    written decision not to support them. No issue.
20. **A DPoP `jti` of any length is stored.** The lower-case `should` of
    `rfc9449@sha256:2d8657f07291#section-11.1`. The header size limit of the HTTP server is
    the only bound. **Additive, 5.1.** No issue.

Gaps already listed elsewhere and confirmed here without change: a resource server cannot
require "DPoP or mTLS" (gap 16 of the client authentication table, identity-model#1088); the
fastapi middleware applies check 1 of RFC 9449 section 4.3 (its gap 12); `core/mtls.py`
raises `ValueError` (its gap 11) (run: `validate_certificate_binding` with an unparseable
certificate).

Five points are about the design, not the code.

- **Design 4.4 has no row for an answer that is neither a refusal nor a failed check.**
  `rfc7662@sha256:8c36ce524621#section-2.3` reads: "a properly formed and authorized query
  for an inactive or otherwise invalid token ... is not considered an error response by this
  specification." The design's table reads: "The server or the network said no | Returned"
  and "A security check failed (signature, claim, `state`, `iss`, `nonce`, binding) |
  Raised". `active` false is a successful protocol answer that means "do not accept the
  token". Today `introspect_token` returns it as a success and `check_introspection_binding`
  raises. The same question arises for revocation, where
  `rfc7009@sha256:af01723527d5#section-2.2` gives 200 for an invalid token. The design should
  say that the protocol call returns it and the resource-server check raises, or otherwise.
- **The UserInfo `sub` check is a flow check by design 4.1 and a protocol check by design
  section 7.** Section 4.1: "Does it compare against something from an earlier step ...?
  Then it is a flow." Section 7: "Security checks in protocol calls that return an error
  kind today (UserInfo `sub`, signed introspection, DPoP `token_type`) | All raise".
  `openid-connect-core-1_0@sha256:4d016752a645#section-5.3.2` ties it to the ID Token. Both
  readings satisfy the rule as long as the expected value has no default; the design should
  say which layer owns it, because a protocol-level `get_userinfo` without `expected_sub`
  would be a call that can skip a MUST.
- **Design 4.10 says a security choice has no default. The verifier's time window and its
  algorithm list are choices and have defaults.** `rfc9449@sha256:2d8657f07291#section-11.1`
  leaves the window to the server ("on the order of seconds or minutes") and
  `#section-4.3` check 5 leaves the algorithms to "local policy". Design 4.5 answers for
  algorithms: "there is one documented default". Nothing answers for the 60 s window, the
  30 s leeway, or "no nonce required". A person should say whether 4.10 reaches numeric
  tolerances or only yes-or-no choices; gap 9 assumes the second.
- **Design 4.10's last line is true of a client only.** "mTLS binding has no 'required'
  setting, because the client cannot check it." A resource server can and must:
  `rfc8705@sha256:f9ca7c82d30f#section-3` reads "The protected resource MUST obtain ... the
  client certificate used for mutual TLS and MUST verify that the certificate matches".
  The sentence needs "on a client request".
- **Two texts disagree about the UserInfo scheme, and the design's middleware table inherits
  it.** `openid-connect-core-1_0@sha256:4d016752a645#section-5.3.1`: "The Access Token ...
  MUST be sent as a Bearer Token". FAPI 2.0 section 5.3.2.1 item 4 has the server "only issue
  sender-constrained access tokens" and section 5.3.3.1 item 3 sends them by RFC 6750
  section 2.1 or RFC 9449 section 7.1. Design 4.7 moves "Skips UserInfo for non-Bearer
  tokens" to the flow without saying what the flow does. With the DPoP key in hand the flow
  can send the request with the `DPoP` scheme, which `get_userinfo` already supports.

No rule read here contradicts the design's layering or its error rule.

## Rules with no owner

Nothing in the library or the fastapi package does these today.

| Citation | Rule |
|---|---|
| `rfc7009@sha256:af01723527d5#section-2` | Verify the revocation endpoint URL is HTTPS |
| `openid-connect-core-1_0@sha256:4d016752a645#section-5.3` | Refuse a UserInfo endpoint that is not TLS |
| `rfc7662@sha256:8c36ce524621#section-2` | Refuse an introspection endpoint that is not TLS |
| `rfc7662@sha256:8c36ce524621#section-2.2` | Refuse a plain introspection response without a boolean `active` |
| `rfc7662@sha256:8c36ce524621#section-2.1` | Authorize the introspection call with a separate access token |
| `rfc9701@sha256:6210addcc742#section-5` | Read a signed and encrypted introspection response. The design names no owner either |
| `openid-connect-core-1_0@sha256:4d016752a645#section-5.3.4` | Decrypt a UserInfo response (step 2). The design names no owner either |
| `openid-connect-core-1_0@sha256:4d016752a645#section-5.3.2` | Check `iss` and `aud` of a signed UserInfo response. Assigned to a flow above; today a docstring |
| `rfc9449@sha256:2d8657f07291#section-8` | Generate and remember an unpredictable DPoP nonce, as a server |
| `rfc9449@sha256:2d8657f07291#section-9` | Answer `use_dpop_nonce` |
| `rfc9449@sha256:2d8657f07291#section-11.1` | Bound the size of a stored `jti` |
| `fapi-security-profile-2_0@sha256:26a49ad19b1f#section-5.2.2.1` | Honour `use_mtls_endpoint_aliases`. The design names no owner either |
| `fapi-security-profile-2_0@sha256:26a49ad19b1f#section-5.3.4` | Apply the resource-server items as one profile |
| `fapi-message-signing-2_0@sha256:dc59c7d55017#section-5.5.2` | Request a signed introspection response because the profile is FAPI 2.0 Message Signing |
| `rfc6750@sha256:c458bb43ff32#section-2.1` | Parse the `Authorization` header. Assigned to protocol above; today in the fastapi package only |

## Public functions with no rule

Names exported from `py_identity_model` (and `aio`) in this capability whose behaviour no rule
read here asks for.

| Name | Where | What has no rule behind it |
|---|---|---|
| `UserInfoException` | `exceptions.py:577` | Exported and never raised: every UserInfo failure is returned |
| `UserInfoErrorKind.UNVERIFIABLE_SUB` and `UserInfoResponse.unverified_jwt` | `core/models.py:1675-1684`, `:1702` | An outcome that exists because the library does not verify a signed response; the rule asks for verification. Gap 13 |
| `get_userinfo`: one retry after a nonce challenge, and the nonce remembered in the key | `sync/userinfo.py:61-77` | The rule is met; no rule puts a second request inside the call. Gap 3 of the client authentication table |
| `introspect_token`: `cache=None` | `sync/introspection.py:98`, `sync/token_validation.py:74-75` | A process-wide default cache. Gap 18 |
| `TokenRevocationRequest`: a blank `client_secret` treated as absent | `core/revocation_logic.py:37-42` | No rule; introspection and the token request do not do it |
| `revoke_token`: any 2xx is success | `core/revocation_logic.py:58` | The text says 200 |
| `TokenBinding.NONE` as the default | `core/models.py:1996`, `core/token_binding.py:278` | The text leaves the choice to the resource server; no rule makes "accept unbound" the default. Gap 9 |
| `DPoPVerificationOptions.max_age`, `iat_leeway` defaults | `core/dpop_verify.py:53-55`, `:415-416` | The text asks for a limited time and names no number. See the design points |
| `verify_dpop_proof` without `access_token` | `core/dpop_verify.py:651`, `:752-755` | Has a rule behind it for a token request; at a protected resource the proof must carry `ath`, and only the caller knows which it is |
| `DPoPErrorKind.REPLAY_CACHE_FULL` | `core/dpop_verify.py:123-125` | No rule; it follows from a bounded cache that never evicts a live record. Reported to the client as `invalid_dpop_proof`, a fault of the server's |
| `IntrospectedTokenErrorKind.INTROSPECTION_FAILED` | `core/token_binding.py:78-81` | A raised exception that wraps a returned failure. It exists because the introspection call returns where the binding check raises |
| `certificate_thumbprint_from_file` | `core/mtls.py:94-110` | A file-reading convenience around a rule; raises `ValueError` and `OSError` |

`core/introspection_jwt.py` lists `read_signed_introspection`,
`check_signed_introspection_header`, `verified_introspection_response`,
`refused_introspection_response` and `allowed_introspection_algorithms` in its `__all__`, and
`core/userinfo_logic.py` lists `validate_userinfo_sub`. They are steps of one rule and are not
exported from the package root.

## Where codecite fell short

Only what the first two tables do not already list.

- **A rule in the enclosing section is shown for one document and not for another.**
  `requirements` for `RFC 7662 §2.2` prints section 2 as context, with its TLS MUST.
  `requirements` for `RFC 7009 §2.1` prints sections 2.3, 4.1 and 4.1.2 and not section 2,
  which holds "Clients MUST verify that the URL is an HTTPS URL". It was found by asking for
  section 2.
- **Lower-case `must` and `should` in an RFC yield nothing.** `requirements` for
  `RFC 7009 §2.2` returns no statement at all. The section and its neighbours state three
  client rules in lower case: "clients must not try to use the token after receipt of an HTTP
  200 response", "the client must assume the token still exists", and the body "is ignored by
  the client". The same holds for "should reject DPoP proof JWTs with unnecessarily large jti
  values" in RFC 9449 section 11.1. The first table noted this for FAPI's `shall` only.
- **A definition list loses the term being defined.** `requirements` for `RFC 9701 §5`
  prints "MUST be set to the issuer URL of the authorization server", "MUST identify the
  resource server receiving the token introspection response" and "MUST be set to the time
  when the introspection response was created", without `iss`, `aud` or `iat`.
- **A bulleted `shall` is dropped where a numbered one is kept.** FAPI 2.0 section 5.2.2.1
  has three unnumbered bullets, one of them "client implementations shall use client metadata
  use_mtls_endpoint_aliases"; `requirements` for section 5.2 lists the numbered items of
  5.2.1, 5.2.2 and 5.2.3 and prints 5.2.2.1 empty.
- **A document can require one party to produce something and never require the other to
  check it.** RFC 9701 says what the server MUST put in the JWT; no sentence in it tells the
  resource server to verify the signature, `iss` or `aud`. The duty comes from FAPI 2.0
  Message Signing section 5.5.2 item 2 and from RFC 7519, in other documents. A reader of
  `requirements` for `RFC 9701 §5` sees eleven statements, all for the server.
- **A request for a section that does not exist fails well.** `FAPI 2.0 Security Profile
  §5.6` returns an error naming the nearest sections. That is not a shortfall; it is how the
  three wrong section numbers in the request were found.

## Does the method find the known leads

Six leads were given; the first names two findings, so there are seven rows. Each is stated
with whether the rule list surfaced it.

| Lead | Surfaced from | Result |
|---|---|---|
| The UserInfo `sub` mismatch is returned as an error kind, not raised | `openid-connect-core-1_0@sha256:4d016752a645#section-5.3.2`, returned by `requirements` | Yes. Gap 1 (run). The row also showed the failed response is truthy |
| Signed-introspection failures are returned, not raised | `fapi-message-signing-2_0@sha256:dc59c7d55017#section-5.5.2` item 2, returned as a numbered step. Not from RFC 9701, which has no rule for the resource server | Yes, with that qualification. Gap 2 (run) |
| Revocation has no error kind | `rfc7009@sha256:af01723527d5#section-2.2.1`, by `read` only: the section has no keyword | Yes, by reading. Gap 3 (run) |
| Raw response bodies appear in introspection and UserInfo errors | `rfc7662@sha256:8c36ce524621#section-2.3` and `openid-connect-core-1_0@sha256:4d016752a645#section-5.3.3`, both prose | Partly. The rows ask "is the failure reported with a kind", and running them printed the body. No rule forbids it, so the rule list alone would not have named it. Gap 5 (run); revocation does it too, truncated |
| A resource server cannot require "DPoP or mTLS" | `fapi-security-profile-2_0@sha256:26a49ad19b1f#section-5.3.4` item 5, returned as a numbered step | Yes. Already gap 16 of the client authentication table. The same row surfaced the default of none (gap 9) |
| The fastapi middleware applies the one-`DPoP`-header check itself | `rfc9449@sha256:2d8657f07291#section-4.3` check 1, returned as a numbered step | Yes. Already gap 12 of the client authentication table; found here a second time in `websocket.py:203` |
| Whether a UserInfo retry reuses a DPoP proof | `rfc9449@sha256:2d8657f07291#section-7.3`, returned by `requirements` | Yes: it does (run). Gap 8. The same reading found the client assertion reused on introspection and revocation retries, which no issue reports |

Not prompted by a lead: `http` addresses (gap 7), the lenient plain-JSON introspection parser
(gap 6), the fixed audience (gap 14), the `Host`-derived origin (gap 10) and the module-level
replay cache (gap 11).

## Not determined

- That the TLS server certificate is checked and that TLS 1.2 is the minimum: read as
  defaults of httpx and Python's `ssl` module, not run (it needs a TLS server).
- Discovery mode of signed introspection was read, not run; the runs used manual mode
  (`issuer` and `jwks`).
- `aio/introspection.py`, `aio/revocation.py` and `aio/userinfo.py` were compared with their
  `sync/` counterparts by a textual diff after removing `async` and `await`, and differ only
  in names. `aio/token_binding.py` was read for its three entry points only. No run used
  `aio`.
- Whether verification accepts an Ed448 key for `EdDSA` where FAPI 2.0 section 5.4.1 allows
  only Ed25519. The DPoP verifier does not (`core/dpop_verify.py:83`). For other JWTs
  `core/parsers.py:361` maps both curves; identity-model#1125 reports it. Not run.
- RFC 8725, which FAPI 2.0 section 5.4.1 item 1.1 requires, was not worked through.
- The issuer comparison of FAPI 2.0 section 5.3.3.1 item 11 on every discovery path
  (the discovery capability).
- Access token validation itself (signature, `exp`, `aud`, the claims RFC 9701 section 8.1
  calls "minimally required") and ID Token validation (FAPI 2.0 Message Signing
  section 5.6.2) are other capabilities.
- RFC 9701 sections 6 and 7 (client and server metadata for signed introspection) and the
  registration models were not read.
- Whether the fastapi middleware can be given access-token algorithms by a route other than
  `AuthOptions` and `OIDCSettings`: `config.py` was not read line by line.
- The WebSocket authenticator was read for where the token comes from and for its checks; its
  close codes were not compared with a rule (none read here governs them).
- `Retry-After` parsing (identity-model#750) and the retry decorator's own `ValueError`
  (`sync/http_client.py:141-144`).
- Go and Rust behaviour.
