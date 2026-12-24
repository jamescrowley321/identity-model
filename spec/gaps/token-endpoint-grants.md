# Gap table: token endpoint grants, PKCE, token exchange and device authorization

Rule-by-rule comparison of what the specifications require of a client that asks the token
endpoint for tokens against what `release/v5` does, and against the API design
(`spec/design.md`, sections 4.1, 4.2, 4.4, 4.7 and 4.10; identity-brain#186, step 2). This
document changes no code and proposes none.

| | |
|---|---|
| Measured | 2026-12-24 |
| Python read at | `release/v5` commit `4ec3b73802fc896a4c9e8b7841e91d706c2836e4` |
| Rules from | codecite corpus `identity`, indexed 2026-12-05T20:04:53Z (19.1 days old on the day of measurement; 59 sources). `codecite corpora` reports it stale only because the indexed identity-model checkout moved; the specification documents are pinned by content hash and every citation below carries that pin |
| Languages | Python only. Go and Rust were not examined |

**Scope.** The authorization code exchange, the client credentials grant, the refresh grant,
the token response and its errors, PKCE on the client side, token exchange (RFC 8693) and the
device authorization grant (RFC 8628), with RFC 9700 where it constrains them. Every document
asked for is in the corpus. RFC 6749 section 7.1 was added during the work because the code
cites it for `token_type`.

**Not repeated here.** Client authentication and token binding have their own table,
`spec/gaps/client-auth-token-binding.md`. Its rows cover the POST method and the single
occurrence of request parameters (RFC 6749 section 3.2), who must authenticate and when
`client_id` goes in the body (sections 3.2.1, 4.1.3, 4.4.2, 6; OpenID Connect Core 3.1.3.1 and
12.1; RFC 8628 sections 3.1 and 3.4; RFC 8693 section 2.1), the DPoP `token_type` check, and
DPoP on the client credentials, device and token exchange grants. The callback table,
`spec/gaps/authorization-callback.md`, covers the per-transaction binding of the PKCE
challenge (RFC 9700 section 2.1.1) and single use of the code. Rules that need a value from
another step are marked *tie*.

**How to read the tables.**

- *Citation* is the pinned citation exactly as codecite prints it. A rule has no identifier of
  its own, so a row is the citation plus the rule's words.
- *Strength* is the keyword in the text. `prose` means the rule is written without an uppercase
  BCP 14 keyword and was found by reading the section.
- *Owner* is the layer the design assigns: **protocol** (decidable from one call's arguments),
  **flow** (needs a value from an earlier step, or decides whom to trust), **caller** (the
  application or its middleware: storage, deployment, what the user is shown), **not ours** (a
  rule for the authorization server).
- *Today* is one of **met**, **not met**, **caller** (met only if the caller remembers to), or
  **cannot tell**. `(run)` means the behaviour was confirmed by running a throwaway
  `uv run python` check with mocked HTTP on the commit above; everything else was read, not
  run.
- Paths: `core/` is `py/src/py_identity_model/core/`, `sync/` is
  `py/src/py_identity_model/sync/`, `login.py` and `token_manager.py` are in
  `py/packages/fastapi-identity-model/fastapi_identity_model/`.
- "The three grants" means authorization code, client credentials and refresh.

**Tally.** 77 rows: 43 protocol, 17 flow, 14 not ours, 3 caller, counted by the first owner
named in a row.

## RFC 6749

| Citation | Rule | Strength | Owner | Today | Differs from the design |
|---|---|---|---|---|---|
| `rfc6749@sha256:535362fa3b4c#section-3.2` | The endpoint URI MAY include a query component, which MUST be retained | MUST, MAY | protocol | **met** as read: `address` is passed to the HTTP client unchanged (`sync/token_client.py:55`) | None |
| `rfc6749@sha256:535362fa3b4c#section-3.2` | The endpoint URI MUST NOT include a fragment component | MUST NOT | protocol: one argument | **not met** as a check. An `address` with a fragment is accepted and the fragment is dropped before sending (run) | A caller mistake that is not reported (design 4.4) |
| `rfc6749@sha256:535362fa3b4c#section-3.2` | Requests to the token endpoint use TLS (the server MUST require it) | MUST (on the server) | protocol: one argument | **not met**. A token request to an `http` address is sent and its answer is a success (run) | No check, no stated choice (design 4.10) |
| `rfc6749@sha256:535362fa3b4c#section-3.2` | Parameters sent without a value MUST be treated as if they were omitted | MUST (on the server) | protocol: an empty REQUIRED value is a missing one, refused before sending | **met** for `code` and `client_id`, which raise `InvalidArgumentError` (`core/models.py:954`, `core/client_auth.py:131-136`) (run). **Not met** for `refresh_token`, `device_code`, `redirect_uri` and `code_verifier`, which are sent as `name=` (run). An empty `scope` is sent as `scope=` by the client credentials and refresh grants (run) and dropped by token exchange and device | Half done |
| `rfc6749@sha256:535362fa3b4c#section-3.2` | Response parameters MUST NOT be included more than once | MUST NOT | protocol | **not met**. A JSON body with `access_token` twice is a success and the last value wins (run) | None; the callback table lists the same rule for the redirect |
| `rfc6749@sha256:535362fa3b4c#section-3.3` | `scope` is a space-delimited list of case-sensitive strings from a restricted character set | prose (ABNF) | protocol | **not met** as a check: any string is sent (`core/token_client_logic.py:83-84`, `:171-172`, `:273-274`) | None |
| `rfc6749@sha256:535362fa3b4c#section-4.1.3` | `grant_type` MUST be `authorization_code`; `code` is REQUIRED | MUST, REQUIRED | protocol | **met** (`core/token_client_logic.py:164-168`); an empty `code` raises when the request is built (run) | None |
| `rfc6749@sha256:535362fa3b4c#section-4.1.3` | `redirect_uri` is REQUIRED if it was in the authorization request, and the values MUST be identical | MUST, REQUIRED | flow: the flow state carries it (design 4.2). *Tie* to the authorization request | **caller**. The field is a required `str` (`core/models.py:940`), so a request whose authorization request had none cannot leave it out, and an empty string is sent (run) | Decided by the caller |
| `rfc6749@sha256:535362fa3b4c#section-4.1.3` | The server MUST authenticate the client, check the code was issued to it, verify the code and check `redirect_uri` | MUST | not ours | — | — |
| `rfc6749@sha256:535362fa3b4c#section-4.4` | The client credentials grant MUST only be used by confidential clients; `grant_type` MUST be `client_credentials`; `scope` is OPTIONAL (`#section-4.4.2`) | MUST, REQUIRED | protocol | **met**: a request with no credential raises `ClientAuthMethodError` before sending (`core/token_client_logic.py:82-90`) (run) | None |
| `rfc6749@sha256:535362fa3b4c#section-4.4.3` | A refresh token SHOULD NOT be included in the response | SHOULD NOT | not ours | A `refresh_token` in the response is handed through in `token` | — |
| `rfc6749@sha256:535362fa3b4c#section-5.1` | A successful response carries `access_token` and `token_type` | REQUIRED | protocol | **met** for the three grants: a 200 without either is a failure with `TokenErrorKind.INVALID_TOKEN_RESPONSE` (`core/response_processors.py:593-618`). **Not met** for the device grant: a 200 with body `{}` is `is_successful=True` with `token={}`, and so is a 200 carrying `{"error": "authorization_pending"}` (`core/device_auth_logic.py:193-213`) (run) | The device grant accepts what the others refuse. The design does not say whether a malformed success is a returned refusal or a raised check (see the design points) |
| `rfc6749@sha256:535362fa3b4c#section-5.1` | The `token_type` value is case insensitive | prose | protocol | **met** where it is compared (`core/token_client_logic.py:207`). The value is handed through as sent | None |
| `rfc6749@sha256:535362fa3b4c#section-7.1` | The client MUST NOT use an access token if it does not understand the token type | MUST NOT | protocol: the types the library can use are known to it | **caller**. Any non-empty string is accepted: a response with `token_type` `mac` is a success (run). The fastapi token manager checks the type itself (`token_manager.py:308`) | A check a rule governs, made in middleware (design 4.7) |
| `rfc6749@sha256:535362fa3b4c#section-5.1` | `expires_in` is the lifetime in seconds; `refresh_token` is OPTIONAL | RECOMMENDED, OPTIONAL | protocol | **not met** as a typed result. `token` is the raw JSON object: `expires_in` `"soon"` and `refresh_token` `5` are a success (run). The fastapi token manager validates `expires_in` itself (`token_manager.py:109-124`) | The result does not say what was issued (design 4.10); parsing is in middleware |
| `rfc6749@sha256:535362fa3b4c#section-5.1` | `scope` is OPTIONAL if identical to the scope requested; otherwise REQUIRED (the server MUST send it when the granted scope differs, `#section-3.3`) | REQUIRED, OPTIONAL | protocol: the request and the response are both in the one call | **not met**. Nothing reads the response `scope`. A request for `read` answered with `scope` `admin` is a plain success (run), and when `scope` is absent the result does not say the granted scope is the requested one | The result does not say what was granted (design 4.10) |
| `rfc6749@sha256:535362fa3b4c#section-5.1` | The parameters are a JSON object in an `application/json` body | prose | protocol | The body must parse as a JSON object. The media type is not looked at | None |
| `rfc6749@sha256:535362fa3b4c#section-5.1` | The client MUST ignore unrecognized value names in the response | MUST | protocol | **met**: unknown members are kept in `token` and never refused | None |
| `rfc6749@sha256:535362fa3b4c#section-5.1` | The server MUST send `Cache-Control: no-store` and `Pragma: no-cache` | MUST | not ours | — | — |
| `rfc6749@sha256:535362fa3b4c#section-5.2` | An error response carries `error`, one of `invalid_request`, `invalid_client`, `invalid_grant`, `unauthorized_client`, `unsupported_grant_type`, `invalid_scope`, and optionally `error_description` and `error_uri` | REQUIRED, OPTIONAL | not ours (the server emits them); protocol returns them as a typed refusal with a kind (design 4.4) | **not met**. No grant returns the error code as a field or sets a kind for a server refusal; `error_kind` is `None` (run). Client credentials and authorization code put the whole response body into the `error` string (`core/response_processors.py:651-654`, `:688-691`) (run). Refresh returns the status code only (`:723`). `error_uri` is dropped everywhere | "The server said no" has no kind and no typed error on any grant in this capability |
| `rfc6749@sha256:535362fa3b4c#section-5.2` | The server answers 400, or 401 with `WWW-Authenticate` for a failed `Authorization` header | MUST, MAY | not ours | The status code appears only inside the `error` text | — |
| `rfc6749@sha256:535362fa3b4c#section-5.2` | `error` and `error_description` MUST NOT include characters outside a printable ASCII set | MUST NOT | not ours | The values are copied into `error` and into logs without a check on type or content: a `slow_down` response whose `error_description` is a JSON object returns that object as `error` (`core/device_auth_logic.py:244`) (run) | — |
| `rfc6749@sha256:535362fa3b4c#section-6` | `grant_type` MUST be `refresh_token`; `refresh_token` is REQUIRED | MUST, REQUIRED | protocol | **met** for the shape (`core/token_client_logic.py:269-272`). An empty `refresh_token` is sent (run) | A caller mistake that is not reported |
| `rfc6749@sha256:535362fa3b4c#section-6` | The requested `scope` MUST NOT include any scope not originally granted | MUST NOT | flow: needs the scope granted earlier | **caller** | None; the refresh flow is 5.1 in the design |
| `rfc6749@sha256:535362fa3b4c#section-6` | If a new refresh token is issued, the client MUST discard the old one and replace it | MUST | flow (the refresh flow hands back the new value) and caller (storage) | **caller**. The library returns the JSON object; a refused response keeps what the server issued on `rejected_token` (`core/response_processors.py:708-719`). The fastapi token manager does the replacing (`token_manager.py:298-313`) | A decision a rule governs, made in middleware (design 4.7) |
| `rfc6749@sha256:535362fa3b4c#section-6` | The server MUST require authentication, bind the refresh token to the client, validate it, and keep a new refresh token's scope identical | MUST | not ours | — | — |

## RFC 7636 and RFC 9700

| Citation | Rule | Strength | Owner | Today | Differs from the design |
|---|---|---|---|---|---|
| `rfc7636@sha256:1dd39bd17081#section-4.1` | The client creates a code verifier for each authorization request | prose | flow: start generates it (design 4.2). *Tie* to the authorization request | **caller**. `generate_pkce_pair` is a helper; the fastapi login router calls it (`login.py:213`) | Generation is in middleware |
| `rfc7636@sha256:1dd39bd17081#section-4.1` | The verifier is 43 to 128 characters from `A-Z a-z 0-9 - . _ ~` | prose (ABNF) | protocol | **met** by the generator (`core/pkce.py:18-36`). **Not met** for a verifier the caller supplies: `generate_code_challenge` checks the length and not the characters, so a verifier with a space, `!` and `*` gets a challenge (run), and `AuthorizationCodeTokenRequest.code_verifier` is not checked at all: `abc` is sent (run) | A caller mistake that is not reported |
| `rfc7636@sha256:1dd39bd17081#section-4.1` | The verifier SHOULD have enough entropy; a 32-octet random sequence is RECOMMENDED | SHOULD, RECOMMENDED | protocol | **met**: `secrets`, 128 characters by default (`core/pkce.py:15`, `:36`) (run) | None |
| `rfc7636@sha256:1dd39bd17081#section-4.2` | `S256`: the challenge is the base64url SHA-256 of the ASCII verifier | prose | protocol | **met** (`core/pkce.py:64-66`); the RFC's Appendix B value is reproduced (run) | None |
| `rfc7636@sha256:1dd39bd17081#section-4.2` | A client capable of `S256` MUST use it; `plain` is permitted only to a client that cannot | MUST | protocol | **not met** as a fixed behaviour. `S256` is the default and `method="plain"` is accepted by `generate_code_challenge` and `generate_pkce_pair` (`core/pkce.py:67-68`) (run), and by `build_authorization_url` (`core/authorize_url.py:100-103`) | An option where design 4.10 says there is none |
| `rfc9700@sha256:c00e2234fcd7#section-2.1.1` | Clients SHOULD use challenge methods that do not expose the verifier in the authorization request | SHOULD | protocol | Same as the row above | Same |
| `rfc7636@sha256:1dd39bd17081#section-4.3` | `code_challenge` is REQUIRED in the authorization request; `code_challenge_method` defaults to `plain` when absent | REQUIRED, OPTIONAL | flow: start. *Tie* to the authorization request | `build_authorization_url` requires the two together (`core/authorize_url.py:92-96`). Not this capability | — |
| `rfc7636@sha256:1dd39bd17081#section-4.5` | The client sends the `code_verifier` with the code | cannot tell: codecite returns only the heading of this section | flow: complete, step 5. *Tie* to the callback | **caller**: sent when the caller sets it (`core/token_client_logic.py:169-170`) | Decided by the caller |
| `rfc9700@sha256:c00e2234fcd7#section-2.1.1` | Public clients MUST use PKCE | MUST | protocol: a request with no credential is a public client's | **met**: an authorization code request with no credential and no verifier raises `ProtocolParameterError` (`PKCE_REQUIRED`) before sending (`core/token_client_logic.py:157-163`) (run) | None |
| `rfc9700@sha256:c00e2234fcd7#section-2.1.1` | For confidential clients PKCE is RECOMMENDED; a confidential OpenID Connect client MAY rely on `nonce` instead | RECOMMENDED, MAY | flow: start decides and complete follows | **caller**. A confidential request without a verifier is sent without comment (run) | The text leaves a choice; today it is made by leaving a field empty. Design 4.2 removes the choice by always using PKCE |
| `rfc7636@sha256:1dd39bd17081#section-4.4` | The server stores the challenge with the code, rejects a missing or unsupported challenge (`#section-4.4.1`) and verifies the verifier, answering `invalid_grant` (`#section-4.6`) | MUST | not ours | An `invalid_grant` reaches the caller as text only; see the RFC 6749 section 5.2 row | — |
| `rfc9700@sha256:c00e2234fcd7#section-2.1.1` | Servers MUST support PKCE, enforce the verifier, prevent downgrade and make support detectable | MUST | not ours | — | — |
| `rfc9700@sha256:c00e2234fcd7#section-2.2.2` | Refresh tokens for public clients MUST be sender-constrained or rotated; the server detects replay (`#section-4.14.2`) | MUST | not ours | The client's two halves are the rotation row above and the same-key row of the client authentication table | — |

## OpenID Connect Core

| Citation | Rule | Strength | Owner | Today | Differs from the design |
|---|---|---|---|---|---|
| `openid-connect-core-1_0@sha256:4d016752a645#section-3.1.3` | Communication with the Token Endpoint MUST utilize TLS | MUST | protocol | **not met**: see the RFC 6749 section 3.2 row | Same |
| `openid-connect-core-1_0@sha256:4d016752a645#section-3.1.3.1` | The request is an HTTP POST with form serialization | prose | protocol | **met** (`sync/token_client.py:52-55`) | None |
| `openid-connect-core-1_0@sha256:4d016752a645#section-3.1.3.2` | The server MUST validate the token request | MUST | not ours | — | — |
| `openid-connect-core-1_0@sha256:4d016752a645#section-3.1.3.3` | `token_type` MUST be `Bearer` unless another type has been negotiated | MUST | protocol: the request says whether DPoP was asked for | **not met** for a plain request: any type is a success (run). For a DPoP request see gap 4 of the client authentication table | No check |
| `openid-connect-core-1_0@sha256:4d016752a645#section-3.1.3.3` | The response MUST include `id_token` | MUST (on the server) | flow: complete knows the request asked for `openid` | **caller**. The token call does not look for it | Decided by the caller |
| `openid-connect-core-1_0@sha256:4d016752a645#section-3.1.3.3` | Clients SHOULD ignore unrecognized response parameters | SHOULD | protocol | **met** | None |
| `openid-connect-core-1_0@sha256:4d016752a645#section-3.1.3.5` | The client MUST validate the token response: RFC 6749 sections 5.1 and 10.12, then the ID Token, then the access token | MUST | flow: complete, steps 5 and 6. *Tie* to ID Token validation | **caller**. The token call checks the two REQUIRED members; everything after is a separate call the caller makes (`login.py:243-260`) | Separate, skippable calls |
| `openid-connect-core-1_0@sha256:4d016752a645#section-3.1.3.8` | The client MAY validate the access token against `at_hash` | MAY | flow. *Tie* to ID Token validation | Not this capability | — |
| `openid-connect-core-1_0@sha256:4d016752a645#section-12.2` | A refresh response is a token response that might not contain `id_token` | prose | protocol | **met**: nothing requires it | None |
| `openid-connect-core-1_0@sha256:4d016752a645#section-12.2` | An ID Token returned by a refresh has the same `iss`, `sub` and `aud` as the original, and an `auth_time` of the original authentication | MUST (stated as requirements on the token) | flow: needs the original ID Token | **not met**. Nothing compares a refreshed ID Token with the original; the refresh call does not look at `id_token` at all (run) | No owner in the library |
| `openid-connect-core-1_0@sha256:4d016752a645#section-12.2` | It SHOULD NOT have a `nonce`; if present it MUST equal the original | MUST, SHOULD NOT | flow | **caller**: `RefreshNonce` exists for the ID Token validator (`core/id_token_logic.py:375-400`); the caller has to pass it | Separate call |

## RFC 8693

| Citation | Rule | Strength | Owner | Today | Differs from the design |
|---|---|---|---|---|---|
| `rfc8693@sha256:cad0eccfa08d#section-2.1` | `grant_type` is `urn:ietf:params:oauth:grant-type:token-exchange` | REQUIRED | protocol | **met** (`core/token_exchange_logic.py:88-92`) | None |
| `rfc8693@sha256:cad0eccfa08d#section-2.1` | `subject_token` and `subject_token_type` are REQUIRED | REQUIRED | protocol | **met** as a check, reported the wrong way: an empty value raises a plain `ValueError` inside (`core/token_exchange_logic.py:43-46`), which the same call catches and **returns** as a failed response with no kind (`:237-240`) (run). A value of spaces passes and is sent (run) | A caller mistake is returned where design 4.4 says raised |
| `rfc8693@sha256:cad0eccfa08d#section-2.1` | `actor_token_type` is REQUIRED when `actor_token` is present and MUST NOT be included otherwise | MUST NOT, REQUIRED | protocol | **met** as a check, returned the same way (`core/token_exchange_logic.py:49-59`) (run) | Same |
| `rfc8693@sha256:cad0eccfa08d#section-2.1` | `resource` MUST be an absolute URI and MUST NOT include a fragment | MUST, MUST NOT | protocol | **met**, raising `ProtocolParameterError` (`core/token_exchange_logic.py:68-69`) (run) | None; the same call reports two caller mistakes two ways |
| `rfc8693@sha256:cad0eccfa08d#section-2.1` | Multiple `resource` parameters, and multiple `audience` parameters, may be used | prose | protocol | **not expressible**: both fields are `str \| None` (`core/models.py:1520-1521`) | None |
| `rfc8693@sha256:cad0eccfa08d#section-2.1` | `scope` and `requested_token_type` are OPTIONAL | OPTIONAL | protocol | **met**; an empty string is dropped without comment (`core/token_exchange_logic.py:99-106`) | None |
| `rfc8693@sha256:cad0eccfa08d#section-2.1` | The server MUST validate the subject and actor tokens | MUST | not ours | — | — |
| `rfc8693@sha256:cad0eccfa08d#section-2.2.1` | The response carries `access_token`, `issued_token_type` and `token_type` | REQUIRED | protocol | **met**: a 200 without any of the three is a failure with `INVALID_TOKEN_RESPONSE` (`core/token_exchange_logic.py:162`, `:204-216`) (run) | Returned; see the design points |
| `rfc8693@sha256:cad0eccfa08d#section-2.2.1` | `token_type` is `N_A` when the issued token is not usable as an access token | prose | protocol | Handed through in `token`; only `issued_token_type` is a typed member (`core/models.py:1550-1552`) | The result does not say what was issued |
| `rfc8693@sha256:cad0eccfa08d#section-2.2.1` | `scope` is OPTIONAL if identical to the scope requested; otherwise REQUIRED | REQUIRED, OPTIONAL | protocol | **not met**: not read, as for RFC 6749 section 5.1 | Same |
| `rfc8693@sha256:cad0eccfa08d#section-2.2.2` | An error is an RFC 6749 section 5.2 response with `invalid_request`, or `invalid_target` for a refused target | MUST, SHOULD | not ours; protocol returns it typed | **not met**. The code and description are put into the `error` text; there is no code field, no kind, and `error_uri` is dropped (`core/token_exchange_logic.py:118-157`, `:225-226`) (run). A body without `error` is echoed into the text, up to 1024 bytes (run) | No kind for "the server said no" |

## RFC 8628

| Citation | Rule | Strength | Owner | Today | Differs from the design |
|---|---|---|---|---|---|
| `rfc8628@sha256:4230ffd7f528#section-3.1` | The device authorization request is a form POST carrying `client_id` (if not authenticating) and an OPTIONAL `scope` | REQUIRED, OPTIONAL | protocol | **met** (`core/device_auth_logic.py:67-77`). `scope` is not optional in practice: the field defaults to `openid` (`core/models.py:1394`), so a request made without naming a scope asks for one (run) | A default no rule asks for |
| `rfc8628@sha256:4230ffd7f528#section-3.1` | All requests from the device MUST use TLS | MUST | protocol: one argument | **not met**: a request to an `http` device authorization endpoint is attempted (run) | No check |
| `rfc8628@sha256:4230ffd7f528#section-3.1` | The client SHOULD only start a device authorization request when prompted by the user | SHOULD | caller | **caller** | None |
| `rfc8628@sha256:4230ffd7f528#section-3.2` | The response carries `device_code`, `user_code`, `verification_uri` and `expires_in` | REQUIRED | protocol | **met** for presence: a missing one is a failure, with no kind (`core/device_auth_logic.py:103-125`). Types are not checked: an integer `device_code` and a list `user_code` are a success, and `expires_in` 1.9 becomes 1 (run) | No kind |
| `rfc8628@sha256:4230ffd7f528#section-3.2` | `verification_uri_complete` is OPTIONAL | OPTIONAL | protocol | Handed through unchecked (`core/device_auth_logic.py:135`) | None |
| `rfc8628@sha256:4230ffd7f528#section-3.2` | `interval`: if no value is provided, clients MUST use 5 as the default | MUST | protocol: decidable from the one response | **caller**. `interval` is `None` when absent (run); a docstring tells the caller to use 5 (`sync/device_auth.py:84-86`). An `interval` of -3 is returned as -3 (run) | A MUST left to a docstring |
| `rfc8628@sha256:4230ffd7f528#section-3.2` | An error is an RFC 6749 section 5.2 response | prose | not ours; protocol returns it typed | **not met**: the whole response body is put into the `error` text, and the response has no kind field (`core/device_auth_logic.py:140-144`) (run) | No kind |
| `rfc8628@sha256:4230ffd7f528#section-3.3.1` | With `verification_uri_complete`, clients MUST still display the `user_code`; showing the textual URI is RECOMMENDED | MUST, RECOMMENDED | caller: what the user is shown | **caller**. The successful response logs the `user_code` at info level (`core/device_auth_logic.py:129`) | None |
| `rfc8628@sha256:4230ffd7f528#section-3.4` | `grant_type` MUST be `urn:ietf:params:oauth:grant-type:device_code`; `device_code` is REQUIRED | MUST, REQUIRED | protocol | **met** for the shape (`core/device_auth_logic.py:178-182`). An empty `device_code` is sent (run) | A caller mistake that is not reported |
| `rfc8628@sha256:4230ffd7f528#section-3.5` | A granted request gets an RFC 6749 section 5.1 response | prose | protocol | **not met**: see the RFC 6749 section 5.1 row; any JSON object on a 200 is a success | Same |
| `rfc8628@sha256:4230ffd7f528#section-3.5` | `authorization_pending`: the client SHOULD repeat the request, and MUST wait at least `interval` seconds (5 if none) before each new request | MUST, SHOULD | flow: the interval comes from the earlier response | **caller**. `poll_device_token` makes one request, takes no interval and never waits (`sync/device_auth.py:68`, `:83-94`). The code is returned as `error_code` (`core/device_auth_logic.py:241-251`) (run) | No owner in the library; the device flow is 5.1 in the design |
| `rfc8628@sha256:4230ffd7f528#section-3.5` | `slow_down`: the interval MUST be increased by 5 seconds for this and all subsequent requests | MUST | flow: the interval is carried from poll to poll | **caller**; returned as `error_code` (run) | Same |
| `rfc8628@sha256:4230ffd7f528#section-3.5` | `access_denied` and `expired_token` end the session; the client MAY start again but SHOULD wait for user interaction | SHOULD, MAY | caller | **caller**; returned as `error_code` (run) | None |
| `rfc8628@sha256:4230ffd7f528#section-3.5` | On any other error code the client MUST stop polling | MUST | flow | **caller**, and hard to do: any other code (`invalid_client`, `invalid_grant`) comes back with `error_code` `None` and the code only inside the text, the same shape as a network failure or an unparseable body (`core/device_auth_logic.py:253-257`) (run) | The result does not say what happened |
| `rfc8628@sha256:4230ffd7f528#section-3.5` | On a connection timeout clients MUST reduce their polling frequency before retrying; exponential backoff is RECOMMENDED | MUST, RECOMMENDED | flow | **caller**. A poll is never retried by the library (`sync/device_auth.py:66-68`); a transport failure is a failed response with `error_code` `None` (run), and a docstring advises doubling | Same |
| `rfc8628@sha256:4230ffd7f528#section-3.2` | `expires_in` is the lifetime of the `device_code` and `user_code` | prose | flow: start records the time, each poll checks it | **caller**. Nothing records when the codes were issued | No owner in the library |

## Gaps

Each gap names the rules it breaks by citation. "Existing issue" was checked with
`gh issue list -R jamescrowley321/identity-model --state all --search` on 2026-12-24 for
`response body error message`, `raw response body`, `device error kind`,
`token exchange error kind`, `issued_token_type`, `INVALID_TOKEN_RESPONSE`,
`empty refresh_token`, `empty device_code`, `PKCE plain`, `code_verifier`,
`generate_code_challenge`, `device token response access_token`,
`device authorization response`, `DeviceTokenResponse`, `interval default 5`, `slow_down`,
`token endpoint https`, `token endpoint http scheme`, `error_description`, `refresh ID token`,
`scope response`, `token_type Bearer`, `unknown token_type`,
`DeviceAuthorizationRequest scope openid`, `ValueError token exchange`, `verification_uri`,
`user_code log`, `invalid_grant error code`, `duplicate JSON member`, `multiple resource` and
`RFC 8707 resource`. Several issues named below are open although `release/v5` already
contains their change; the tree, not the issue state, is what was measured.

Not repeated: DPoP on the client credentials, device and token exchange grants, the `Bearer`
answer to a DPoP request, the empty-string `client_secret`, and the guessed authentication
method are gaps 7, 4, 6 and 2 of `client-auth-token-binding.md`. The verifier generated in
middleware is gap 7 of `authorization-callback.md`.

1. **No grant in this capability has an error kind for "the server said no" or for a network
   failure, and the OAuth error code is not a field.** `TokenErrorKind` has two members, both
   for checks the library makes on a 200. A 400 `invalid_grant`, a 401, a timeout and a 200
   that is not JSON all come back with `error_kind` `None` and a sentence in `error` (run).
   `DeviceAuthorizationResponse` and `DeviceTokenResponse` have no kind field at all;
   `DeviceTokenResponse.error_code` is set for four codes only. `error_uri` is dropped
   everywhere. Breaks nothing in a specification; the rules it leaves the caller unable to
   follow are `rfc6749@sha256:535362fa3b4c#section-5.2`,
   `rfc8693@sha256:cad0eccfa08d#section-2.2.2` and the "any other error code … MUST stop
   polling" sentence of `rfc8628@sha256:4230ffd7f528#section-3.5`. It differs from design 4.4.
   **Breaking, 5.0.** identity-model#791 (typed OAuth error for token-endpoint errors) and
   identity-model#777 (`error_uri` on token exchange) cover parts; neither covers the device
   endpoint or network failures.
2. **Raw response bodies are put into error messages.** Client credentials and authorization
   code: the whole body (`core/response_processors.py:651-654`, `:688-691`). Device
   authorization: the whole body (`core/device_auth_logic.py:140-144`). Device token: the
   whole body when it is not a JSON object (`:228-239`), and `error_description` verbatim,
   whatever its JSON type, for the four polling codes (`:244`). Token exchange: 1024 bytes of
   a body that has no `error` member, and `error_description` verbatim otherwise
   (`core/token_exchange_logic.py:118-157`). All confirmed by running. The refresh grant alone
   returns a fixed message (`core/response_processors.py:722-723`). The fastapi login router
   logs the authorization code message at warning level (`login.py:255`). No rule read here
   forbids it; it follows from gap 1, because with no typed error the text is the only
   carrier. **Breaking, 5.0** (the messages change). identity-model#1182 fixed the refresh
   path and names the same defect for the fastapi token manager; identity-model#791.
3. **The device token call accepts any JSON object on a 200 as tokens.** `{}` is a success
   (run). Breaks `rfc6749@sha256:535362fa3b4c#section-5.1` (through
   `rfc8628@sha256:4230ffd7f528#section-3.5`), which the other grants enforce. **Breaking,
   5.0.** No issue.
4. **The device authorization response is not checked beyond presence, and the default
   interval is not applied.** Non-string codes are a success, a negative `interval` is handed
   on, and an absent `interval` is `None`. Breaks the "clients MUST use 5 as the default"
   sentence of `rfc8628@sha256:4230ffd7f528#section-3.2` unless the caller reads the
   docstring. **Breaking, 5.0** (input accepted today would be refused; `interval` stops being
   optional). No issue.
5. **Empty required values are still sent.** `refresh_token`, `device_code`, `redirect_uri`
   and `code_verifier` go out as `name=`; a `subject_token` of spaces passes its check (all
   run). Breaks the REQUIRED rows of `rfc6749@sha256:535362fa3b4c#section-6`,
   `rfc8628@sha256:4230ffd7f528#section-3.4` and `rfc8693@sha256:cad0eccfa08d#section-2.1`,
   read with `rfc6749@sha256:535362fa3b4c#section-3.2`. **Breaking, 5.0.** identity-model#1229
   names `code`, `token` and `client_id` only, and that part is in the tree;
   identity-model#714 covers whitespace in token exchange.
6. **Token exchange returns the caller's mistakes instead of raising them.** A missing
   `subject_token` or a mismatched `actor_token` pair raises a plain `ValueError` that the same
   call turns into a failed response with no kind, while a bad `resource` on the same request
   raises a typed configuration error (run). No rule is broken; it differs from design 4.4
   twice (plain `ValueError`, and returned where it should raise). **Breaking, 5.0.**
   identity-model#1123 and identity-model#1133 cover remaining `ValueError`s in general.
7. **The PKCE helpers offer `plain`, raise plain `ValueError`, and do not check a supplied
   verifier.** `core/pkce.py:35`, `:62`, `:67-70`; a non-ASCII verifier raises
   `UnicodeEncodeError` (run). Breaks the MUST of `rfc7636@sha256:1dd39bd17081#section-4.2`
   for a caller who passes `plain`, and the verifier syntax of `#section-4.1` for one who
   supplies their own. Differs from design 4.10 ("PKCE is always `S256`") and 4.4.
   **Breaking, 5.0.** identity-model#1235 asks for the Go and Rust helpers to take a challenge
   method, which is the option design 4.10 removes; a person has to pick.
8. **Token and device authorization requests are sent to `http` addresses.** Breaks
   `openid-connect-core-1_0@sha256:4d016752a645#section-3.1.3` and
   `rfc8628@sha256:4230ffd7f528#section-3.1`; `rfc6749@sha256:535362fa3b4c#section-3.2` puts
   the same duty on the server. **Breaking, 5.0** (input accepted today would be refused; local
   test servers are affected). No issue; identity-model#1252 is about the authorization URL
   builders.
9. **Any `token_type` is accepted.** Breaks `rfc6749@sha256:535362fa3b4c#section-7.1` and
   `openid-connect-core-1_0@sha256:4d016752a645#section-3.1.3.3` unless the caller checks; the
   fastapi token manager does. **Breaking, 5.0.** No issue for the plain case;
   identity-model#956 lists DPoP downgrade handling.
10. **The token response is an untyped JSON object, and the granted scope is never reported.**
    `expires_in`, `refresh_token`, `scope` and `id_token` are whatever the server sent. Leaves
    the scope rows of `rfc6749@sha256:535362fa3b4c#section-5.1` and
    `rfc8693@sha256:cad0eccfa08d#section-2.2.1` to the caller, and has put parsing in the
    fastapi token manager. Differs from design 4.10 ("a result says what happened").
    **Additive, 5.1**; in 5.0 if the contract types the token response, which gaps 1 and 9
    already reshape. identity-model#783 covers token exchange only.
11. **Nothing owns the polling rules of the device grant.** The wait, the 5-second increase,
    the back-off after a timeout, the expiry and the stop on other errors are all the caller's
    (`rfc8628@sha256:4230ffd7f528#section-3.5`). **Additive, 5.1** (design section 7 ships the
    device flow in 5.1). No issue for Python; identity-model#1009 is the Go and Rust grant.
12. **A refreshed ID Token is not compared with the original.**
    `openid-connect-core-1_0@sha256:4d016752a645#section-12.2`. **Additive, 5.1.**
    identity-model#1144.
13. **The fastapi package replaces a rotated refresh token, checks `token_type` and parses
    `expires_in`.** The first is the MUST of `rfc6749@sha256:535362fa3b4c#section-6`
    (`token_manager.py:298-313`). Differs from design 4.7. The design puts the refresh flow in
    5.1 and the fastapi rebuild in 5.0; the two do not fit together for this package, and a
    person has to pick. identity-model#1135 lists fastapi refresh follow-ups and not this.
14. **Three inputs and one output have no rule behind them.**
    `DeviceAuthorizationRequest.scope` defaults to `openid`;
    `AuthorizationCodeTokenRequest.scope` sends a parameter
    `rfc6749@sha256:535362fa3b4c#section-4.1.3` does not define (run);
    `DeviceTokenResponse.interval` is read from the error body, where
    `rfc8628@sha256:4230ffd7f528#section-3.5` defines no such member, so it is `None` for any
    conforming server; and an empty optional string is dropped by some grants and sent by
    others. **Breaking, 5.0** where a field or default is removed. identity-model#1231 asks Go
    and Rust to send `scope` on the code exchange, the opposite direction; a person has to
    pick.
15. **Small strictness the texts ask for and nothing does.** A duplicated JSON member
    (`rfc6749@sha256:535362fa3b4c#section-3.2`), a fragment on the endpoint address (same
    section), the response media type (`#section-5.1`) and the `scope` syntax (`#section-3.3`).
    Each refusal would be **breaking**, so 5.0 or a written decision not to. No issue.
16. **More than one `resource` or `audience` cannot be sent on a token exchange.**
    `rfc8693@sha256:cad0eccfa08d#section-2.1`. **Additive, 5.1.** No issue.

One thing looked like a gap and is not: `issued_token_type` is never compared with
`requested_token_type` (run). `rfc8693@sha256:cad0eccfa08d#section-2.1` leaves the issued type
"at the discretion of the authorization server" only when no type was requested, and no
sentence read here says what a client does when they differ. identity-model#712 raises it for
Go and Rust as hardening, not as a rule.

Five points are about the design, not the code.

- **Design section 2 says endpoint calls return an `error_kind` "except PAR, revocation,
  registration and device".** Measured: the three grants and token exchange have a kind only
  for the two checks the library makes on a 200. A server refusal or a network failure has
  none on any of them (gap 1). The list in 4.4 of endpoints that "have none today" is short by
  the token endpoint itself.
- **Design 4.2 says "A flow is a value plus two calls" and that "the same pattern covers …
  device authorization (the device code)".** `rfc8628@sha256:4230ffd7f528#section-3.5` has the
  client poll an unknown number of times, and says of `slow_down` that "the interval MUST be
  increased by 5 seconds for this and all subsequent requests". So the device flow is start
  plus a poll that is called repeatedly, and the flow state changes on every poll (the
  interval, and the time left). The design should say that a poll takes the state in and
  hands the changed state back, as it now does for the DPoP nonce.
- **Design 4.4 has no row for a 200 that is not a valid token response.** Today it is
  returned, with `INVALID_TOKEN_RESPONSE`. It is neither a refusal by the server nor one of
  the checks the row names ("signature, claim, `state`, `iss`, `nonce`, binding"), and section
  7 moves the neighbouring DPoP `token_type` check to "raise". The contract needs one answer
  for the missing `access_token`, `token_type` and `issued_token_type`, and gap 9's unknown
  `token_type`.
- **Design 4.10 says "PKCE is always `S256`".** `rfc7636@sha256:1dd39bd17081#section-4.2`
  reads "Clients are permitted to use "plain" only if they cannot support "S256" for some
  technical reason and know via out-of-band configuration that the server supports "plain"".
  A library that can compute SHA-256 is not such a client, so the text supports the design.
  It is recorded because identity-model#1235 goes the other way.
- **Design section 7 ships refresh as a flow in 5.1 and rebuilds the fastapi package in 5.0
  under 4.7.** `rfc6749@sha256:535362fa3b4c#section-6` reads "the client MUST discard the old
  refresh token and replace it with the new refresh token". Until the refresh flow exists the
  rebuilt package still makes that decision (gap 13).

No rule read here contradicts the design's layer split for this capability. Design 4.2 step 5
always sends the PKCE verifier; `rfc9700@sha256:c00e2234fcd7#section-2.1.1` lets a
confidential OpenID Connect client rely on `nonce` instead, so the design is stricter than the
text, which the text allows.

## Rules with no owner

Nothing in the library or the fastapi package does these today.

| Citation | Rule |
|---|---|
| `rfc6749@sha256:535362fa3b4c#section-5.2` | Return the server's error code, description and URI as typed values, for any grant |
| `rfc6749@sha256:535362fa3b4c#section-5.1` | Say which scope was granted |
| `rfc6749@sha256:535362fa3b4c#section-3.2` | Refuse a token endpoint address that is not `https`, or that has a fragment |
| `rfc6749@sha256:535362fa3b4c#section-3.2` | Treat a response member that appears twice as malformed |
| `rfc7636@sha256:1dd39bd17081#section-4.1` | Check a verifier the caller supplies |
| `openid-connect-core-1_0@sha256:4d016752a645#section-12.2` | Compare a refreshed ID Token's `iss`, `sub` and `aud` with the original |
| `rfc8628@sha256:4230ffd7f528#section-3.2` | Apply the default interval of 5; track when the device code expires |
| `rfc8628@sha256:4230ffd7f528#section-3.5` | Wait between polls, add 5 seconds on `slow_down`, back off after a timeout |
| `rfc8628@sha256:4230ffd7f528#section-3.5` | Tell "stop polling" errors apart from a transport failure |
| `rfc6749@sha256:535362fa3b4c#section-7.1` | Refuse a token type the library cannot use. The fastapi token manager does; the library does not |
| `rfc6749@sha256:535362fa3b4c#section-6` | Check that a refresh request's scope is within the scope first granted. Assigned to a flow above; nothing records the granted scope |

## Public functions with no rule

Names exported from `py_identity_model` (and `aio`) in this capability whose behaviour no rule
read here asks for.

| Name | Where | What has no rule behind it |
|---|---|---|
| `generate_code_challenge`, `generate_pkce_pair`: `method="plain"` | `core/pkce.py:67-68`, `:73-88` | The text permits `plain` only to a client that cannot do `S256`; gap 7 |
| `generate_code_verifier(length)` | `core/pkce.py:18-36` | The rule gives a range; no rule asks for the caller to choose. Harmless; raises plain `ValueError` outside the range (run) |
| `AuthorizationCodeTokenRequest.scope` | `core/models.py:943`, `core/token_client_logic.py:171-172` | RFC 6749 section 4.1.3 defines no `scope` parameter for the code exchange; gap 14 |
| `AuthorizationCodeTokenRequest.redirect_uri` as a required field | `core/models.py:940` | The rule makes it conditional on the authorization request |
| `DeviceAuthorizationRequest.scope` defaulting to `openid` | `core/models.py:1394` | The rule says OPTIONAL; gap 14 |
| `DeviceTokenResponse.interval` | `core/models.py:1480`, `core/device_auth_logic.py:243` | Read from a member the error response does not define; gap 14 |
| `DeviceTokenResponse.error_code` limited to four codes | `core/device_auth_logic.py:25-27`, `:241-257` | RFC 8628 section 3.5 adds its codes to those of RFC 6749 section 5.2; no rule singles the four out for a field; gap 1 |
| `rejected_token` on the authorization code and refresh responses | `core/models.py:996`, `:1076` | Hands back tokens from a response the library has just refused. It exists so a rotated refresh token is not lost; the design has no word for a refused response that still carries usable values |
| A failed response is truthy | `core/models.py:105-144` | `bool()` of a failed `AuthorizationCodeTokenResponse` is `True` (run). Not a rule; it is why a returned security failure reads as success |
| `exchange_token` retried with backoff on 429 and 5xx | `sync/token_exchange.py:16` | The subject token is sent again on each attempt. The code and refresh grants are single-attempt because their credential is single-use (`sync/token_client.py:62-65`); RFC 8693 section 2.1 says a subject token may have "one-time-use" semantics by type |
| `process_device_auth_response` logging the `user_code` | `core/device_auth_logic.py:129` | No rule asks for it; the code is shown to the user, and the log is not the user |

`core/token_client_logic.py`, `core/token_exchange_logic.py` and `core/device_auth_logic.py`
also expose `prepare_*`, `process_*`, `handle_*` and `log_*` functions. They are steps of one
call and are not exported from the package root.

## Where codecite fell short

Only what the two existing tables do not already list.

- **The named binary worked this time.** The callback table reports that the build under
  `target/release` could not open the corpus. On 2026-12-24 the binary at that path read
  schema 18 without complaint.
- **A list introduced by a keyword loses its items.** `requirements` for `RFC 6749 §4.1.3` and
  `§6` return "The authorization server MUST:" and nothing after the colon. Here the items are
  server rules, so nothing was lost that matters; the same shape with client rules would be.
- **Error-code definitions are dropped unless they contain a keyword.**
  `requirements` for `RFC 8628 §3.5` returns `slow_down` (it has a MUST) and
  `authorization_pending` only as a detached sentence, and omits `access_denied` and
  `expired_token`. `RFC 6749 §5.2` returns "A single ASCII error code from the following:" and
  none of the six codes.
- **A REQUIRED row can lose its name.** In `RFC 8693 §2.1` the `actor_token_type` rule comes
  back as "This is REQUIRED when the actor_token parameter is present" with no parameter name,
  and in `§2.2.1` the `scope` rule as "OPTIONAL if the scope of the issued security token is
  identical", likewise.
- **OPTIONAL-only parameters are omitted even inside a list whose other members are
  returned.** `audience`, `requested_token_type` and `actor_token` (RFC 8693 section 2.1),
  `refresh_token` (RFC 6749 section 5.1) and `verification_uri_complete` (RFC 8628 section
  3.2) were found only by `read`.
- **A rule stated as a property of a token has no subject.** The seven items of
  `OpenID Connect Core §12.2` are returned as MUSTs; whether they bind the server that issues
  the token or the client that receives it is not in the text and not in the output.
- **A rule that lives in a referenced section of the same document is found only if that
  section is asked for.** `token_type` is governed by RFC 6749 section 7.1 ("MUST NOT use an
  access token if it does not understand the token type"); `requirements` for `§5.1` lists
  7.1 among its referenced sections without that statement.

## Does the method find the known defects

Four leads were given.

- **Raw response bodies in error messages: found, but not from a rule.** The row for
  `rfc6749@sha256:535362fa3b4c#section-5.2` asks how the error members reach the caller, and
  answering it by running showed the body in the text for five of the six calls. No
  specification sentence forbids it; the finding comes from the owner's rule that every
  endpoint has an error kind. A rule list alone would not have produced it.
- **Token exchange accepts a response without `issued_token_type` (identity-model#1232):
  the rule was found; the defect is no longer in the tree.**
  `rfc8693@sha256:cad0eccfa08d#section-2.2.1` lists the member as REQUIRED, and at the commit
  measured a 200 without it fails with `INVALID_TOKEN_RESPONSE` (run). The issue is still
  open.
- **Requests accept an empty `code`, `token` or `client_id` (identity-model#1229): found, and
  half fixed.** The rule is "Parameters sent without a value MUST be treated as if they were
  omitted" (`rfc6749@sha256:535362fa3b4c#section-3.2`), returned by `requirements`. `code` and
  `client_id` now raise (run). Reading every REQUIRED row against the same sentence surfaced
  four more values the issue does not name: `refresh_token`, `device_code`, `redirect_uri` and
  `code_verifier` (gap 5). `token` belongs to introspection and revocation and was not
  examined.
- **Device and token exchange have no error kind: found, and wider than stated.** It surfaced
  from the section 5.2 row and from `rfc8628@sha256:4230ffd7f528#section-3.5`. The device
  responses have no kind field. Token exchange has the field and sets it for one check. The
  three ordinary grants turned out to be in the same position (gap 1), which the lead and
  design section 2 both miss.

## Not determined

- `aio/token_client.py`, `aio/token_exchange.py` and `aio/device_auth.py` were not read; they
  are taken to mirror `sync/`. Every run used the sync functions.
- That a query on the endpoint address is retained on the wire: read, not run.
- The text of RFC 7636 section 4.5 (not available from the corpus, as the callback table
  says).
- RFC 8628 sections 3.3, 5 and 6 (user interaction and security considerations) beyond the one
  row from 3.3.1, and RFC 8693 sections 1, 3, 4 and 5 (token type identifiers, the `act` and
  `may_act` claims, security considerations) were not worked row by row.
- Whether anything validates an ID Token returned by a refresh in the fastapi package beyond
  what `token_manager.py:288-313` shows; the rest of that file was not read.
- What the retry decorator does with a `Retry-After` header on the client credentials, device
  authorization and token exchange calls (`sync/http_client.py`).
- The FAPI 2.0 profile's token request builders (`core/fapi.py`) were not read for this table;
  the client authentication table covers them.
- Whether `scope` on the code exchange is something a provider needs. RFC 6749 does not define
  it; identity-model#1231 suggests one does.
- Go and Rust behaviour.
