# Gap table: the authorization request

Rule-by-rule comparison of what the specifications require of a client that builds an
authorization request against what `release/v5` does, and against the API design
(`spec/design.md`, sections 4.1, 4.2, 4.4, 4.7 and 4.10; identity-brain#186, step 2). This
document changes no code and proposes none.

| | |
|---|---|
| Measured | 2026-12-24 |
| Python read at | `release/v5` commit `4ec3b73802fc896a4c9e8b7841e91d706c2836e4` |
| Rules from | codecite corpus `identity`, indexed 2026-12-05T20:04:53Z (19.1 days old on the day of measurement; 59 sources). `codecite corpora` reports it stale only because the indexed identity-model checkout moved; the specification documents are pinned by content hash and every citation below carries that pin |
| Languages | Python only. Go and Rust were not examined |

**Scope.** Everything the client sends to start an authorization: the authorization URL, a
pushed authorization request and the URL that follows it, a signed request object, the
RP-initiated logout request, and dynamic client registration and management. What comes back
on the redirect is the callback table (`authorization-callback.md`); how the client
authenticates on the pushed request is the client authentication table
(`client-auth-token-binding.md`). Rows that those tables already hold are cited, not repeated.
Rules that need a value from another step are marked *tie*.

Every document asked for is in the corpus. The FAPI 2.0 Security Profile and Message Signing
rules for the request (section 5.3.3.2 and section 5.3.2) were not in the list for this table
and were not worked.

**How to read the tables.**

- *Citation* is the pinned citation exactly as codecite prints it. A rule has no identifier of
  its own, so a row is the citation plus the rule's words.
- *Strength* is the keyword in the text. `prose` means the rule is written without an uppercase
  BCP 14 keyword and was found by reading the section.
- *Owner* is the layer the design assigns: **protocol** (decidable from one call's arguments),
  **flow** (needs a value from an earlier or later step, or the server's metadata), **caller**
  (the application or its middleware: registration, deployment, storage), **not ours** (a rule
  for the authorization server).
- *Today* is one of **met**, **not met**, **caller** (met only if the caller remembers to), or
  **cannot tell**. `(run)` means the behaviour was observed with a throwaway
  `uv run python` check on the commit above; everything else was verified by reading the code.
- Paths: `core/` is `py/src/py_identity_model/core/`, `sync/` is
  `py/src/py_identity_model/sync/`, `login.py` and `config.py` are in
  `py/packages/fastapi-identity-model/fastapi_identity_model/`.
- The four builders are `build_authorization_url` and `build_par_authorization_url`
  (`core/authorize_url.py`), `build_jar_authorization_url` (`core/jar.py`) and
  `build_end_session_url` (`core/logout_logic.py`).

**Tally.** 89 rows: 53 protocol, 17 not ours, 10 caller, 8 flow and 1 with no owner, counted
by the first owner named in a row.

## RFC 6749

| Citation | Rule | Strength | Owner | Today | Differs from the design |
|---|---|---|---|---|---|
| `rfc6749@sha256:535362fa3b4c#section-3.1` | The endpoint URI MAY include a query component, which MUST be retained when adding additional query parameters | MUST, MAY | protocol | **met** in `build_authorization_url` (`core/authorize_url.py:145`, `:171-181`): `…?foo=bar?` gets `&` (run). **Not met** in `build_par_authorization_url`: the same endpoint gives `…?foo=bar?client_id=c&request_uri=…`, so `client_id` becomes part of the value of `foo` (`core/authorize_url.py:220-225`) (run). **Not met** in `build_jar_authorization_url`: an endpoint ending in `?` gives `…authorize??client_id=c`, a parameter named `?client_id` (`core/jar.py:273-275`) (run). **Not met** in `build_end_session_url`: `…?a=b?` gives `…?a=b?state=s` (`core/logout_logic.py:254-255`) (run) | Four builders, four joining rules |
| `rfc6749@sha256:535362fa3b4c#section-3.1` | The endpoint URI MUST NOT include a fragment component | MUST NOT | not ours (the value is the server's metadata); protocol decides what to do when it has one | Three builders drop the fragment without a word (`core/authorize_url.py:115`, `:218`, `core/logout_logic.py:228-231`) (run). `build_jar_authorization_url` keeps it and appends the request after it: `…/authorize#frag?client_id=c&request=…`, which a browser never sends (`core/jar.py:273-275`) (run) | A malformed endpoint is repaired silently or passed through; neither is a typed error |
| `rfc6749@sha256:535362fa3b4c#section-3.1` | Request and response parameters MUST NOT be included more than once | MUST NOT | protocol | **met** in `build_authorization_url`: an endpoint query that already names a request parameter is refused, with a plain `ValueError` (`core/authorize_url.py:120-125`) (run). **Not met** in the other three: `…?client_id=evil` gives `client_id=evil&client_id=c` from the PAR and JAR builders, and `…?state=evil` gives `state=evil&state=s` from the logout builder (run) | Checked in one builder of four |
| `rfc6749@sha256:535362fa3b4c#section-3.1` | Parameters sent without a value MUST be treated as if they were omitted from the request | MUST (on the server) | not ours; protocol should not send an empty value for a parameter that has a meaning | `build_authorization_url` sends `state=&nonce=` for empty strings (`core/authorize_url.py:135-138`); the plain pushed request drops them (`core/par_logic.py:94-97`) (run) | Two answers for one input |
| `rfc6749@sha256:535362fa3b4c#section-3.1` | The authorization server MUST require TLS for requests to the authorization endpoint; it MUST support GET | MUST | not ours | An `http` endpoint and a relative one (`/authorize`) both build a URL (run). Only a GET URL is built | — |
| `rfc6749@sha256:535362fa3b4c#section-4.1.1` | `response_type` is REQUIRED (also `#section-3.1.1`) | REQUIRED | protocol | **met** by a default of `code` (`core/authorize_url.py:36`). An empty string is sent as `response_type=` (run) | A required parameter can be empty |
| `rfc6749@sha256:535362fa3b4c#section-4.1.1` | `client_id` is REQUIRED | REQUIRED | protocol | **not met** in `build_authorization_url`: `""` gives `client_id=`, `None` gives the text `client_id=None`, and `123` is sent as `123` (`core/authorize_url.py:129-134`) (run). The PAR URL builder refuses a blank or non-string value and `create_request_object` refuses an empty one, both with a plain `ValueError` (`core/authorize_url.py:207-215`, `core/jar.py:69-77`) (run) | Caller mistake accepted in one place, untyped in two |
| `rfc6749@sha256:535362fa3b4c#section-3.1.2` | The redirection endpoint URI MUST be an absolute URI | MUST | protocol | **met** in `build_authorization_url` and the plain pushed request, with a typed `ProtocolParameterError` (`core/authorize_url.py:109`, `core/par_logic.py:82`) (run). The check is "has a scheme" only (`core/validators.py:59`): `https:`, `javascript:alert(1)`, a value ending in a tab and a newline, and `https://rp.example/c b` all pass and are sent (run). **Not met** in `create_request_object`: `/cb` is signed into the request object (`core/jar.py:67-107`) (run). **Not checked** for `redirect_uris` in registration (`core/registration_logic.py:51-76`) (run) | One rule, applied in two places of four |
| `rfc6749@sha256:535362fa3b4c#section-3.1.2` | The redirection endpoint URI MUST NOT include a fragment component | MUST NOT | protocol | **met** in `build_authorization_url` and the plain pushed request (`core/validators.py:63`) (run). **Not met** in `create_request_object`: `https://rp.example/cb#f` is signed (run). **Not checked** in registration (run) | Same |
| `rfc6749@sha256:535362fa3b4c#section-3.1.2.3` | The client MUST include `redirect_uri` when several, part of one, or none were registered | MUST | protocol: always send it | **met**: a required argument of every builder and model (`core/authorize_url.py:34`, `core/models.py:1289`, `core/jar.py:115`) | None |
| `rfc6749@sha256:535362fa3b4c#section-3.1.2.1` | The redirection endpoint SHOULD require TLS when the response type is `code` or `token` | SHOULD | caller: deployment; see the OpenID Connect Core `redirect_uri` row for the choice it leaves | **caller**. An `http` redirect URI is accepted (run) | See that row |
| `rfc6749@sha256:535362fa3b4c#section-3.1.2.2`, `#section-3.1.2.3`, `#section-3.1.2.4` | The server requires registration, compares the URI by simple string comparison, and does not redirect to an invalid one | MUST, SHOULD | not ours | — | — |
| `rfc6749@sha256:535362fa3b4c#section-4.1.1` | `state` is RECOMMENDED and SHOULD be used against CSRF (also `#section-10.12`: the client MUST implement CSRF protection with a non-guessable value) | SHOULD, RECOMMENDED, MUST | flow: start creates the value. *Tie* to the callback | **caller**. `state` is an optional argument of every builder and model, default `None` (`core/authorize_url.py:37`, `core/models.py:1292`, `core/jar.py:118`); a URL with no `state`, no `nonce` and no PKCE challenge builds (run). No library function generates `state`. The middleware does (`login.py:214`) | Generation is in middleware. The callback table lists this (its gap 7) |

## OpenID Connect Core

| Citation | Rule | Strength | Owner | Today | Differs from the design |
|---|---|---|---|---|---|
| `openid-connect-core-1_0@sha256:4d016752a645#section-3.1.2.1` | `scope` is REQUIRED and OpenID Connect requests MUST contain the `openid` scope value | MUST, REQUIRED | protocol, once a request is known to be an OpenID Connect one; flow start always is | **caller**. The default is `openid` (`core/authorize_url.py:35`, `core/models.py:1290`, `core/jar.py:116`), but `profile`, the empty string and `OpenID` are all sent (run). The middleware passes `settings.scope` unchecked (`login.py:225`; default `openid profile email`, `config.py:97`) and then requires an ID Token | Nothing says whether a request is OpenID Connect or plain OAuth, so the rule has nowhere to be applied |
| `openid-connect-core-1_0@sha256:4d016752a645#section-3.1.2.1` | The redirect URI SHOULD use `https`; it MAY use `http` for a confidential client when the provider allows it, or with a loopback host for a native application; it MAY use another scheme for a native application | SHOULD, MAY | caller states it: the text leaves the choice to the application (design 4.10) | **caller**, silently: `http://rp.example/cb` is accepted (run). Only the FAPI validator has an input for it (`native_app`, `core/fapi.py:234-270`) | A security choice accepted without being stated |
| `openid-connect-core-1_0@sha256:4d016752a645#section-3.2.2.1` | In the implicit flow the redirect URI MUST NOT use `http` unless the client is a native application, and `nonce` is REQUIRED | MUST NOT, REQUIRED | protocol: both follow from `response_type` | **not met**. `response_type="id_token"` with an `http` redirect URI and no `nonce` builds (`core/authorize_url.py:137-138`) (run) | No check keyed on the response type other than the response mode one |
| `openid-connect-core-1_0@sha256:4d016752a645#section-3.1.2.1` | The redirect URI MUST exactly match a registered value, by simple string comparison | MUST (the server compares) | not ours; protocol sends the value unchanged | **met**: the value is percent-encoded and otherwise untouched (`core/authorize_url.py:146`), surrounding whitespace included (run) | None |
| `openid-connect-core-1_0@sha256:4d016752a645#section-3.1.2.1` | `nonce`: sufficient entropy MUST be present; it carries per-session state (`#section-15.5.2`, prose) | MUST, prose | flow: start. *Tie* to ID Token validation | **caller**: an optional argument; the middleware generates and stores it (`login.py:215-220`) | In the callback table; not repeated |
| `openid-connect-core-1_0@sha256:4d016752a645#section-3.1.2.1` | `prompt`: if the parameter contains `none` with any other value, an error is returned | prose | protocol: refuse it before the request | **not met**. No `prompt` argument exists; `prompt="none login"` passes through `extra_params` (`core/authorize_url.py:143`) (run) | An untyped pass-through for a parameter with a rule |
| `openid-connect-core-1_0@sha256:4d016752a645#section-3.1.2.1` | `max_age`: when it is used, the ID Token returned MUST include `auth_time` (and `#section-3.1.3.7` step 13: the client SHOULD check `auth_time`) | MUST (on the server), SHOULD | flow: the value has to reach the ID Token check. *Tie* | **caller**. `max_age` is an `extra_params` string; `-1` is accepted (run). Nothing remembers that it was asked for | No owner; the design's flow state does not list it |
| `openid-connect-core-1_0@sha256:4d016752a645#section-3.1.2.1` | `response_mode`: use is NOT RECOMMENDED when it names the default mode for the response type (also `oauth-v2-multiple-response-types-1_0@sha256:6b0c1ee34cd1#section-2.1`) | NOT RECOMMENDED | protocol (the value), flow (the requested mode is kept for the callback, design 4.2) | **caller**. Any string is sent, `bogus` included (run); `response_mode=query` with `code` is sent | The requested mode is not recorded anywhere; the callback table lists the consequence |
| `openid-connect-core-1_0@sha256:4d016752a645#section-3.1.2.1` | `id_token_hint`: an encrypted ID Token MUST be decrypted before it is used as a hint | MUST | caller | **caller**. The library decrypts nothing | None |
| `openid-connect-core-1_0@sha256:4d016752a645#section-3.1.2.1` | `display`, `ui_locales`, `login_hint`, `acr_values`, `id_token_hint` are OPTIONAL parameters | OPTIONAL | protocol | **met** only as `extra_params` strings; no typed input, no check (`core/authorize_url.py:41`, `:143`) | None, beyond the pass-through |
| `openid-connect-core-1_0@sha256:4d016752a645#section-3.1.2.1` | The server supports GET and POST, and follows the `prompt`, `display` and `max_age` behaviours | MUST, SHOULD | not ours | — | — |
| `openid-connect-core-1_0@sha256:4d016752a645#section-6`, `rfc9101@sha256:14a98eb7f650#section-5` | If `request` is used, `request_uri` MUST NOT be used in the same request, and the reverse | MUST NOT | protocol | **met** by construction in the JAR and PAR URL builders, which send one each. **Not met** in `build_authorization_url`: `request` and `request_uri` together, beside the plain parameters, build a URL (run) | The pass-through carries parameters that have their own builders |
| `openid-connect-core-1_0@sha256:4d016752a645#section-6.1` | `response_type` and `client_id` MUST be included in the OAuth syntax, and MUST match those in the request object | MUST | protocol | `client_id`: **met**, typed (`core/jar.py:216-228`, `:262`) (run). `response_type`: **not met**. It is optional, left out by default, and not compared: `response_type="id_token"` is sent beside a request object that says `code` (`core/jar.py:236`, `:270-271`) (run) | Half the rule is checked |
| `openid-connect-core-1_0@sha256:4d016752a645#section-6.1` | A `scope` parameter containing `openid` MUST always be passed in the OAuth syntax, even when the request object has one | MUST | protocol | **not met**. `scope` is optional and left out by default (`core/jar.py:235`, `:268-269`) (run) | `rfc9101@sha256:14a98eb7f650#section-5` makes the duplicates a MAY; the builder follows that text and has no way to say the request is OpenID Connect |
| `openid-connect-core-1_0@sha256:4d016752a645#section-6.2` | With `request_uri`, `response_type`, `client_id` and a `scope` containing `openid` MUST likewise be passed in the OAuth syntax | MUST | protocol | **not met** as written. `build_par_authorization_url` sends exactly `client_id` and `request_uri` (`core/authorize_url.py:219`), which is what `rfc9126@sha256:63ff5c59d001#section-4` shows | Two texts disagree and nothing records which was chosen; see the design points |
| `openid-connect-core-1_0@sha256:4d016752a645#section-6.1`, `rfc9101@sha256:14a98eb7f650#section-4` | `request` and `request_uri` MUST NOT be included in request objects | MUST NOT | protocol | **met**, typed (`core/jar.py:61`, `:98-99`) (run) | None |
| `openid-connect-core-1_0@sha256:4d016752a645#section-6.1`, `rfc9101@sha256:14a98eb7f650#section-4` | A signed request object SHOULD contain `iss` (the client id) and `aud` (the server's issuer identifier) | SHOULD | protocol (the shape) and flow (that the audience is the issuer needs the metadata) | **met** for the shape (`core/jar.py:182-183`) (run). **Caller** for the value: `audience` is any non-empty string. `FAPI2ClientProfile` passes the issuer (`core/fapi.py:1379`) | Same pattern as the client assertion audience in the client authentication table |
| `openid-connect-core-1_0@sha256:4d016752a645#section-6.1`, `rfc9101@sha256:14a98eb7f650#section-4` | If both are applied, the request object MUST be signed, then encrypted | MUST | protocol | **not supported**: nothing encrypts. `build_jar_authorization_url` refuses a compact JWE because it cannot read its `client_id` (`core/jar.py:220-221`), so an object encrypted elsewhere cannot be sent with it | A refusal no rule asks for |
| `openid-connect-core-1_0@sha256:4d016752a645#section-6.2`, `#section-6.2.1` | A client-hosted `request_uri` uses `https`, has enough entropy, and SHOULD NOT exceed 512 characters | MUST, SHOULD NOT | caller: hosting is the application's | **not supported**. The only `request_uri` the library handles is the one a pushed request returns | None |
| `openid-connect-core-1_0@sha256:4d016752a645#section-6.3` | The server decrypts, validates the signature and assembles the parameters | MUST | not ours | — | — |

## Multiple Response Types and Form Post

| Citation | Rule | Strength | Owner | Today | Differs from the design |
|---|---|---|---|---|---|
| `oauth-v2-multiple-response-types-1_0@sha256:6b0c1ee34cd1#section-3`, `#section-5` | For `id_token` and every multiple-valued response type, the default response mode is the fragment encoding and the query encoding MUST NOT be used | MUST NOT | protocol: the client does not ask for it | **met** in `build_authorization_url`, typed, for `extra_params` and for the endpoint's own query (`core/authorize_url.py:127`, `:149-168`) (run). **Not met** in the plain pushed request: `response_type="code id_token"` with `response_mode="query"` is sent (`core/par_logic.py:102-105`) (run). **Not met** in `create_request_object`: the same pair is signed (`core/jar.py:207`) (run). `query.jwt` with `code id_token` is accepted by all three (run); the JARM text that would decide it was not read for this table | One rule, applied in one place of three |
| `oauth-v2-form-post-response-mode-1_0@sha256:5c776e43611a#section-2` | A client that asks for `form_post` MUST be able to process the POST | MUST | flow: complete parses by the mode start asked for (design 4.2, step 1) | **caller**. The mode is requested through `extra_params` or the pushed request's `response_mode` field (`core/models.py:1301`) and recorded nowhere | In the callback table; not repeated |

## RFC 9126

| Citation | Rule | Strength | Owner | Today | Differs from the design |
|---|---|---|---|---|---|
| `rfc9126@sha256:63ff5c59d001#section-2` | The PAR endpoint URL MUST use the `https` scheme | MUST | protocol | **not met**. `address` is an unchecked string (`core/models.py:95-102`); a request to `http://as.example/par` is prepared (run, without sending). The client authentication table left this undetermined | No check |
| `rfc9126@sha256:63ff5c59d001#section-2.1` | The pushed request can be composed of any parameter applicable at the authorization endpoint, extensions included | prose | protocol | **not met** for the plain form: `PushedAuthorizationRequest` has nine authorization fields and no others (`core/models.py:1288-1301`, `core/par_logic.py:88-106`); `resource` is a `TypeError` (run), and `prompt`, `max_age`, `claims`, `acr_values`, `login_hint` and `dpop_jkt` have no field either. The signed form can carry anything as a claim | The URL builder takes anything; the pushed form of the same request takes nine things |
| `rfc9126@sha256:63ff5c59d001#section-2.1` | `request_uri` MUST NOT be provided in a pushed request | MUST NOT | protocol | **met** by construction: no field | None |
| `rfc9126@sha256:63ff5c59d001#section-2.1` | `client_id` is required; the body is a form-encoded POST | prose | protocol | **met** (`core/par_logic.py:54`, `:58`, `:89`, `sync/par.py:41`) | None |
| `rfc9126@sha256:63ff5c59d001#section-2.2` | A successful response has status 201 and carries `request_uri` and `expires_in`, a positive integer | prose (MUST on the server) | protocol: parsing | **met**, loosely: any 2xx is a success (`core/par_logic.py:115`) (run with 200), `expires_in: true` passes the integer test (`core/par_logic.py:129`) (run), and a JSON array as the body comes back as "Unexpected error during PAR: 'list' object has no attribute 'get'" (run) | A malformed answer is reported as an unexpected error |
| `rfc9126@sha256:63ff5c59d001#section-2.3` | An error response has the token endpoint's format: `error`, `error_description` | prose | protocol: returned, with an error kind (design 4.4) | **not met** for the kind: the result has `is_successful` and one `error` string holding the status code and the raw body (`core/par_logic.py:145-149`) (run) | Gap 11 of the client authentication table; not repeated |
| `rfc9126@sha256:63ff5c59d001#section-3` | With a request object, the form carries only `request` and the client authentication parameters; every other parameter MUST be a claim | MUST | protocol | **met** (`core/par_logic.py:51-54`) (run) | None |
| `rfc9126@sha256:63ff5c59d001#section-4` | The authorization request is built from `client_id` and the returned `request_uri` | prose | protocol | **met** (`core/authorize_url.py:219`) (run) | None |
| `rfc9126@sha256:63ff5c59d001#section-4` | The client MUST only use a `request_uri` value once | MUST | flow: start pushes and builds the URL in one step, so the value has one use | **caller**. `build_par_authorization_url` takes any string any number of times; `expires_in` is returned and compared with nothing | No owner in the library |
| `rfc9101@sha256:14a98eb7f650#section-5.2` | A `request_uri` supplied by the authorization server MUST be a URN | MUST (on the server's value) | not ours; protocol reads it | Any non-blank string is accepted from the response (`core/par_logic.py:127`) and by the URL builder (`core/authorize_url.py:207-215`) | None |
| `rfc9126@sha256:63ff5c59d001#section-7.5` | Clients SHOULD use PKCE, a unique `state`, or `nonce` in the pushed request against request URI swapping | SHOULD | flow: start | **caller**. All three are optional on the model (`core/models.py:1292-1295`). `FAPI2ClientProfile.pushed_authorization_request` requires `state` and a challenge (`core/fapi.py:1320-1326`) | Decision left to the caller outside the profile |
| `rfc9126@sha256:63ff5c59d001#section-2.1`, `#section-2.2`, `#section-4`, `#section-7.1`, `#section-7.2`, `#section-7.3` | The server authenticates the client, validates the request, binds the `request_uri` to the client, rejects an expired one, and SHOULD make it one-time use | MUST, SHOULD | not ours | — | — |

## RFC 9101

| Citation | Rule | Strength | Owner | Today | Differs from the design |
|---|---|---|---|---|---|
| `rfc9101@sha256:14a98eb7f650#section-4` | The request object MUST contain all the parameters used to process the authorization request | MUST | protocol | **caller**. `create_request_object` signs what it is given; nothing connects its claims to the query duplicates built in another call (see the OpenID Connect Core section 6.1 rows) | Two calls, no link |
| `rfc9101@sha256:14a98eb7f650#section-4` | Parameter names and string values MUST be JSON strings; numerical values MUST be JSON numbers | MUST | protocol | **caller**. `extra_claims` are typed `Any` and signed as given (`core/jar.py:124`, `:207`): `max_age="86400"` is signed as a string (run) | An untyped pass-through |
| `rfc9101@sha256:14a98eb7f650#section-5` | `client_id` is REQUIRED in the query and MUST match the request object's `client_id` (also `#section-6.3`, `#section-10.7`) | MUST, REQUIRED | protocol | **met**, typed: `CLIENT_ID_MISMATCH`, `NOT_A_JWT` (`core/jar.py:216-228`) (run). The claim is read from the unverified payload, which is all the client needs | None |
| `rfc9101@sha256:14a98eb7f650#section-5`, `#section-10.1` | The request object MUST be JWS signed, or signed and encrypted, with algorithms considered appropriate | MUST | protocol | **met** for signing: `none` and `HS256` are refused with a typed error, and the key strength is checked (`core/jar.py:79`, `:107`) (run) | The list is fixed (design 4.5; identity-brain#191) |
| `rfc9101@sha256:14a98eb7f650#section-5` | The client MAY duplicate request object parameters in the query | MAY | protocol | `scope` and `response_type` only (`core/jar.py:268-271`) | See the OpenID Connect Core section 6.1 rows |
| `rfc9101@sha256:14a98eb7f650#section-10.8` | Against cross-JWT confusion: never use the client id as `sub` in a request object; type it `oauth-authz-req+jwt` | prose | protocol | The type: **met** (`core/jar.py:209`) (run). `sub`: **not met**. It is not a reserved claim (`core/jar.py:40-57`), so `sub="c"` for client `c` is signed (run) | None |
| `rfc9101@sha256:14a98eb7f650#section-6.1`, `#section-6.2`, `#section-6.3`, `#section-10.2`, `#section-10.5` | The server decrypts, validates the signature and algorithm, uses only the request object's parameters, authenticates the source, and rejects `alg: none` | MUST | not ours | — | — |

## RFC 8707

| Citation | Rule | Strength | Owner | Today | Differs from the design |
|---|---|---|---|---|---|
| `rfc8707@sha256:d085d9b8e566#section-2` | `resource` MUST be an absolute URI and MUST NOT include a fragment | MUST, MUST NOT | protocol | **met** in `build_authorization_url`, typed (`core/authorize_url.py:110-111`) (run). **Not met** in `create_request_object`: `https://api/#f` is signed (run). **Not expressible** in the plain pushed request | One rule, one place of three |
| `rfc8707@sha256:d085d9b8e566#section-2`, `#section-2.1` | Multiple `resource` parameters MAY be used; in a request object they are an array of strings | MAY, prose | protocol | **not expressible** in `build_authorization_url`: `extra_params` holds one string per name, and a list fails with a plain `TypeError: unhashable type: 'list'` (run) | An untyped failure |
| `rfc8707@sha256:d085d9b8e566#section-2` | `resource` SHOULD NOT include a query; the client SHOULD give the most specific URI it can | SHOULD, SHOULD NOT | caller | **caller** | None |
| `rfc8707@sha256:d085d9b8e566#section-2` | The server SHOULD audience-restrict the token | SHOULD | not ours | — | — |

## RFC 9700

The CSRF, mix-up and open-redirector rules of section 2.1 are in the callback table. Only the
rules that constrain what the client asks for are here.

| Citation | Rule | Strength | Owner | Today | Differs from the design |
|---|---|---|---|---|---|
| `rfc9700@sha256:c00e2234fcd7#section-2.1.1` | Clients SHOULD use PKCE challenge methods that do not expose the verifier in the authorization request (`rfc7636@sha256:1dd39bd17081#section-4.2`: a client capable of `S256` MUST use it) | SHOULD, MUST | flow: start (design 4.10: always `S256`, no option) | **caller**. `plain` is accepted by all three builders (`core/authorize_url.py:100-107`, `core/par_logic.py:98-101`, `core/jar.py:84-88`) (run). A one-character challenge with `S256` is also accepted (run). The middleware fixes `S256` (`login.py:229`) | An option the design removes |
| `rfc9700@sha256:c00e2234fcd7#section-2.1.2`, `#section-4.1.3` | Clients SHOULD NOT use the implicit grant or another response type that issues access tokens in the authorization response, and SHOULD use `code` | SHOULD NOT, SHOULD | caller states it (design 4.10) | **caller**, silently: `response_type="token"` builds a URL (run) | A security choice accepted without being stated |
| `rfc9700@sha256:c00e2234fcd7#section-2.1`, `#section-4.1.3` | The server compares redirect URIs by exact string matching | MUST | not ours | — | — |

## OpenID Connect RP-Initiated Logout

| Citation | Rule | Strength | Owner | Today | Differs from the design |
|---|---|---|---|---|---|
| `openid-connect-rpinitiated-1_0@sha256:246432dafaa5#section-2` | The RP redirects the user agent to the logout endpoint; with GET the parameters are serialized in the query | prose | protocol | **met** (`core/logout_logic.py:233-257`). No POST form is built | None |
| `openid-connect-rpinitiated-1_0@sha256:246432dafaa5#section-2.1` | `end_session_endpoint` MUST use the `https` scheme | MUST (on the metadata) | not ours | An `http` endpoint is accepted (run) | — |
| `openid-connect-rpinitiated-1_0@sha256:246432dafaa5#section-2` | `id_token_hint` is RECOMMENDED | RECOMMENDED | protocol | Optional, default `None` (`core/logout_logic.py:177`); with no argument the builder returns the bare endpoint (run) | None |
| `openid-connect-rpinitiated-1_0@sha256:246432dafaa5#section-2` | `post_logout_redirect_uri` SHOULD use `https`, MAY use `http` for a confidential client when the provider allows it, and MUST have been registered | MUST, SHOULD, MAY | caller (registration; the scheme choice is stated, design 4.10) | **caller**. The value is not looked at: a relative value and one with a fragment are sent (`core/logout_logic.py:240-241`) (run), where the same mistakes in `redirect_uri` are refused | No check, and no statement of the `http` choice |
| `openid-connect-rpinitiated-1_0@sha256:246432dafaa5#section-3` | `id_token_hint` is RECOMMENDED with `post_logout_redirect_uri`; without it the provider MUST NOT redirect unless it can confirm the target another way | MUST NOT (on the server), RECOMMENDED | protocol | **not followed**: `post_logout_redirect_uri` with neither `id_token_hint` nor `client_id` builds (run). The docstring says so (`core/logout_logic.py:201-203`) | An input that the server is told to ignore |
| `openid-connect-rpinitiated-1_0@sha256:246432dafaa5#section-2` | `state` is passed back to the RP on the post-logout redirect | prose | flow: logout is a flow in 5.1 (design section 7). *Tie* | **caller**. `validate_post_logout_state` compares in constant time and raises a typed error (`core/logout_logic.py:260-296`) (run), which is what design 4.4 asks. The library does not generate the value, and `state` without a `post_logout_redirect_uri` builds (run) although it can never come back | Separate, skippable call |
| `openid-connect-rpinitiated-1_0@sha256:246432dafaa5#section-2` | `client_id`, `logout_hint` and `ui_locales` are OPTIONAL | OPTIONAL | protocol | **met** as inputs (`core/logout_logic.py:178-182`) | None |
| `openid-connect-rpinitiated-1_0@sha256:246432dafaa5#section-2`, `#section-3` | The provider supports GET and POST, validates the hint, asks the user, and redirects only to an exactly matching registered URI | MUST, SHOULD | not ours | — | — |

## RFC 7591

| Citation | Rule | Strength | Owner | Today | Differs from the design |
|---|---|---|---|---|---|
| `rfc7591@sha256:a946f977f181#section-3` | The registration request is an HTTP POST with an `application/json` body | MUST (on the endpoint) | protocol | **met** (`core/registration_logic.py:90`, `sync/registration.py:37`) | None |
| `rfc7591@sha256:a946f977f181#section-3` | The endpoint MAY require an initial access token, an OAuth 2.0 access token | MAY | protocol | **met**: sent as a Bearer header when set (`core/registration_logic.py:91-92`) | None |
| `rfc7591@sha256:a946f977f181#section-3`, `#section-5` | The endpoint MUST be protected by TLS, and the client MUST perform a TLS server certificate check | MUST | protocol | The certificate check is the HTTP client's default. An `http` address is prepared without complaint (run, without sending) | No check |
| `rfc7591@sha256:a946f977f181#section-2` | Clients using flows with redirection MUST register their redirection URI values | MUST | protocol | `redirect_uris` is a required field (`core/models.py:1731`), but an empty list is sent (run), and a `redirect_uris` key in `extra_metadata` replaces the typed field without a word (`core/registration_logic.py:74-75`) (run) | A typed field that an untyped one overrides |
| `rfc7591@sha256:a946f977f181#section-2` | `jwks_uri` and `jwks` MUST NOT both be present in the same request | MUST NOT | protocol | **not met**. `jwks` has no field and goes through `extra_metadata`; both are sent together (run) | No check |
| `rfc7591@sha256:a946f977f181#section-2`, `#section-2.1` | `grant_types` and `response_types` values correspond to each other | MUST, SHOULD (the server prevents an inconsistent state) | protocol could refuse; the text puts the SHOULD on the server | **not checked**: `grant_types=["implicit"]` with `response_types=["code"]` is sent (run) | None |
| `rfc7591@sha256:a946f977f181#section-2`, `#section-2.2`, `#section-2.3` | Other metadata: `jwks`, `software_id`, `software_version`, a `software_statement`, human-readable names with language tags | prose | protocol | Thirteen metadata names have fields (`core/registration_logic.py:24-38`); everything else is `extra_metadata` | None |
| `rfc7591@sha256:a946f977f181#section-3.2.1` | The response carries `client_id` (REQUIRED), and `client_secret_expires_at` is REQUIRED if a `client_secret` is issued | REQUIRED | protocol: parsing | `client_id`: any truthy value is accepted, the number `123` included (`core/registration_logic.py:167-174`) (run). A secret without `client_secret_expires_at` is a success (run). A JSON array as the body comes back as "Unexpected error during client registration" (run). Any 2xx is a success (`core/registration_logic.py:206`), which the docstring states | A malformed answer accepted or reported as unexpected |
| `rfc7591@sha256:a946f977f181#section-3.2.1` | The server MUST return all registered metadata, which may differ from what was requested | MUST (on the server) | no owner: someone has to notice that the server registered something else | **caller**. The body is handed back as `metadata` (`core/registration_logic.py:184`). A response that replaces the redirect URIs and turns `private_key_jwt` into `none` is a success with nothing said (run) | The result does not say what happened (design 4.10) |
| `rfc7591@sha256:a946f977f181#section-3.2.2` | An error response carries `error` (REQUIRED) and `error_description`; members not understood MUST be ignored | REQUIRED, MUST | protocol: returned, with an error kind (design 4.4) | **not met** for the kind. The result has `is_successful` and one `error` string, `invalid_redirect_uri: no` (`core/registration_logic.py:132-153`) (run); a network failure has the same shape (`core/error_handlers.py:287-297`) | No error kind, and the server's code is not a field |
| `rfc7591@sha256:a946f977f181#section-2`, `#section-3`, `#section-3.1.1`, `#section-3.2.1` | The server implements `redirect_uris`, ignores metadata it does not understand, lets a trusted software statement take precedence, and issues unique identifiers and secrets | MUST, SHOULD | not ours | — | — |

## RFC 7592

| Citation | Rule | Strength | Owner | Today | Differs from the design |
|---|---|---|---|---|---|
| `rfc7592@sha256:ddc32ae10ca9#section-2` | The client MUST use its registration access token as a Bearer token in all calls to the configuration endpoint | MUST | protocol | **met** (`core/registration_logic.py:96-101`, `:127`) | None |
| `rfc7592@sha256:ddc32ae10ca9#section-2.2` | The update request MUST include all client metadata fields as returned from the previous registration, read or update | MUST | caller holds the previous response; protocol sends what it is given | **caller**. Only the fields that are set are sent, and the server treats the rest as deleted; the model's docstring says so (`core/models.py:1764-1765`). A read response's `metadata` can be passed as `extra_metadata` | None |
| `rfc7592@sha256:ddc32ae10ca9#section-2.2` | The update MUST NOT include `registration_access_token`, `registration_client_uri`, `client_secret_expires_at` or `client_id_issued_at` | MUST NOT | protocol | **met**: dropped, also from `extra_metadata` (`core/registration_logic.py:43-48`, `:125-126`) (run) | None |
| `rfc7592@sha256:ddc32ae10ca9#section-2.2` | The client MUST include its `client_id`, the same as the one issued | MUST | protocol | **met**: a required field, and a different `client_id` in `extra_metadata` is a typed error (`core/registration_logic.py:120-123`) (run) | None |
| `rfc7592@sha256:ddc32ae10ca9#section-2.2` | A `client_secret` in the request MUST match the current one; the client cannot choose its own | MUST, MUST NOT | caller | **caller** | None |
| `rfc7592@sha256:ddc32ae10ca9#section-2.1`, `#section-2.2` | If the response includes a new client secret or registration access token, the client MUST immediately discard the previous one | MUST | caller: storage | **caller**. The response exposes both (`core/models.py:1829-1834`); nothing says whether either changed | The result does not say what happened |
| `rfc7592@sha256:ddc32ae10ca9#section-2.1`, `#section-2.2` | The value of `client_id` MUST NOT change from the initial registration response | MUST NOT (on the server) | not ours; protocol has the value to compare on update | An update answered with another `client_id` is a success (run) | No check |
| `rfc7592@sha256:ddc32ae10ca9#section-2.3` | A successful delete is answered with 204 No Content | MUST (on the server) | protocol: parsing | Any 2xx is a success (`core/registration_logic.py:235`) (run with 200); the docstring says so | None |
| `rfc7592@sha256:ddc32ae10ca9#section-2`, `#section-2.1`, `#section-2.2`, `#section-2.3` | The server protects the endpoint with TLS and answers 401, 403 or 405 as described | MUST | not ours; each reaches the client as a failed response | A 401 on read is `is_successful` false with the status in the `error` string and no kind (run) | See the `#section-3.2.2` row of RFC 7591 |

## Gaps

Each gap names the rules it breaks by citation. "Existing issue" was checked with
`gh issue list -R jamescrowley321/identity-model --state all --search` on 2026-12-24 for
`response_mode query`, `redirect_uri whitespace`, `build_par_authorization_url`, `ValueError`,
`build_jar_authorization_url`, `build_end_session_url`, `registration error kind`,
`PAR error kind`, `request_uri once`, `openid scope`, `create_request_object`,
`register_client`, `prompt none`, `post_logout_redirect_uri`, `resource indicator` and
`state nonce generate`.

1. **A rule checked by one builder is not checked by the others.** The same request can be
   written three ways (URL, plain pushed request, request object) and each way applies a
   different subset: the absolute-URI and fragment rules for `redirect_uri`
   (`rfc6749@sha256:535362fa3b4c#section-3.1.2`) and for `resource`
   (`rfc8707@sha256:d085d9b8e566#section-2`) are missing from `create_request_object`; the
   query response mode rule
   (`oauth-v2-multiple-response-types-1_0@sha256:6b0c1ee34cd1#section-3`, `#section-5`) is
   missing from the plain pushed request and from `create_request_object`. **Breaking, 5.0**
   (input accepted today would be refused). identity-model#1223 (response mode; held by
   design section 5) and identity-model#1158 (the request object's `redirect_uri`).
   identity-model#1157 is open although its change is in the tree.
2. **The absolute-URI check is "has a scheme".** `https:`, `javascript:alert(1)`, a value
   with leading or trailing whitespace and one ending in a tab and a newline pass and are
   sent. Breaks `rfc6749@sha256:535362fa3b4c#section-3.1.2` for those values. **Breaking,
   5.0.** identity-model#1158 and identity-model#1252.
3. **The four URL builders join the query four ways.** The PAR builder folds `client_id` into
   the last value of an endpoint query that ends in `?`; the JAR builder writes `??` and
   appends after a fragment; the PAR, JAR and logout builders repeat a parameter the endpoint
   already carries. Breaks the "MUST be retained" and "MUST NOT be included more than once"
   sentences of `rfc6749@sha256:535362fa3b4c#section-3.1`. **Breaking, 5.0** (output changes
   and input is refused). identity-model#1251 covers the PAR case only; identity-model#1252
   covers relative endpoints.
4. **Caller mistakes are plain `ValueError` or `TypeError`, and in a pushed request one is
   returned as a failure.** Fourteen `raise ValueError` statements across four modules:
   `core/authorize_url.py:82`, `:87`, `:94`, `:104`, `:123`, `:213`, `:215`; `core/jar.py:77`,
   `:82`, `:85`, `:96`, `:103`; `core/logout_logic.py:218`, `:222`. `core/par_logic.py:81` and
   `:84` are in the client authentication table. A plain `TypeError` comes from a list-valued
   `resource` (run). Worse: `push_authorization_request` with an empty `redirect_uri` does not
   raise at all. It returns `is_successful` false with "Unexpected error during PAR:
   redirect_uri is required" (`core/error_handlers.py:274-284`, `sync/par.py:88-89`) (run), so
   a caller mistake reads as the server or the network saying no, and no request was sent.
   No rule broken; it differs from design 4.4 in both directions. **Breaking, 5.0.**
   identity-model#1123 (held by design section 5).
5. **Required parameters can be empty or of the wrong type.** `client_id=""`,
   `client_id=None` (sent as the text `None`), `response_type=""`, `scope=""`, and empty
   `state` and `nonce` sent as `state=&nonce=`. Breaks the REQUIRED of
   `rfc6749@sha256:535362fa3b4c#section-4.1.1`. **Breaking, 5.0.** No issue.
6. **Nothing knows that a request is an OpenID Connect request.** So `openid` is not required
   in `scope`, `nonce` is not required for `id_token` response types, and an `http` redirect
   URI is accepted with them. Breaks `openid-connect-core-1_0@sha256:4d016752a645#section-3.1.2.1`
   and `#section-3.2.2.1` unless the caller checks. **Breaking, 5.0** for the flow, whose
   start is an OpenID Connect request by definition; no issue.
7. **Three security choices are accepted without being stated.** An `http` redirect URI
   (`openid-connect-core-1_0@sha256:4d016752a645#section-3.1.2.1` allows it only for some
   clients), the `plain` PKCE method (`rfc9700@sha256:c00e2234fcd7#section-2.1.1`,
   `rfc7636@sha256:1dd39bd17081#section-4.2`), and a response type that returns an access
   token from the authorization endpoint (`rfc9700@sha256:c00e2234fcd7#section-2.1.2`). Under
   design 4.10 the first and third are stated by the caller and the second has no option.
   **Breaking, 5.0.** No issue.
8. **`build_authorization_url` passes anything through `extra_params`.** `request` and
   `request_uri` together, `prompt=none login`, a negative `max_age`, an unknown
   `response_mode`. Breaks the MUST NOT of
   `openid-connect-core-1_0@sha256:4d016752a645#section-6` and
   `rfc9101@sha256:14a98eb7f650#section-5`, and the `prompt` prose of `#section-3.1.2.1`.
   **Breaking, 5.0** for the refusals; typed inputs for `prompt`, `max_age` and
   `response_mode` are additive. No issue.
9. **A request object sent by value is not tied to the parameters beside it.** `scope` and
   `response_type` are optional in `build_jar_authorization_url`, left out by default, and not
   compared with the object when given. Breaks both MUSTs of
   `openid-connect-core-1_0@sha256:4d016752a645#section-6.1` for an OpenID Connect request.
   **Breaking, 5.0** (the default changes). No issue.
10. **Endpoint URLs are not checked.** The PAR endpoint over `http`
    (`rfc9126@sha256:63ff5c59d001#section-2`), the registration endpoint over `http`
    (`rfc7591@sha256:a946f977f181#section-3`), and relative authorization and logout
    endpoints. In a flow the endpoints come from validated metadata; a protocol call takes
    them from the caller. **Breaking, 5.0.** identity-model#1252 covers the relative
    authorization endpoint only.
11. **Registration has no error kind, and the server's error code is not a field.** All four
    calls return `is_successful` and one string; a network failure, a 401 and
    `invalid_redirect_uri` are told apart only by reading the text. Differs from design 4.4,
    which names registration. **Breaking, 5.0.** No issue of its own; identity-model#1123 is
    the nearest.
12. **Malformed success responses are accepted or reported as unexpected errors.**
    `expires_in: true` on a pushed request, a non-string `client_id` and a secret without
    `client_secret_expires_at` on registration
    (`rfc7591@sha256:a946f977f181#section-3.2.1`), and a JSON array as the body of either.
    **Breaking, 5.0** (small). No issue.
13. **The registration request is not checked against itself.** `jwks` beside `jwks_uri`
    (`rfc7591@sha256:a946f977f181#section-2`), an empty `redirect_uris`, redirect URIs that
    are relative or carry a fragment, and `extra_metadata` silently replacing a typed field.
    **Breaking, 5.0** for the refusals. No issue.
14. **The registration result does not say what the server changed.** Metadata that differs
    from the request, a rotated secret or registration access token
    (`rfc7592@sha256:ddc32ae10ca9#section-2.1`), and a changed `client_id` on update are all
    plain successes. **Additive, 5.1.** No issue.
15. **The logout request is unchecked.** `post_logout_redirect_uri` is not looked at, is sent
    without `id_token_hint` or `client_id`, and `state` is sent without a redirect URI to
    come back on (`openid-connect-rpinitiated-1_0@sha256:246432dafaa5#section-2`,
    `#section-3`). The last two are inputs that do nothing. **Breaking, 5.0** if the protocol
    builder refuses them; the logout flow itself is 5.1 by design section 7. No issue.
16. **The plain pushed request cannot carry every authorization parameter.** No `resource`,
    `prompt`, `max_age`, `claims`, `acr_values` or `login_hint`
    (`rfc9126@sha256:63ff5c59d001#section-2.1`). **Additive, 5.1**; in 5.0 if flow start
    pushes the request. No issue. `dpop_jkt` is gap 14 of the client authentication table.
17. **Nothing owns the single use of a `request_uri`, or its lifetime.**
    `rfc9126@sha256:63ff5c59d001#section-4`. **Additive, 5.1**; in 5.0 if flow start pushes
    the request. No issue.
18. **`max_age` and `acr_values` do not reach the ID Token check.** They are pass-through
    strings on the way out and nothing carries them to completion
    (`openid-connect-core-1_0@sha256:4d016752a645#section-3.1.2.1`, `#section-3.1.3.7`).
    **Additive, 5.1.** No issue.
19. **`sub` is not a reserved claim of a request object.**
    `rfc9101@sha256:14a98eb7f650#section-10.8`. **Breaking, 5.0** if refused.
    identity-model#1125 lists it as an advisory.
20. **Multiple `resource` values cannot be written in a URL.**
    `rfc8707@sha256:d085d9b8e566#section-2`. **Additive, 5.1.** No issue.
21. **Encrypted request objects are not supported and the JAR URL builder refuses one made
    elsewhere.** **Additive, 5.1**, or a written decision not to support them. No issue.

Not counted again, because the callback table has it: no library function generates `state`
or `nonce`, and the middleware builds the request and fixes `S256` (its gap 7,
`login.py:213-230`). Two things about the middleware are new and break no rule: it never
pushes a request or signs one, and its logout clears the local session without calling the
provider's logout endpoint (`login.py:569-580`).

No module-level state was found in the five modules read: every module-level name is a
constant.

Five points are about the design, not the code. None is a rule that contradicts a sentence of
the design. The first three are things the rules need that the design does not yet say.

- **Design 4.2 does not say whether start pushes the request.** "Start takes the client
  configuration and returns the URL to send the user to and a flow state." With
  `rfc9126@sha256:63ff5c59d001#section-4`, "the client MUST only use a request_uri value
  once", a start that pushes makes a network call, has a refusal to return (design 4.4 says
  only that "a flow's complete call has both channels"), and holds a value with one use and a
  lifetime. Gaps 16 and 17 are 5.0 or 5.1 depending on the answer.
- **The flow state of design 4.2 has no place for `max_age` or the requested `acr_values`.**
  `openid-connect-core-1_0@sha256:4d016752a645#section-3.1.2.1` says "When max_age is used,
  the ID Token returned MUST include an auth_time Claim Value". Complete cannot check a value
  start did not keep.
- **Two texts disagree about the URL that carries a `request_uri`.**
  `openid-connect-core-1_0@sha256:4d016752a645#section-6.2` says "a scope parameter MUST
  always be passed using the OAuth 2.0 request syntax containing the openid scope value", and
  that `response_type` and `client_id` "MUST be included". The example of
  `rfc9126@sha256:63ff5c59d001#section-4` carries `client_id` and `request_uri` only, and the
  code follows it. Design section 7 says what to do when the specification and the design
  disagree, not when two specifications do.
- **Design 4.4 names one `ValueError`.** "the plain `ValueError` in `build_authorization_url`
  becomes a configuration error". Gap 4 counts fourteen in four modules, and one path where
  the mistake is returned.
- **Design 4.10 and the texts agree on `S256`.** "PKCE is always `S256`" is supported by
  `rfc7636@sha256:1dd39bd17081#section-4.2`: "If the client is capable of using "S256", it
  MUST use "S256"".

## Rules with no owner

Nothing in the library or the fastapi package does these today.

| Citation | Rule |
|---|---|
| `openid-connect-core-1_0@sha256:4d016752a645#section-3.1.2.1` | Require `openid` in the scope of an OpenID Connect request |
| `openid-connect-core-1_0@sha256:4d016752a645#section-3.2.2.1` | Require `nonce`, and refuse an `http` redirect URI, for the implicit response types |
| `openid-connect-core-1_0@sha256:4d016752a645#section-3.1.2.1` | Refuse `prompt=none` combined with another value |
| `openid-connect-core-1_0@sha256:4d016752a645#section-3.1.2.1` | Carry `max_age` to the ID Token check. The design names no owner either |
| `openid-connect-core-1_0@sha256:4d016752a645#section-6.1` | Send `scope` and `response_type` beside a request object, equal to its claims |
| `rfc9126@sha256:63ff5c59d001#section-2` | Refuse a PAR endpoint that is not `https` |
| `rfc9126@sha256:63ff5c59d001#section-4` | Use a `request_uri` once. The design names no owner either |
| `rfc7591@sha256:a946f977f181#section-2` | Refuse `jwks` together with `jwks_uri` |
| `rfc7591@sha256:a946f977f181#section-3.2.1` | Notice that the server registered something other than what was asked |
| `rfc7592@sha256:ddc32ae10ca9#section-2.1` | Replace the stored secret and registration access token when the server sends new ones. Assigned to the caller above; no code or documentation says so |
| `rfc9101@sha256:14a98eb7f650#section-10.8` | Keep the client id out of a request object's `sub` |
| `openid-connect-rpinitiated-1_0@sha256:246432dafaa5#section-3` | Send `id_token_hint` or `client_id` whenever `post_logout_redirect_uri` is sent |

## Public functions with no rule

Names exported from `py_identity_model` (and `aio`) in this capability whose behaviour no rule
read here asks for.

| Name | Where | What has no rule behind it |
|---|---|---|
| `build_authorization_url`: `**extra_params` | `core/authorize_url.py:41`, `:143` | A pass-through for every parameter without an argument. Two values are checked (`resource`, `response_mode=query`); the rest of gap 8 goes through it |
| `build_authorization_url`: `scope="openid"`, `response_type="code"` | `core/authorize_url.py:35-36` | No rule makes either a default. `scope` is optional in OAuth and required to contain `openid` in OpenID Connect; the default picks one without saying so |
| `build_authorization_url`, `build_par_authorization_url`, `build_end_session_url`: fragment dropped from the endpoint | `core/authorize_url.py:115`, `:218`, `core/logout_logic.py:228-231` | The rule says the endpoint has no fragment; none says to repair one |
| `build_authorization_url`: `code_challenge_method="plain"` | `core/authorize_url.py:100-107` | Gap 7 |
| `build_jar_authorization_url`: a compact JWE is refused | `core/jar.py:220-221` | `rfc9101@sha256:14a98eb7f650#section-5` allows a signed and encrypted object; gap 21 |
| `build_jar_authorization_url`: `scope`, `response_type` | `core/jar.py:235-236` | Optional duplicates under RFC 9101, required and equal under OpenID Connect Core; the function implements neither rule in full (gap 9) |
| `create_request_object`: `nbf`, `iat`, `jti` always set; `lifetime=300` with no upper bound | `core/jar.py:122`, `:184-187` | No section read here requires any of them. A lifetime of 10,000,000 seconds is accepted (run). FAPI 2.0 Message Signing has rules for them; it was not read for this table |
| `create_request_object`: `**extra_claims` | `core/jar.py:124`, `:207` | The pass-through of gap 1: `resource`, `response_mode` and `sub` are signed unchecked |
| `build_end_session_url`: returns the bare endpoint when nothing is passed; `**extra_params` | `core/logout_logic.py:183`, `:248-249` | No rule; harmless |
| `ClientRegistrationRequest.extra_metadata`, `ClientUpdateRequest.extra_metadata` | `core/registration_logic.py:74-75` | Merged last, so it overrides the typed fields (gap 13) |
| `ClientRegistrationRequest.token_endpoint_auth_method` | `core/models.py:1741` | A free string; the request models use the `ClientAuthMethod` enumeration for the same thing |
| `register_client`, `read_client`, `update_client`, `delete_client`: any 2xx is a success | `core/registration_logic.py:206`, `:215`, `:223`, `:235` | The texts say 201, 200 and 204. Documented as deliberate for providers that answer 200 |
| `PushedAuthorizationRequest`: empty `state`, `nonce` and PKCE values dropped | `core/par_logic.py:94-101` | The URL builder sends them empty; no rule covers either choice for a client |

`core/par_logic.py` and `core/registration_logic.py` also list `log_par_request`,
`prepare_par_request_data`, `process_par_response`, `prepare_registration_request`,
`prepare_update_request`, `prepare_management_headers` and the four `process_*_response`
functions in their `__all__`. They are steps of one call and are not exported from the
package root.

## Where codecite fell short

Only what the two earlier tables do not already list. One of their findings did not recur: the
named binary (`target/release`, built after theirs) opened the corpus.

- **A rule stated as a consequence has no keyword and is dropped.** "If this parameter
  contains none with any other value, an error is returned"
  (`openid-connect-core-1_0@sha256:4d016752a645#section-3.1.2.1`) is the only `prompt` rule a
  client can break, and `requirements` does not return it.
- **A section that changes another's keywords is listed only as a neighbour.**
  `openid-connect-core-1_0@sha256:4d016752a645#section-3.2.2.1` turns `nonce` from OPTIONAL to
  REQUIRED and forbids `http` redirect URIs. Asking for section 3.1.2.1 lists it as
  "referring"; nothing says that it overrides the rows above it.
- **Two documents that disagree are not connected.** OpenID Connect Core section 6.2 and
  RFC 9126 section 4 give different answers for the same URL (see the design points). Each
  is returned alone.
- **Statements lose the name of the thing they are about.** `requirements` for
  `rfc7591@sha256:a946f977f181#section-2` prints "The value of this field MUST point to a
  valid web page" three times and "It is RECOMMENDED that clients always send this field"
  twice, without the field. The `request` and `request_uri` rows of
  `rfc9101@sha256:14a98eb7f650#section-5` come out as "REQUIRED unless request_uri is
  specified" and "REQUIRED unless request is specified", without saying which is which.
- **Permissions that decide a gap are MAY-only.** "Multiple resource parameters MAY be used"
  (`rfc8707@sha256:d085d9b8e566#section-2`) and the array form of section 2.1 are not
  returned; the callback table reported the same for RFC 9207, so this is a second instance,
  not a new kind.
- **A security section of plain prose returns nothing.**
  `rfc9101@sha256:14a98eb7f650#section-10.8` (cross-JWT confusion) and
  `openid-connect-core-1_0@sha256:4d016752a645#section-15.5.2` (nonce notes) each return an
  empty list.
- **Two documents are indexed with their page layout.** `read` of RFC 7591 and RFC 7592
  returns hard-wrapped lines with indentation, so a search for a sentence across a line break
  fails; the other documents come back one paragraph per line.

## Does the method find the known leads

| Lead | Surfaced from the rule list | How |
|---|---|---|
| `response_mode=query` with front-channel tokens is accepted in PAR and JAR (identity-model#1223) | **Yes** | `codecite requirements identity "Multiple Response Types §5"` returns "the query encoding MUST NOT be used" once per response type, and `§3` returns it for `id_token`. Reading the three builders against it gives **met** in one and **not met** in two; the run confirmed all three |
| Redirect URI whitespace and a request object's fragment (identity-model#1158) | **Yes** | The two rows of `rfc6749@sha256:535362fa3b4c#section-3.1.2` came from `requirements`. Reading `core/validators.py:59` against "absolute URI" gave the scheme-only check, and `core/jar.py` has no call to it; the run confirmed both |
| The PAR authorization URL swallows `client_id` (identity-model#1251) | **Yes** | From "which MUST be retained when adding additional query parameters" (`rfc6749@sha256:535362fa3b4c#section-3.1`). The same row found two more that the issue does not name: the JAR builder's `??` and the logout builder's missing separator |
| Plain `ValueError` from the builders | **No, not from a rule** | No specification text is about exception types. It surfaced from the owner's rule in the brief (design 4.4), applied while reading each `raise`. The swallowed `ValueError` in the pushed request surfaced only from running it |
| The middleware, not the library, generates `state` and `nonce` | **Yes** | From `rfc6749@sha256:535362fa3b4c#section-10.12` and the `nonce` row of `openid-connect-core-1_0@sha256:4d016752a645#section-3.1.2.1`, as in the callback table |

## Not determined

- The FAPI 2.0 rules for the request (Security Profile section 5.3.3.2, Message Signing
  section 5.3.2) and how `FAPI2ClientProfile.pushed_authorization_request`,
  `FAPI2ClientProfile.authorization_url` and `validate_fapi_authorization_request` meet them
  (`core/fapi.py:328-454`, `:1320-1420`): read as code, not worked rule by rule.
- Whether `query.jwt` with a front-channel token response type is forbidden: the JARM text was
  not read for this table.
- The hybrid flow's `nonce` rule (`openid-connect-core-1_0@sha256:4d016752a645#section-3.3.2.1`):
  the heading was seen, the text was not read. Sections 5.5 (`claims`) and 7 (self-issued)
  were not read.
- RFC 9126 sections 5 and 6 (`require_pushed_authorization_requests` as server and client
  metadata) and RFC 9101 section 10.3 were not worked.
- That a pushed request to an `http` endpoint, and a registration to one, are actually sent:
  the request was prepared, not sent.
- OpenID Connect Dynamic Client Registration 1.0 was not in the list and was not looked for in
  the corpus; the registration rows use RFC 7591 and RFC 7592 only.
- `aio/par.py` differs from `sync/par.py` only in its awaits (compared by diff);
  `aio/registration.py` was not read.
- PKCE generation (`core/pkce.py`) belongs to the code exchange and was read only to see that
  it also raises plain `ValueError` (`core/pkce.py:35`, `:62`, `:70`).
- Go and Rust behaviour.
