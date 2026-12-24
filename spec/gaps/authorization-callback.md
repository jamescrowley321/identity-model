# Gap table: the authorization callback

Rule-by-rule comparison of what the specifications require of a client handling the
authorization response against what `release/v5` does, and against the API design
(`spec/design.md`, sections 4.1, 4.2, 4.4 and 4.7; identity-brain#186, step 2). This document
changes no code and proposes none.

| | |
|---|---|
| Measured | 2026-12-24 |
| Python read at | `release/v5` commit `17c550294d3089f71a898cce72d95e1a28e60004` |
| Rules from | codecite corpus `identity`, indexed 2026-12-05T20:04:53Z (18.9 days old on the day of measurement; 59 sources). `codecite corpora` reports it stale only because the indexed identity-model checkout moved; the specification documents are pinned by content hash and every citation below carries that pin |
| Languages | Python only. Go and Rust have no callback parsing or `iss` check (identity-model#1004) |

**Scope.** Everything the client does with the redirect back from the authorization server:
parsing, `state`, the RFC 9207 `iss` parameter, error responses, the code, mix-up defence, and
JARM as far as it changes those rules. The token request and ID Token validation are other
capabilities; rules that tie the callback to them are listed and marked *tie*.

**How to read the tables.**

- *Citation* is the pinned citation exactly as codecite prints it. A rule has no identifier of
  its own, so a row is the citation plus the rule's words.
- *Strength* is the keyword in the text. `prose` means the rule is written without an uppercase
  BCP 14 keyword and was found by reading the section. FAPI 2.0 writes `shall` in lower case.
- *Owner* is the layer the design assigns: **protocol** (decidable from one call's arguments),
  **flow** (needs a value from an earlier step, or decides whom to trust), **caller** (the
  application or its middleware: storage, deployment, pages), **not ours** (a rule for the
  authorization server).
- *Today* is one of **met**, **not met**, **caller** (met only if the caller remembers to), or
  **cannot tell**. `(run)` means the behaviour was observed with a throwaway
  `uv run python` check on the commit above; everything else was verified by reading the code.
- Paths: `core/` is `py/src/py_identity_model/core/`, `sync/` is
  `py/src/py_identity_model/sync/`, and `login.py` is
  `py/packages/fastapi-identity-model/fastapi_identity_model/login.py`.

**Tally.** 70 rows: 37 flow, 13 caller, 10 protocol, 10 not ours, counted by the first owner
named in a row.

## RFC 6749

| Citation | Rule | Strength | Owner | Today | Differs from the design |
|---|---|---|---|---|---|
| `rfc6749@sha256:535362fa3b4c#section-4.1.2` | A successful response carries `code` | REQUIRED | flow: complete cannot go on without a code | **caller**. A callback with neither `code` nor `error` parses as successful with `code=None`, and both validators return `SUCCESS` (`core/authorize_response.py:194-197`) (run). `login.py:420` checks | Skippable |
| `rfc6749@sha256:535362fa3b4c#section-4.1.2` | The client MUST NOT use the authorization code more than once | MUST NOT | caller: single use is enforced where the flow state is stored (design 4.7) | **caller**. Nothing in the library; `login.py:391` deletes the flow state on first use | None; the design keeps this with the caller |
| `rfc6749@sha256:535362fa3b4c#section-4.1.2` | The response carries the exact `state` the client sent | REQUIRED | flow: compares with the stored value | **caller**, successful responses only: `validate_authorize_callback_state` (`core/state_validation.py:73-96`), constant time | Separate call; returns a result |
| `rfc6749@sha256:535362fa3b4c#section-4.1.2` | The client MUST ignore unrecognized response parameters | MUST | protocol: parsing | **met** (`core/authorize_response.py:114-139`) (run) | None |
| `rfc6749@sha256:535362fa3b4c#section-4.1.2.1` | An error response carries `error`, optionally `error_description` and `error_uri`, in a restricted character set | REQUIRED, MUST NOT | not ours (the server emits them); protocol exposes them | `error` and `error_description` are fields; `error_uri` is only in `values` (`core/authorize_response.py:96-111`) | None |
| `rfc6749@sha256:535362fa3b4c#section-4.1.2.1` | An error response carries the exact `state` the client sent | REQUIRED | flow: an error response is checked like any other (design 4.2, step 4) | **not met**. `validate_authorize_callback_state` returns `ERROR_RESPONSE` before `state` is compared (`core/state_validation.py:65-71`) (run); `login.py:406-414` rejects an error before either check | Check skipped |
| `rfc6749@sha256:535362fa3b4c#section-3.1` | Request and response parameters MUST NOT be included more than once | MUST NOT | protocol: a duplicated parameter is a malformed message | **not met**. The first value wins silently for `code`, `state` and `iss` (`core/authorize_response.py:180-181`) (run). A duplicated JARM `response` is refused (`core/jarm.py:67`) | Two parsers, two answers |
| `rfc6749@sha256:535362fa3b4c#section-10.12` | The client MUST implement CSRF protection for its redirection URI | MUST | flow: start creates the value, complete checks it | **caller**. `login.py:214` and `:415`; not for error responses | Decision made in middleware |
| `rfc6749@sha256:535362fa3b4c#section-10.12` | The binding value MUST be non-guessable, and the user-agent's state MUST be kept where only the client and user-agent can reach it | MUST | flow (generation) and caller (storage) | **caller**. The middleware generates it (`login.py:214`) | Generation is in middleware |
| `rfc6749@sha256:535362fa3b4c#section-10.12` | The client SHOULD use `state` to carry the binding value | SHOULD | flow: start. *Tie* to the authorization URL | **caller** | None beyond the row above |
| `rfc6749@sha256:535362fa3b4c#section-10.5` | The redirection endpoint MUST require TLS when the client relies on the code to authenticate the resource owner | MUST, SHOULD | caller: deployment | **caller**. The parser accepts `http` and scheme-less URLs (`core/authorize_response.py:21`, `:170`) (run); it is not a TLS check | None |
| `rfc6749@sha256:535362fa3b4c#section-3.1.2.5` | The endpoint SHOULD take the credentials from the URI and redirect again, with no third-party scripts | SHOULD, SHOULD NOT | caller: the page | **met** in the middleware (`login.py:484-487`, a fixed target) | None |
| `rfc6749@sha256:535362fa3b4c#section-4.1.3` | The token request repeats the `redirect_uri` of the authorization request, identically | MUST | flow: the flow state carries it. *Tie* to the code exchange | **caller** | Not in this capability |

## RFC 9207

| Citation | Rule | Strength | Owner | Today | Differs from the design |
|---|---|---|---|---|---|
| `rfc9207@sha256:482fca2e2591#section-2` | A supporting server MUST send `iss` in authorization responses, including error responses; an `https` URL without query or fragment | MUST | not ours | — | — |
| `rfc9207@sha256:482fca2e2591#section-2.3` | The server's metadata `issuer` equals the `iss` value, and it sets `authorization_response_iss_parameter_supported` (default false, `#section-3`) | MUST | not ours; protocol reads the flag from discovery | `login.py:432-434` reads the flag | — |
| `rfc9207@sha256:482fca2e2591#section-2.4` | Clients MUST extract `iss` from authorization responses when it is present | MUST | protocol: parsing | **met** for successful responses (`core/authorize_response.py:107`). **Not met** for error responses: `issuer` is a guarded field, so reading it raises `FailedResponseAccessError` (`core/authorize_response.py:46-58`) (run); the value is reachable only through `values["iss"]` | The typed result hides the value the next check needs |
| `rfc9207@sha256:482fca2e2591#section-2.4` | Clients MUST decode the value and compare it with the issuer of the server the request was sent to | MUST | flow: the expected issuer comes from the earlier step | **caller**. `validate_authorize_callback_issuer` compares whenever `iss` is present (`core/state_validation.py:170-171`); the caller passes the expected issuer | Separate call; expected issuer is not stored with the request |
| `rfc9207@sha256:482fca2e2591#section-2.4` | The comparison MUST be simple string comparison (RFC 3986 section 6.2.1) | MUST | protocol | **met** (`core/state_validation.py:171`): a trailing slash or a case difference is a mismatch (run) | None |
| `rfc9207@sha256:482fca2e2591#section-2.4` | On a mismatch clients MUST reject the response and MUST NOT proceed with the grant | MUST, MUST NOT | flow: a failed security check raises (design 4.4) | **caller**. The function returns a `StateValidationResult`; a caller that does not read `is_valid` proceeds, and `bool()` of a failed result is `True` (run) | Returned where it should raise |
| `rfc9207@sha256:482fca2e2591#section-2.4` | For error responses, clients MUST NOT assume that the error originates from the intended authorization server | MUST NOT | flow: `state` and `iss` are checked before the error is looked at (design 4.2, step 4) | **not met**. `validate_authorize_callback_issuer` returns `ERROR_RESPONSE`, with the unverified `error` and `error_description` copied into the result, before `iss` is read (`core/state_validation.py:156-162`) (run). `FAPI2ClientProfile.validate_callback_issuer` inherits this (`core/fapi.py:1422-1429`). `login.py:406-414` logs "Authorization error from provider" and rejects before either check | Check skipped; decision made in middleware |
| `rfc9207@sha256:482fca2e2591#section-2.4` | With RFC 8414 metadata, clients MUST compare `iss` with the metadata `issuer` | MUST | flow | **caller**. The middleware passes `settings.issuer`, which discovery has already required to equal the metadata issuer (`login.py:429-435`) | Separate call |
| `rfc9207@sha256:482fca2e2591#section-2.4` | Without metadata, clients MUST decide the expected `iss` by deployment-specific means | MUST | caller: configuration | **caller**: the `expected_issuer` and `require` arguments (`core/state_validation.py:105-108`) | None |
| `rfc9207@sha256:482fca2e2591#section-2.4` | Clients talking to both supporting and non-supporting servers MUST retain state about whether each server supports `iss` | MUST | flow: part of the flow state | **caller**. `iss_parameter_supported` is an argument that defaults to `False` (`core/state_validation.py:107`); leaving it out turns the next row off without any signal | The lenient branch is the default |
| `rfc9207@sha256:482fca2e2591#section-2.4` | Clients MUST reject responses without `iss` from servers that support it | MUST | flow | **caller** for successful responses (`core/state_validation.py:186-196`) (run). **Not met** for error responses: an error with no `iss` from a supporting server returns `ERROR_RESPONSE`, not `MISSING_ISSUER` (run) | Check skipped |
| `rfc9207@sha256:482fca2e2591#section-2.4` | Clients SHOULD discard responses with `iss` from servers that do not indicate support; local policy may accept them | SHOULD | flow: a policy | **not met** as a SHOULD. A present `iss` is compared and accepted on a match whatever the flag says (`core/state_validation.py:170-184`) (run); there is no way to ask for discard | No policy input |
| `rfc9207@sha256:482fca2e2591#section-2.4` | Clients MAY accept or reject responses without `iss`, by local policy | MAY | caller: a policy | **met**: `require` (`core/state_validation.py:108`) | None |
| `rfc9207@sha256:482fca2e2591#section-2.4` | Where an ID Token is returned from the authorization endpoint, the `iss` parameter is identical to its `iss` claim | MUST | flow. *Tie* to ID Token validation (hybrid) | **caller**. No function compares the two; each can be compared with the expected issuer separately | No owner in the library |
| `rfc9207@sha256:482fca2e2591#section-4` | Clients MUST NOT allow several authorization servers to use the same issuer identifier; accepted `iss` values are unique per server | MUST NOT, MUST | caller: the set of configured servers | **caller**. The library holds no set of servers | None |
| `rfc9207@sha256:482fca2e2591#section-4` | A response that contains several issuer identifiers MUST be rejected if they do not match | MUST | flow | **not met**. A second, different `iss` parameter is dropped by the parser (`core/authorize_response.py:180-181`) and the response validates (run). Nothing compares the parameter with an ID Token or JARM `iss` | No owner in the library |
| `rfc9207@sha256:482fca2e2591#section-4` | The `iss` parameter check MAY be omitted when another issuer identifier in the response (ID Token, JARM) is checked as in section 2.4 | MAY | flow | **met** for JARM: the JWT `iss` is checked (`sync/jarm.py:149-156`) | None |

## OpenID Connect Core

| Citation | Rule | Strength | Owner | Today | Differs from the design |
|---|---|---|---|---|---|
| `openid-connect-core-1_0@sha256:4d016752a645#section-3.1.2.5` | In the code flow the parameters arrive in the query of the redirect URI, unless another response mode was asked for | MUST (on the server) | not ours; flow knows which mode it asked for | The parser reads the fragment in preference to the query whatever was requested (`core/authorize_response.py:175`) (run) | The parser decides without the request |
| `openid-connect-core-1_0@sha256:4d016752a645#section-3.1.2.6` | An error response carries `error` and `state`; other parameters SHOULD NOT be returned | REQUIRED, SHOULD NOT | not ours | — | — |
| `openid-connect-core-1_0@sha256:4d016752a645#section-3.1.2.7` | The client MUST validate the response according to RFC 6749, especially sections 4.1.2 and 10.12 | MUST | flow | **caller**; see the RFC 6749 rows | Separate, skippable calls |
| `openid-connect-core-1_0@sha256:4d016752a645#section-3.2.2.5` | Clients MUST verify that `state` equals the value in the request (implicit; hybrid by reference) | MUST | flow | **caller** | Same as above |
| `openid-connect-core-1_0@sha256:4d016752a645#section-3.3.2.8` | In the hybrid flow the client MUST check the response conforms to its response type, then validate the ID Token, access token and code hashes | MUST | flow. *Tie* to ID Token validation | **caller**. The hash checks exist (`core/id_token_logic.py:581`); no function checks the response against the requested response type | No owner for the conformance step |
| `openid-connect-core-1_0@sha256:4d016752a645#section-3.1.2.1` | `nonce` values MUST have enough entropy to be unguessable (and are bound to the session, `#section-15.5.2`, prose) | MUST, prose | flow: start. *Tie* to ID Token validation | **caller**. The middleware generates and stores it (`login.py:215-220`) and passes it to validation (`login.py:456-458`) | Generation is in middleware |

## RFC 9700

| Citation | Rule | Strength | Owner | Today | Differs from the design |
|---|---|---|---|---|---|
| `rfc9700@sha256:c00e2234fcd7#section-2.1` | Clients MUST prevent CSRF: PKCE (if the server is known to support it), `nonce`, or one-time `state` tokens bound to the user agent | MUST, MAY | flow | **caller**. The library's check always needs `state` (`core/state_validation.py:73`); the middleware sends all three | Decision made in middleware |
| `rfc9700@sha256:c00e2234fcd7#section-2.1` | A client that can talk to more than one authorization server needs a mix-up defence, and SHOULD use `iss` (RFC 9207) or another `iss` value processed the same way | REQUIRED, SHOULD | flow | **caller**; see the RFC 9207 rows | Separate, skippable call |
| `rfc9700@sha256:c00e2234fcd7#section-2.1` | Clients MUST NOT expose open redirectors (also `#section-4.11.1`) | MUST NOT | caller | **met** in the middleware: the post-login target is fixed configuration (`login.py:484-487`) | None |
| `rfc9700@sha256:c00e2234fcd7#section-2.1.1` | Clients MUST prevent code injection with PKCE or `nonce`; the challenge or nonce MUST be per transaction and bound to the client and user agent | MUST | flow: start and complete. *Tie* to the code exchange | **caller**. All in the middleware (`login.py:213-220`, `:442-444`) | Decision made in middleware |
| `rfc9700@sha256:c00e2234fcd7#section-4.4.2` | For each authorization request, clients MUST store the issuer it was sent to and bind it to the user agent | MUST | flow: the flow state carries the expected issuer (design 4.2) | **not met** as written. The library stores nothing; the middleware's flow state holds `state`, `nonce` and the verifier only (`login.py:216-220`) and takes the issuer from process-wide settings (`login.py:431`). The section does not require a defence for a client with one server | No owner today |
| `rfc9700@sha256:c00e2234fcd7#section-4.4.2.1` | On receiving the response the client MUST compare the received issuer with the stored one and abort on a mismatch, evaluating `iss` as RFC 9207 says | MUST | flow | **caller**; see the RFC 9207 rows | Returned where it should raise |
| `rfc9700@sha256:c00e2234fcd7#section-4.4.2.2` | A client that uses distinct redirect URIs as its mix-up defence MUST compare the URI the response arrived on with the one for the issuer | MUST, SHOULD (only if nothing else is available) | flow or caller; the design does not say | **not met**. No function takes the URI the response arrived on as something to compare | No owner today |
| `rfc9700@sha256:c00e2234fcd7#section-4.7.1` | Clients MUST know the server supports PKCE before relying on PKCE alone against CSRF; otherwise `state` or `nonce` MUST be used | MUST | flow | **met** by always requiring `state` when the check is called (`core/state_validation.py:73`) | None |
| `rfc9700@sha256:c00e2234fcd7#section-4.7.1` | If `state` carries application state, clients MUST protect it against tampering and swapping | MUST | caller | **caller** | None |
| `rfc9700@sha256:c00e2234fcd7#section-4.2.4` | `state` SHOULD be invalidated after its first use at the redirection endpoint | SHOULD | caller: storage (design 4.7) | **met** in the middleware (`login.py:391`); nothing in the library | None |
| `rfc9700@sha256:c00e2234fcd7#section-4.2.4` | The page rendered from the authorization response SHOULD NOT include third-party resources | SHOULD NOT | caller | **met** in the middleware (a redirect, `login.py:484`) | None |
| `rfc9700@sha256:c00e2234fcd7#section-4.5.3.2` | A client relying on `nonce` MUST validate it in the ID Token from the token endpoint and use no token until that succeeds | MUST | flow. *Tie* to ID Token validation | **caller**. The middleware validates before it writes the session (`login.py:456-458`, `:482`) | Decision made in middleware |

## RFC 7636

| Citation | Rule | Strength | Owner | Today | Differs from the design |
|---|---|---|---|---|---|
| `rfc7636@sha256:1dd39bd17081#section-4.5` | The client sends the code together with the `code_verifier` of the same transaction | cannot tell: codecite returns only the heading of this section | flow. *Tie* to the code exchange | **caller** (`login.py:442-444`) | Decision made in middleware |
| `rfc7636@sha256:1dd39bd17081#section-4.4.1` | A server that requires PKCE answers a request without a challenge with an `invalid_request` error response | MUST | not ours; it reaches the client as an ordinary error callback | — | — |

## JARM

| Citation | Rule | Strength | Owner | Today | Differs from the design |
|---|---|---|---|---|---|
| `oauth-v2-jarm@sha256:8d08881daa7c#section-2.1` | The response JWT always carries `iss`, `aud` and `exp`, and the response parameters, even for an error | MUST (on the server) | not ours; protocol requires them present | **met**: absence is refused (`core/jarm.py:48`, `:266-270`) | None |
| `oauth-v2-jarm@sha256:8d08881daa7c#section-2.1` | Implementations SHOULD ignore unrecognized elements | SHOULD | protocol | **met** (`core/jarm.py:299-310`) | None |
| `oauth-v2-jarm@sha256:8d08881daa7c#section-2.4` | Step 2: the JWT `iss` identifies the expected issuer of this authorization process, or the client MUST refuse the response | MUST | flow: the expected issuer comes from the earlier step | **met**, raising: `process_jarm_response` refuses an empty issuer and pins `iss` (`sync/jarm.py:62-63`, `:149-156`). The caller passes the issuer | Lives in a single call with the issuer passed in, not in a flow |
| `oauth-v2-jarm@sha256:8d08881daa7c#section-2.4` | Step 3: `aud` matches the client id used in the request, or refuse | MUST | flow | **met**, raising (`sync/jarm.py:154`) | Same |
| `oauth-v2-jarm@sha256:8d08881daa7c#section-2.4` | Step 4: `exp` says the JWT is still valid, or refuse | MUST | protocol | **met**, raising (`core/jarm.py:256-270`) | None |
| `oauth-v2-jarm@sha256:8d08881daa7c#section-2.4` | Step 5: the signature MUST be checked and `alg: none` MUST NOT be accepted | MUST, MUST NOT | protocol | **met**, raising (`core/jarm.py:180-183`, `sync/jarm.py:143-156`) | None |
| `oauth-v2-jarm@sha256:8d08881daa7c#section-2.4` | The client MUST NOT process the response parameters before all checks succeed | MUST NOT | protocol | **met**: the parameters are built from verified claims only (`sync/jarm.py:149-157`) | None |
| `oauth-v2-jarm@sha256:8d08881daa7c#section-2.4` | The client performs further checks afterwards, such as CSRF detection | prose | flow: `state` after the JWT checks | **caller** for successful responses. **Not met** for errors: a JARM error response goes through the same early return (`core/state_validation.py:65-71`) | Check skipped |
| `oauth-v2-jarm@sha256:8d08881daa7c#section-2.4` | Step 1: an encrypted response is decrypted first | OPTIONAL | protocol | Not supported; the module says an encrypted response is rejected (`core/jarm.py:15-17`). Not run | None |
| `oauth-v2-jarm@sha256:8d08881daa7c#section-5.1` | The client MUST check the issuer is the expected one before using it to obtain the verification key | MUST | flow | **met** by construction: keys are resolved from the issuer the caller expects, never from the JWT (`sync/jarm.py:68-86`) | None |
| `oauth-v2-jarm@sha256:8d08881daa7c#section-2.3.1` | The JWT arrives in one `response` parameter, in the query, fragment or form body | prose | protocol | **met** (`core/jarm.py:104-132`); a form body is passed as a bare JWT (`sync/jarm.py:137`) | None |
| `fapi-message-signing-2_0@sha256:dc59c7d55017#section-5.4.2` | A client that signs up for response signing shall ask for `response_mode=jwt` and shall verify signed responses according to JARM | shall | flow: complete knows the request asked for JARM | **caller**. `FAPI2ClientProfile(jarm=True)` sets the response mode (`core/fapi.py:1353`) and only documents the verification (`core/fapi.py:1119-1121`). Nothing stops a caller parsing a plain, unsigned callback for a request that asked for JARM | Skippable; no owner for "JARM was requested, so require it" |

## FAPI 2.0 Security Profile

| Citation | Rule | Strength | Owner | Today | Differs from the design |
|---|---|---|---|---|---|
| `fapi-security-profile-2_0@sha256:26a49ad19b1f#section-5.3.3.2` | Item 5: clients shall check the `iss` parameter in the authorization response according to RFC 9207 | shall | flow | **caller**, successful responses only: `FAPI2ClientProfile.validate_callback_issuer` requires `iss` (`core/fapi.py:1422-1429`) and returns `ERROR_RESPONSE` unchecked for an error | Separate call; check skipped; returned where it should raise |
| `fapi-security-profile-2_0@sha256:26a49ad19b1f#section-5.3.3.2` | Item 4: the PKCE challenge is generated per request and bound to the client and user agent | shall | flow: start. *Tie* | **caller** | Not in this capability |
| `fapi-security-profile-2_0@sha256:26a49ad19b1f#section-5.3.2.2` | Item 7: the server shall return `iss` in the authorization response | shall | not ours; the profile checks the metadata flag (`core/fapi.py:855-863`) | — | — |
| `fapi-security-profile-2_0@sha256:26a49ad19b1f#section-5.3.3.1` | Item 4: clients shall not expose open redirectors. Item 12: starting a flow is protected against CSRF | shall | caller | **caller** | None |
| `fapi-security-profile-2_0@sha256:26a49ad19b1f#section-6.4` | A client makes one code grant call for each authorization endpoint call (listed as a possible mitigation) | prose | caller: single use of the flow state | **met** in the middleware (`login.py:391`) | None |

## Form Post and Multiple Response Types

The library parses fragments and hybrid parameters, and the fastapi package accepts
`form_post`, so both documents apply.

| Citation | Rule | Strength | Owner | Today | Differs from the design |
|---|---|---|---|---|---|
| `oauth-v2-form-post-response-mode-1_0@sha256:5c776e43611a#section-2` | The client MUST be able to process a response delivered as a form-encoded POST body, however the form was submitted | MUST | caller (reading the request) and protocol (parsing the parameters) | **met** in the middleware only: it rebuilds a URL from the body so that the URL parser can be reused (`login.py:546-567`). No library function takes a body | The parameters' transport is decided in middleware |
| `oauth-v2-form-post-response-mode-1_0@sha256:5c776e43611a#section-2` | Form action, method and no-store instructions | MUST | not ours | — | — |
| `oauth-v2-multiple-response-types-1_0@sha256:6b0c1ee34cd1#section-5` | Multi-valued response types return their parameters in the fragment; the query MUST NOT be used; each type has a required set of parameters | MUST, MUST NOT (on the server) | not ours; the client-side check is the OpenID Connect Core `#section-3.3.2.8` row | See that row | See that row |

## Gaps

Each gap names the rules it breaks by citation. "Existing issue" was checked with
`gh issue list -R jamescrowley321/identity-model --state all --search` on 2026-12-24 for
`callback`, `RFC 9207`, `validate_authorize_callback`, `JARM`, `duplicate parameter`,
`mix-up`, `form_post`, `flow` and `custom scheme redirect`.

1. **An error callback is believed before `state` and `iss` are checked.**
   Breaks `rfc9207@sha256:482fca2e2591#section-2.4` (errors are not assumed to come from the
   intended server; a response without `iss` from a supporting server is rejected; a mismatch
   is rejected), `rfc6749@sha256:535362fa3b4c#section-4.1.2.1` (`state` on error responses),
   `rfc6749@sha256:535362fa3b4c#section-10.12`,
   `fapi-security-profile-2_0@sha256:26a49ad19b1f#section-5.3.3.2` item 5, and the CSRF prose
   of `oauth-v2-jarm@sha256:8d08881daa7c#section-2.4`. Three places: both validators, the FAPI
   profile method, and the middleware. **Breaking, 5.0.** No identity-model issue; it is known
   case 1 of identity-brain#186.
2. **The parsed error response hides `iss`.** `issuer` is a guarded field, so the value the
   check needs cannot be read from an error response. Breaks
   `rfc9207@sha256:482fca2e2591#section-2.4` (extract `iss` when present). **Breaking, 5.0.**
   No issue.
3. **The checks are separate calls that return results.** Nothing runs `state` and `iss`
   together, either can be left out, and a failed result is truthy. Breaks the "MUST reject
   and MUST NOT proceed" sentence of `rfc9207@sha256:482fca2e2591#section-2.4`,
   `openid-connect-core-1_0@sha256:4d016752a645#section-3.1.2.7` and
   `rfc9700@sha256:c00e2234fcd7#section-4.4.2.1` whenever a caller forgets. **Breaking, 5.0.**
   No issue; design 4.2 and 4.4 describe the target.
4. **Nothing remembers which server the request went to, or whether it sends `iss`.** The
   expected issuer and the support flag are arguments, and the flag's default is the lenient
   branch. Breaks `rfc9700@sha256:c00e2234fcd7#section-4.4.2` and the "retain state" sentence
   of `rfc9207@sha256:482fca2e2591#section-2.4`. **Breaking, 5.0** (it is the content of the
   flow state). No issue.
5. **Duplicated response parameters are accepted and the first one wins.** Breaks
   `rfc6749@sha256:535362fa3b4c#section-3.1` and, for a second `iss`,
   `rfc9207@sha256:482fca2e2591#section-4`. The JARM extractor already refuses a duplicate.
   **Breaking, 5.0** (input accepted today would be refused). No issue.
6. **A callback with neither a code nor an error counts as a success.** Breaks
   `rfc6749@sha256:535362fa3b4c#section-4.1.2` unless the caller checks. **Breaking, 5.0.**
   No issue.
7. **The middleware makes the callback's security decisions.** It generates `state`, `nonce`
   and the verifier, orders the checks, rejects errors first, decides whether `iss` is
   required, and rebuilds a URL for `form_post`. No rule is broken beyond gap 1; it differs
   from design 4.7. **Breaking for the fastapi package, 5.0.** identity-model#602 and
   identity-model#1135 are fastapi backlogs and cover none of this.
8. **Asking for JARM does not make JARM required at the callback.** Breaks
   `fapi-message-signing-2_0@sha256:dc59c7d55017#section-5.4.2` unless the caller chooses the
   right function. identity-model#1084 covers a profile-level method and sorts it after 5.0;
   design 4.2 step 1 puts JARM parsing inside the 5.0 complete call. The two sortings disagree
   and a person has to pick. **Additive by itself; 5.0 if step 1 stands.**
9. **Several issuer identifiers in one response are never compared with each other.** The
   `iss` parameter against an ID Token returned from the authorization endpoint
   (`rfc9207@sha256:482fca2e2591#section-2.4`, `#section-4`). **Additive, 5.1** (the hybrid
   flow is not in the 5.0 flow scope). No issue.
10. **No library entry point takes a form-post body.** Meets
    `oauth-v2-form-post-response-mode-1_0@sha256:5c776e43611a#section-2` only through
    middleware code. **Additive**; needed in 5.0 if the rebuilt fastapi package keeps
    `form_post`. No issue.
11. **No way to discard an `iss` from a server that does not advertise it.** The SHOULD of
    `rfc9207@sha256:482fca2e2591#section-2.4`. **Additive, 5.1.** No issue.

One point is about the design, not the code. Design 4.2 step 3 reads "check `iss` when the
server's metadata says it sends one". `rfc9207@sha256:482fca2e2591#section-2.4` requires the
comparison whenever the parameter is **present**, and rejection of its **absence** when the
metadata says it is sent. Today's code follows the text (`core/state_validation.py:170`). The
step's wording should match the text before it becomes a contract.

## Rules with no owner

Nothing in the library or the fastapi package does these today.

| Citation | Rule |
|---|---|
| `rfc9700@sha256:c00e2234fcd7#section-4.4.2` | Store, per authorization request, the issuer it was sent to |
| `rfc9207@sha256:482fca2e2591#section-4` | Reject a response whose issuer identifiers do not match each other |
| `rfc6749@sha256:535362fa3b4c#section-3.1` | Treat a parameter that appears twice as malformed (plain responses) |
| `rfc9700@sha256:c00e2234fcd7#section-4.4.2.2` | Compare the redirect URI the response arrived on, for a client using that defence. The design names no owner either |
| `openid-connect-core-1_0@sha256:4d016752a645#section-3.3.2.8` | Check the response conforms to the requested response type |
| `fapi-message-signing-2_0@sha256:dc59c7d55017#section-5.4.2` | Require a signed response when one was requested |
| `rfc9207@sha256:482fca2e2591#section-4` | Keep accepted issuer identifiers unique across configured servers. Assigned to the caller above; no code or documentation says so |

## Public functions with no rule

Names exported from `py_identity_model` (and `aio`) in this capability whose behaviour no rule
read here asks for.

| Name | Where | What has no rule behind it |
|---|---|---|
| `is_jarm_response` | `core/jarm.py:75` | Decides the response mode from what the callback carries. The mode is fixed by the request; choosing by the response lets whoever sends the callback choose (gap 8) |
| `extract_jarm_response_jwt` | `core/jarm.py:104` | One step of `oauth-v2-jarm@sha256:8d08881daa7c#section-2.4` exported alone; it hands back an unverified JWT |
| `AuthorizeCallbackValidationResult.ERROR_RESPONSE`, and `StateValidationResult.error` / `error_description` when it is returned | `core/state_validation.py:23`, `:65-71`, `:156-162` | An outcome that reports the server's error as if it were verified; `rfc9207@sha256:482fca2e2591#section-2.4` says the opposite |
| `parse_authorize_callback_response`: fragment before query | `core/authorize_response.py:175` | No rule read here gives the fragment precedence; which part carries the response follows from the request |
| `parse_authorize_callback_response`: `http` and `https` only | `core/authorize_response.py:21`, `:170-173` | Refuses a private-use scheme callback (run), which `openid-connect-core-1_0@sha256:4d016752a645#section-3.1.2.1` allows for native applications; accepts a URL with no scheme at all (run) |
| `AuthorizeCallbackResponse.issuer` as a guarded field | `core/authorize_response.py:56` | Gap 2 |
| `AuthorizeCallbackResponse.refresh_token` | `core/authorize_response.py:71` | No section read here defines a `refresh_token` authorization response parameter |
| `AuthorizeCallbackResponse.session_state` | `core/authorize_response.py:73` | Defined by OpenID Connect Session Management, which is not in the corpus |

`core/jarm.py` also lists `extract_jarm_header`, `select_jarm_algorithm`, `decode_jarm_claims`,
`build_authorize_response_from_claims` and `advertised_jarm_algorithms` in its `__all__`. They
are steps of one rule and are not exported from the package root.

## Order of state and iss

The owner decided "`state`, then `iss`", to be confirmed against the texts.

| Text | What it says about the order |
|---|---|
| `rfc9207@sha256:482fca2e2591#section-2.4` | **Silent.** It orders nothing against `state`. It says what to do with `iss` (extract, decode, compare, reject) and that an error response is not to be assumed genuine. The word `state` appears only for the client "retaining state" about server support |
| `rfc9700@sha256:c00e2234fcd7#section-2.1`, `#section-4.4.2`, `#section-4.4.2.1`, `#section-4.7.1` | **Silent.** "When receiving the authorization response, the client MUST compare the received issuer identifier to the stored issuer identifier" sets no order against the CSRF check. `#section-4.4.2` requires the expected issuer to be stored per request and bound to the user agent, which constrains where it is looked up, not when |
| `rfc6749@sha256:535362fa3b4c#section-10.12`, `openid-connect-core-1_0@sha256:4d016752a645#section-3.1.2.7` | **Silent.** |
| `oauth-v2-jarm@sha256:8d08881daa7c#section-2.4`, `#section-5.1` | **Fixes the opposite order for JARM responses.** The JWT's `iss` is checked in step 2, "further checks, e.g. for CSRF detection" come after the list, and the client "MUST NOT process the grant type specific authorization response parameters before all checks succeed". `state` is one of those parameters, so under JARM the issuer is checked before `state` can be read |

So: for plain responses the texts neither confirm nor contradict the decision; either order
meets every rule read here, provided both checks run before the error is acted on. For JARM
the text requires issuer first. That is compatible with the design as written only because
its step 1 ("parse the callback, including a JARM response") already contains the JARM `iss`
check; the contract should say that under JARM step 3 has already happened inside step 1, and
that an outer `iss` parameter, if one is also present, must match
(`rfc9207@sha256:482fca2e2591#section-4`).

One practical constraint, not from any text: if an implementation finds the flow state *by*
`state`, then `state` has to come first, because the expected issuer is in the flow state.

## Where codecite fell short

- **The named binary could not open the corpus.** The build at `target/release` (2026-11-20)
  supports corpus schema 14; `identity` is schema 18. An already-built binary from 2026-12-05
  was used instead, read-only, with `--allow-stale`. Nothing was built or re-indexed.
- **Rules have no identifier.** Twelve statements share the citation
  `rfc9207@sha256:482fca2e2591#section-2.4`. Every row above has to quote the rule to say
  which one it means.
- **`requirements` omits MAY and OPTIONAL-only sentences.** Two client permissions in
  RFC 9207 (`#section-2.4` accept-or-reject without `iss`; `#section-4` omit the check under
  JARM) were found only by `read`. Both needed an owner.
- **Statements are cut at page breaks and lists.** `rfc6749@sha256:535362fa3b4c#section-4.1.2`
  ends at "The client MUST NOT use the authorization code"; `rfc9700@sha256:c00e2234fcd7#section-2.1`
  ends at "To this end, clients SHOULD", with the two list items lost.
- **A section with a wrapped heading has no body.** `rfc7636@sha256:1dd39bd17081#section-4.5`
  returns the first line of its title and nothing else, from `read` and `requirements` both.
- **References into other documents are not followed**, as documented. The one MUST of
  `openid-connect-core-1_0@sha256:4d016752a645#section-3.1.2.7` is "validate according to RFC
  6749 sections 4.1.2 and 10.12"; `requirements` returns that sentence plus 29
  statements from other sections of the same document (Self-Issued OP, TLS, request
  objects), and none from RFC 6749.
- **Lower-case `shall` has no strength.** FAPI 2.0 items come back as numbered steps without a
  keyword, and the corpus records no strength for those sections.
- **A document cannot be named by its own name.** `OAuth 2.0 Form Post Response Mode §2` and
  `oauth-v2-form-post-response-mode-1_0 §2` both fail with an error that lists
  `oauth-v2-form-post-response-mode-1_0` as known. Only the alias `Form Post §2` or the full
  pinned citation resolves.
- **No command lists a document's sections.** Finding which sections of RFC 9700 concern the
  callback meant reading the corpus file's tables directly.
- **The rule that matters most was found, but not as a rule about ordering.** "For error
  responses, clients MUST NOT assume…" is listed; nothing connects it to the check order,
  because no text states an order.

## Does the method find the known defect

Yes. The row "For error responses, clients MUST NOT assume that the error originates from the
intended authorization server" (`rfc9207@sha256:482fca2e2591#section-2.4`) came out of
`codecite requirements identity "RFC 9207 §2.4"`, and reading `core/state_validation.py`
against it gives **not met** at `:65-71` and `:156-162`; the run confirmed both functions
return `ERROR_RESPONSE` for an error callback with a wrong `state` and a wrong `iss`. Two
further rows fail on the same lines without being prompted by the known case: `state` on error
responses (`rfc6749@sha256:535362fa3b4c#section-4.1.2.1`) and rejection of a missing `iss`
(`rfc9207@sha256:482fca2e2591#section-2.4`).

## Not determined

- The implicit and hybrid rules were not worked row by row:
  OpenID Connect Core 3.2.2.8 to 3.2.2.11 and 3.3.2.8 to 3.3.2.12, Multiple Response Types
  sections 3 and 4, and RFC 6749 section 4.2.2 (not read). Only the rows that touch `state`,
  `iss` and the response's shape are above.
- The text of RFC 7636 section 4.5 (not available from the corpus).
- Documents not in the corpus, and so not quoted: RFC 8252 (native applications, which the
  scheme restriction concerns), RFC 6819, OpenID Connect Session Management.
- Which JARM failure is reported first when several apply. `decode_and_validate_jwt` was not
  read; every failure raises either way.
- That an encrypted JARM response is refused: read in a docstring, not run.
- `aio/jarm.py` was checked only as far as its issuer guard (`:53-54`); it is described in the
  file as a mirror of `sync/jarm.py` and was not read line by line.
- Go and Rust behaviour.
