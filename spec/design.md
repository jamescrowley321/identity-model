# identity-model API design

**Status: DRAFT.** The owner approved the overall design on 2026-12-24 and answered its
decisions (section 7). On 2026-12-27 they set the rule for checks, **the specification is the
default and the caller can turn a check off** (4.10), and approved what 5.0 carries
([`scope-5.0.md`](scope-5.0.md)). The per-language surface is still to be reviewed, from the contract
files in [`api/`](api/README.md). The document becomes the rule when its pull request is
merged (identity-brain#186, step 1).
No fix that changes public API starts before the gap plan is approved (step 3).

| | |
|---|---|
| Drafted | 2026-12-24 |
| Python read at | `release/v5` commit `17c55029` |
| Duende IdentityModel read at | `DuendeSoftware/foss` commit `f6cf6ce1` (2026-12-16), Apache-2.0 |
| Contract read at | `spec/api/` on 2026-12-27: 24 files and 225 examples ([`api/README.md`](api/README.md)) |
| Tracks | identity-brain#186 (this design), identity-brain#191 (algorithm policy) |

[`api/`](api/README.md) says *what each capability's inputs, defaults, error kinds and step
order are*, one language-neutral file per capability, and is the source of truth for all
four. This document says *where a capability lives and why*, so that those files, and the
Go, Rust and TypeScript libraries that copy them, are drawn along the same lines.
[`contract/`](contract/README.md) is the older record, as Python signatures; a file there is
removed when its `api/` file replaces it and the drift tests read the new one.

## 1. The problem

The public API grew one capability at a time. Each piece is correct alone. Nothing says where
a new piece belongs, so some sit in the wrong place and the caller has to assemble them
safely. Two cases are known; section 2 shows both are still true.

1. **One step split in two.** The authorization callback's `state` and `iss` checks are two
   functions the caller must know to call, and both return early on an error response.
2. **Two choices joined into one.** `FAPI2ClientProfile` takes one field for client
   authentication and works out token binding from it.

## 2. What exists today

Measured on `release/v5` at `17c55029`, 2026-12-24. Paths are under
`py/src/py_identity_model/` unless they start with `py/packages/`.

| Subject | What the tree does |
|---|---|
| Size of the surface | 207 names in the top-level `__all__`, 138 in `aio.__all__` |
| Layers | `core/` (logic), `sync/`, `aio/` (transport). `core/` never imports `sync/` or `aio/`, and those two never import each other. Nothing enforces this: no import-linter, no test |
| Flows | None in the library. Every function is a single call; values from an earlier step (`state`, `nonce`, PKCE verifier, DPoP key) are passed in by the caller. The only real flow is in `py/packages/` (fastapi `login.py`), which generates and stores them itself |
| Callback, known case 1 | `core/state_validation.py:65` and `:156` return `ERROR_RESPONSE` when the callback has an `error` parameter, before `state` or `iss` is compared. No function runs both checks. A caller makes nine calls in the right order to finish a login (fastapi `login.py:377-470`); `login.py:405` rejects an error callback before checking either |
| Binding, known case 2 | `core/fapi.py:1150`: `client_auth: PrivateKeyJwt \| MtlsClientAuth`. Binding is derived: no mTLS means DPoP is required (`:619`). `private_key_jwt` with mTLS-bound tokens cannot be expressed. `validate_fapi_client_config` (`:649`) accepts that combination; the profile does not (identity-model#1083). Outside the profile, request models already carry `private_key_jwt`, `mtls` and `dpop_key` as independent fields |
| Errors | Four patterns. (1) Endpoint calls return a response with `is_successful`, and what kind it carries differs by endpoint. Discovery and JWKS have a kind for every failure. The token grants and token exchange have a kind only for two checks the library makes on a 200 (`TokenErrorKind`: `dpop_token_type_mismatch`, `invalid_token_response`); a 400, a 401, a timeout and a 200 that is not JSON come back with no kind. Introspection and UserInfo have kinds only for checks on an answer (five and three members); a network or HTTP failure has none. PAR, revocation, registration and the two device responses have no kind field at all. (2) Token, ID Token, logout-token and DPoP validation raise typed exceptions. (3) The callback checks and the FAPI validators return result objects. (4) Caller mistakes raise a plain `ValueError`: fourteen `raise ValueError` statements in the three modules that build the authorization request (`core/authorize_url.py` 7, `core/jar.py` 5, `core/logout_logic.py` 2), and 24 in six modules over the whole surface ([`design-python-api.md`](design-python-api.md) 4.11), not the one in `build_authorization_url` that the first draft named. Post-logout `state` raises while authorize `state` returns. Measured by the token endpoint, resource endpoints and authorization request gap tables below |
| Algorithms | Fixed lists and defaults in at least twelve places: `DEFAULT_ALLOWED_ALGORITHMS` (`core/jwt_signing.py:46`), `FAPI2_ALLOWED_SIGNING_ALGORITHMS` (`core/fapi.py:57`), the `DPoPAlgorithm` enum and its `ES256` default (`core/dpop.py:45`, `:142`), `PS256` defaults for client assertions and request objects (`core/models.py:746`, `:793`), key floors in `core/key_strength.py` |
| Hidden state | `DPoPKey` remembers server nonces per origin (`core/dpop.py:163-191`): mutable state inside an object named as a key |
| Middleware | The fastapi package makes at least a dozen decisions a spec rule governs: it generates `state` and `nonce`, fixes PKCE to `S256`, sets the required claims, picks the audience, and orders the callback checks |

**The gap tables.** Each capability was then held against its specifications rule by rule
(section 7, "Where gap collection stops"). Each table is one file in `spec/gaps/`, in its own
pull request, open on 2026-12-24. The first two existed when this document was drafted; the
other five were written the same day.

| Capability | File | Pull request | Rules read | Gaps |
|---|---|---|---|---|
| Authorization callback | `spec/gaps/authorization-callback.md` | identity-model#1315 | not recounted here | 11 |
| Client authentication and token binding | `spec/gaps/client-auth-token-binding.md` | identity-model#1317 | not recounted here | 16 |
| Token endpoint grants (authorization code, refresh, client credentials, token exchange, device, PKCE) | `spec/gaps/token-endpoint-grants.md` | identity-model#1322 | 77 | 16 |
| Token validation (access token, ID Token, Logout Token) | `spec/gaps/token-validation.md` | identity-model#1323 | 90 | 16 |
| Discovery and JWKS | `spec/gaps/discovery-jwks.md` | identity-model#1324 | 70 | 13 |
| Authorization request (URL, PAR, JAR, RP-initiated logout URL, dynamic registration) | `spec/gaps/authorization-request.md` | identity-model#1325 | 89 | 21 |
| Resource endpoints and FAPI 2.0 (introspection, revocation, UserInfo, the resource server's binding checks, the profile) | `spec/gaps/resource-endpoints-fapi.md` | identity-model#1326 | 107 | 20 |

The gap counts are the numbered entries under each file's "Gaps" heading, counted on
2026-12-24 at the head of each pull request's branch. The rule counts of the five new tables
are the figures their authors reported; they were not recounted for this document. The
contract files in `spec/api/` were revised to close these gaps and cite the gap they close.

## 3. What Duende IdentityModel does

The direction is to stay close to Duende's shape. Checked against its source, not memory.

| Claim | Actual |
|---|---|
| Typed request in, typed response out | Holds. `ProtocolRequest` subclasses in, `ProtocolResponse` subclasses out, as extension methods on the HTTP client |
| Failures are returned, the same way everywhere | Mostly. `IsError` plus `ErrorType` (`None, Protocol, Http, Exception, PolicyViolation`) across token, introspection, revocation, userinfo, device, PAR and registration. Cancellation and caller mistakes throw. `AuthorizeResponse` is not a `ProtocolResponse` |
| Two libraries, one-way dependency | Holds. `IdentityModel` references nothing; `IdentityModel.OidcClient` depends on it |
| The protocol library remembers nothing | No. `DiscoveryCache`, `TokenClient` and `IntrospectionClient` hold state, and discovery validation (a trust decision) runs inside the protocol response |
| The flows library makes the trust checks | **No.** `OidcClient.ProcessResponseAsync` returns the authorize `error` before `state` is compared: our known case 1. It never generates or checks `nonce`, never reads the RFC 9207 `iss`, and ships only a no-validation ID Token validator |
| Client authentication and token binding are separate | Not modelled. DPoP is a ready-made proof string on the request; mTLS has no request property |
| Algorithms are a policy | `Policy.ValidSignatureAlgorithms` is settable, but nothing in the library reads it |

**So: copy Duende's shape, not its checks.** The request/response shape, returned errors and
one-way dependency are sound and proven. The trust checks in the flows layer, the split
between client authentication and binding, and the algorithm policy are this project's own
design, with no reference implementation to lean on.

## 4. The design

### 4.1 Two layers

One package per language, two layers, imports one way: **flows → protocol**.

**Protocol.** One call to one endpoint, or one pure computation. Every input is passed in.
Nothing is remembered between calls. It answers "what did the server say, and is this
message well-formed and correctly signed".

**Flows.** Anything whose correct answer needs a value from an earlier step: `state`,
`nonce`, the expected issuer, the PKCE verifier, the DPoP key and its server nonce. It answers
"is this response the answer to the request I sent, from the party I sent it to". Trust
decisions live here.

The test for where a rule belongs:

> Can the check be made correctly with only the arguments of this one call? Then it is
> protocol. Does it compare against something from an earlier step, or decide which party
> to trust? Then it is a flow.

Stricter than Duende on one point: **the protocol layer holds no state at all.** A cache is a
value the caller creates and passes in (`ValidationCache` already works this way). A cache is
never a module global that a protocol call reaches for: the process-wide default validation
cache is removed, and every call that fetches in order to validate is passed a cache, with no
default (an explicit null means fetch every time and keep nothing). The default HTTP client
stays. It is a connection pool and remembers no answer.

Sync and async are two transports for the same logic, present in both layers. They are not
layers. In Python they are spelled `protocol.aio` and `flows.aio`, with the same names as the
sync modules. Today's `aio` is not such a mirror: 72 top-level names are missing from it
(`design-python-api.md` section 1).

**In Python the layers are the public API.** Callers import from
`py_identity_model.protocol` and `py_identity_model.flows`. 5.0 is a major release and is
taking the time it is taking to get this right, so it is a clean break: the 207 names
exported from the top-level package today are **not** kept as re-exports, and there are no
compatibility shims. The implementation packages become private and are renamed `_core`,
`_sync` and `_aio`. The upgrade guide maps every old import to its new home.

### 4.2 A flow is a value plus two calls

A flow does not own storage. It hands the caller a value to keep and takes it back.

- **Start** takes the client configuration and returns the URL to send the user to and a
  **flow state**: the issuer the request went to, `client_id`, redirect URI, `state`, `nonce`,
  PKCE verifier, whether the server's metadata says it sends `iss`, the response mode that was
  requested, `max_age`, and the DPoP key thumbprint if there is one (the key itself is passed
  again; a thumbprint is all that can be stored). The library generates the random values.
  The flow state is serializable, and its stored form is the same in every language; the
  caller stores it (a session, a cookie, a database row).
- **Complete** takes the callback (a redirect URL or a form-post body) and the stored flow
  state, and returns tokens and validated claims. A failed check raises; a refusal by the
  server is returned (4.4).

Start reads the server's metadata itself, from the configured issuer; the caller passes no
discovery document and no endpoints, and a document whose issuer is not the configured one
raises. Start has both channels too: a metadata fetch or a pushed request that fails is
returned. In order, start checks its inputs, reads the metadata, generates the values, builds
the request (a URL, a signed request object, or a pushed request and its `request_uri` URL)
and returns the URL and the flow state.

A profile such as FAPI 2.0 is checked by start in **two operations**, because half of it needs
no network and half needs the metadata: the client half (the pair of client authentication
and binding, and the client's own values) before any request, and the server half (what the
metadata offers) after the metadata is read and before anything is sent to the authorization
endpoint. Both raise every violation at once. Under a profile start always pushes the request
(FAPI 2.0 Security Profile section 5.3.3.2 item 2), limits algorithms to the profile's set, and
uses the metadata's mTLS endpoint aliases when the client presents a certificate.

Complete runs every check, in a fixed order, and the order is part of the contract
([`api/authorization-code-flow.json`](api/authorization-code-flow.json)):

1. Check its own inputs: one callback input; the client's issuer, `client_id` and redirect
   URI equal the flow state's; a DPoP key whose thumbprint is the stored one.
2. Parse the callback, by the response mode stored in the flow state, never by what the
   callback looks like. When the flow asked for JARM, a plain response is rejected (owner,
   2026-12-24) unless the caller turned that check off. For a JARM response this step validates the response JWT, including its own
   `iss`, before anything inside it is used: JARM section 2.4 fixes that order. A parameter
   that appears twice is rejected.
3. Compare `state`.
4. Check `iss` (RFC 9207). Compare it **whenever it is present**. Reject a response without
   it when the server's metadata says it sends one. (The first draft compared it only when
   the metadata said so; RFC 9207 section 2.4 requires the comparison whenever the parameter
   is there. Corrected 2026-12-24 from the callback gap table.)
5. **Only then** look at whether the callback is an error. An error response gets steps 3
   and 4 like any other, and is then returned. A response with neither a code nor an error
   is rejected.
6. Exchange the code with the PKCE verifier, the client authentication, the binding and the
   authorization server's DPoP nonce. A `Bearer` answer to a DPoP request is rejected or
   accepted as the caller stated (4.3).
7. Validate the ID Token with the stored `nonce` and `max_age`. `at_hash` is checked when the
   token carries it and is not required, because an ID Token from the token endpoint need
   not carry one (OIDC Core section 3.1.3.6).
8. When the caller asked for it, call UserInfo and compare its `sub` with the ID Token's. A
   signed UserInfo response is verified (OIDC Core section 5.3.2).

The two callback functions that exist today become one. A check in it is skipped only when the
client configuration turns that check off by name (4.10), never because a caller forgot a call
or left out a value, and the result lists what was skipped.

The same pattern covers logout, refresh and device authorization, and none of the three is a
flow in 5.0 (owner, 2026-12-27): each only adds, so it comes in a later minor release.
RP-initiated logout keeps its two functions, `build_end_session_url` and
`validate_post_logout_state`, which the three OpenID Foundation logout tests the repository
runs already use. For the device flow the value is not written once: RFC 8628 section 3.5 says
a `slow_down` answer increases the polling interval by 5 seconds "for this and all subsequent
requests", so **the device flow's state changes on every poll**. Each poll returns the state
to store for the next one.

DPoP's server nonce moves out of `DPoPKey`. A key is a key. It does **not** go into the
per-login flow state (the first draft said it did): RFC 9449 section 8.2 says the client
"MUST use the new nonce value supplied for the next token request and for all subsequent
token requests until the authorization server supplies a new nonce", and section 9 says a
nonce is used "only at the issuing server". So a nonce belongs to a server and outlives a
login. Protocol calls take a nonce in and return the server's new one, remembering nothing;
an error raised after the server answered carries the new nonce as well, so the caller's
store stays current whichever way the call ends.
The flows layer keeps one nonce per server (the authorization server, and each resource
server separately) in a store the caller owns. Corrected 2026-12-24 from the client
authentication and token binding gap table.

### 4.3 Client authentication and token binding are two fields

- **Client authentication**: how the client proves who it is to the authorization server.
  One of: none, client secret (basic or post), `private_key_jwt`, mTLS. `client_secret_jwt` is
  later than 5.0 (owner, 2026-12-27); it adds one more value here and changes nothing else.
- **Token binding**: how a token is tied to a key the client holds. None, DPoP, mTLS, or
  both. (The first draft said "one of". No rule forbids both; RFC 8705 section 3 binds
  whenever mTLS is used at the token endpoint, and FAPI 2.0 section 5.3.3.1 item 1 says
  clients support "one or both". Corrected 2026-12-24.)

They are two independent fields wherever a request has both, and no request or profile works
one out from the other. In 5.0 the authorization code and refresh requests and a pushed
authorization request take both, which is where a DPoP key can be passed today. Client
credentials, the device poll and token exchange take client authentication only; the binding
field is added to them in a later release (owner, 2026-12-27). A request to an endpoint that
issues nothing takes client authentication only (introspection, revocation, the device authorization
request), and UserInfo, where the access token is the credential, takes the binding only. A
profile such as FAPI 2.0 **validates the pair**; it never derives one from the other.
`private_key_jwt` with mTLS-bound tokens becomes expressible, which is what
identity-model#1083 asks for.

**The audience of a client assertion** (`private_key_jwt`) is the
authorization server's issuer identifier, never an endpoint URL. A protocol call has no
metadata to read it from, so the caller states it on the assertion value, and leaving it out
is a configuration error before any request. A flow fills it from its configured issuer, and
a stated value that differs from the issuer is a configuration error.

One physical constraint is stated, not hidden: a TLS connection presents one client
certificate. If mTLS is used for both, it is the same certificate.

**What the client can and cannot confirm.** A token response says whether a token is
DPoP-bound (`token_type`). RFC 9449 section 5 leaves what to do with a `Bearer` answer to the
application: "The client MUST discard the response in this case if this protection is deemed
important for the security of the application; otherwise, the client may continue as in a
regular OAuth interaction". So it is a setting, `if_bearer` (4.10): reject, the default, which
raises, or accept, which returns the token marked as not bound. The choice is a field beside
the binding, not part of it, and exists only on a request whose response carries a
`token_type` and on a flow's client configuration; it is refused without a DPoP key. The raised error carries the
response the server sent, so a token it already issued, such as a rotated refresh token, is
not lost. A token response does not say whether a token is certificate-bound, so on the
client side mTLS binding has no such option and the response does not claim the token is
bound. That is true of clients only. A resource server can check, and must: RFC 8705 section
3 says the protected resource "MUST verify that the certificate matches the certificate
associated with the access token" (4.10).

### 4.4 One error rule

Today there are four patterns. The rule:

| What happened | How it is reported |
|---|---|
| The caller passed something wrong or left out a required input | Raised, as a configuration error, before any network call |
| The server or the network said no | **Returned**: a typed response with `is_successful` false and an error kind. Every endpoint has a kind for a network failure, an unexpected status and an OAuth error. Today only discovery and JWKS do (section 2) |
| The server answered 200 with something that is not a valid response (not JSON, or without a member the specification requires) | **Returned**, with the kind `invalid_response`. It is the server's answer that is wrong. A token response returned this way carries the object the server sent, so a token in it is not lost |
| Introspection answered `active: false` | A **successful** result whose `active` is false. RFC 7662 section 2.3: such an answer "is not considered an error response by this specification" |
| A security check failed (signature, claim, `state`, `iss`, `nonce`, binding) | Raised in Python, as a typed validation error carrying a kind |
| A security check failed inside an endpoint call (the DPoP `token_type`, a signed introspection response, the UserInfo `sub`) | Raised, the same way. Today each is returned as an error kind |
| The UserInfo `sub` is missing or is not the expected one | Raised. It is a protocol check, not a flow check, because the expected value is an argument of the one call (OIDC Core section 5.3.2) |
| The metadata document's issuer is not the issuer that was asked for | Raised (`issuer_mismatch`), with both values. Today it is returned |
| A validation call cannot fetch the metadata or the keys | Raised. A call that returns claims has no response to return the failure on. The kind says whether a retry may help (unavailable) or not (the document is wrong) |
| A check failed after the server had answered | The raised error carries what the caller must not lose: the server's new DPoP nonce, and, when a token response is refused for its `token_type`, the rejected response, which on a refresh may hold a rotated refresh token |
| Cancellation | Propagates untouched |

What must be the same in every language is the **kind**: one vocabulary, in the manifests.
How it travels is the language's idiom: an exception in Python, an error value in Go, a
`Result` in Rust.

Consequences in Python: the two callback checks stop returning `StateValidationResult`,
every plain `ValueError` becomes a configuration error (section 2 counts them), and the
FAPI validators keep returning a list of violations because reporting all of them at once is
their purpose. A profile that is not met is a configuration error, raised once with every
violation.

The row on security checks was the one most open to challenge. The owner decided it on
2026-12-24 (section 7, "Security-check failures in Python"): raise, because a result that is
not inspected fails open.

One consequence found when the signatures were written: a flow's start and complete calls
have both channels, raised checks and returned refusals.

### 4.5 Algorithms are a policy

Detail belongs to identity-brain#191. The shape the layers must leave room for:

- One **algorithm policy** value: the algorithms allowed for verification, the default and
  allowed algorithms for each thing the client signs (client assertion, request object, DPoP
  proof), and the key-strength floors.
- Every function that today reads a fixed list reads the policy instead. The policy is
  passed in, like a cache; there is one documented default.
- An HMAC algorithm is never accepted for verifying a token unless the policy names it.
- **Narrowing is always allowed.** A profile (FAPI 2.0) is a policy, and the effective set is
  the intersection of the profile and the caller's policy.
- **Widening beyond a profile is explicit** and named, never a side effect.
- Algorithm names are strings checked against the policy, not a closed enum, and no type
  assumes a key or signature size. That is all identity-brain#190 needs from 5.0.

Done means: one setting removes P-256 and Ed25519, and the suite passes. The policy's default
set does not change in 5.0. What does change is that a caller who signs states the algorithm:
`private_key_jwt` and request-object keys have no default algorithm in the
contract (`PS256` is assumed today).

### 4.6 The core is spec by default

The protocol and flows layers do what the specifications say unless the caller turns a check
off. Each check has its own named setting (4.10), so a provider that deviates is met with the
one setting it needs, visible in the calling code. No provider's name or special case lives in
the core, and the core never relaxes a check by itself because of what a server sent. This
replaces rule 3 of the contract manifest, under which no flag could turn a MUST off.

### 4.7 Middleware makes no security decisions

Framework packages stay separate and import the flows layer. They own what is about the
framework: sessions, cookies, routes, request and response objects, and where a value is
stored.

A **security decision** is anything a specification rule governs. Today's fastapi package
makes these, and each moves:

| Today in the middleware | Moves to |
|---|---|
| Generates `state`, `nonce` and the PKCE verifier | Flow start |
| Fixes PKCE to `S256` | Flow start |
| Orders the callback checks, and rejects an error before checking | Flow complete |
| Sets the required claims and `verify_exp` | Flow complete and the validation defaults |
| Picks the ID Token audience | Flow complete |
| Skips UserInfo for non-Bearer tokens | Flow |
| Classifies a token as an ID Token by its claims | Protocol validation: the access token profile (4.10), and one validation call and one configuration type per kind of token |
| Parses the `Authorization` scheme and builds `WWW-Authenticate` challenges itself (identity-model#1089) | Stays in the middleware in 5.0; two protocol calls for it are a later addition (owner, 2026-12-27) |

The fastapi package is rebuilt on the flows layer **as part of 5.0**, not after it. It is
versioned on its own, so the rebuild is a breaking release of that package, shipped with the
core's 5.0.0. Its public names may change in any way the design needs, and it keeps
`form_post`, so the flow completes from a form-post body in 5.0.

**Two named exceptions in 5.0.** The refresh flow comes later, so the fastapi token manager
still calls the protocol refresh and still replaces a rotated refresh token itself, which is a
decision a specification rule governs (RFC 6749 section 6). And the package still reads the
`Authorization` header and builds the challenge for a refusal (identity-model#1089).

A setting of 4.10 is passed through the middleware, never set by it: a deployment turns a
check off, the package does not.

Deployment wiring stays in the middleware and stays explicit: which paths are public, which
header carries the client certificate, what the public origin is. Single use of the flow
state is enforced where it is stored, so the middleware must delete it on first use; the flow
layer's documentation says so and the shared vectors test it.

### 4.8 What must be the same in every language

| Same everywhere | Free to differ |
|---|---|
| The two layers and the import direction | Module and package names |
| Each capability's entry points and required inputs | Functional options, builders, keyword arguments |
| The order of checks in a flow | Sync, async, or both |
| The stored form of a flow state (the contract marks it `x-wire`) | The type that holds it in memory |
| Error kinds | Exceptions, error values, `Result` |
| The algorithm policy's meaning and its default | How a policy value is built |
| The shared vectors, including one per fixed gap | Test runner |

### 4.9 How it is enforced

- **Import direction**: a CI check per language that fails when protocol imports flows, or
  when either imports a framework package.
- **Behaviour**: every gap fixed under identity-brain#186 adds a shared vector in
  `vectors/`, so no language can reintroduce it.
- **Shape**: the existing contract drift tests, extended to error kinds, and reading the
  files in `spec/api/` as each capability is built. A validator script for `spec/api/` goes
  under `tools/` with a CI job: it checks each file against the schema, resolves every
  reference between files, checks each example's inputs and results against the types, and
  checks each raised kind against the step it names. On 2026-12-27 that script had been run
  by hand over all 24 files and 225 examples and was not yet in the repository
  (identity-model#1327).
- **Conformance**: every rule in the contract is held against the OpenID Foundation tests
  the repository runs, and the contract may not make a test the repository runs fail. On
  2026-12-24 the 67 test modules the repository runs were read against the contract. They
  were read, not run: nothing implements the contract yet.

### 4.10 The specification is the default, and the caller can turn a check off

Owner's rule, 2026-12-27: "conformance by default and the ability to disable as needed". It
replaces the rule of 2026-12-24, under which some checks had no option and some choices had no
default.

1. **Every check a specification requires is on** unless the caller turns it off.
2. **The caller turns off one check at a time, by name.** There is no "lenient" switch.
3. **Where a specification leaves a choice open, the default is the strict reading** and the
   caller relaxes it. Four exceptions, each because the strict reading would refuse ordinary use:
   the access token `profile` defaults to `generic`, because RFC 9068 binds a resource server
   only when its authorization server issues that format; `required_binding` defaults to `none`,
   because no specification makes a resource server demand bound tokens (a bound one is still
   checked); a DPoP proof may be dated 30 seconds ahead, for clock skew; and `azp` is looked at
   only on request, because OIDC Core section 3.1.3.7 items 4 and 5 are a SHOULD and a MAY.
4. **A result says what was skipped.** Results carry `skipped_checks`. A call that returns bare
   claims, a URL or nothing has no result to carry it; there the setting is in the same call.

**Three things have no setting**, because without them a token is not validated at all: the
signature is verified, `alg: none` is refused, and the algorithm is in the caller's allowed set.

The settings. Each is on by default unless the table says otherwise; the contract file says
which step each one governs.

| Where | Settings |
|---|---|
| HTTP client | `require_https`; `allow_http_on_loopback` (off), the narrower relaxation (4.11) |
| The callback, in the flow | `check_state`, `check_iss`, `check_nonce`, `require_signed_response` (JARM), `refuse_duplicate_parameters` (also on the parsers) |
| Any token or signed answer | `check_token_kind`, `check_issuer`, `check_audience`, `check_times`, `check_required_claims`, `one_algorithm_per_key`; for the flow's ID Token also `check_hashes`; for a Logout Token `strict_logout_claims`; for UserInfo `check_sub` |
| A resource server | `check_token_binding` |
| A token answer | `if_bearer` (`reject`), `check_token_type` |
| Metadata and keys | `validate_issuer`, `refuse_internal_endpoints`, `refuse_private_keys` |
| Building a request | `code_challenge_method` (`S256`; `plain` can be stated), `require_pkce`, `validate_code_verifier`, `validate_uris`, `validate_extra_params`, `require_nonce`, `check_response_mode`, `check_request_object`, `validate_registration_metadata` |

**`check_token_binding` deserves its warning.** With it off, a DPoP-bound or certificate-bound
token is accepted as a bearer token, so whoever steals one can use it. RFC 8705 section 3 and
RFC 9449 section 7.1 make the check a MUST.

**A profile and a setting that contradicts it do not go together.** A client configuration that
states the FAPI 2.0 profile and turns off a check the profile requires is a configuration error
(`required_check_disabled`). To relax the check, drop the profile.

**What still has to be stated**, because no default can exist: the expected `audience`, `issuer`
and `client_id` (each only while its check is on), `nonce` (a per-request value, or an explicit
null), an assertion's `audience` and `algorithm`, `cache`, a resource server's replay cache, and
`scope` on an authorization request (null leaves it out). No option is offered that does
nothing: on the client side mTLS binding has no setting, because a client cannot check it (4.3).

**Not in 5.0**: strictness with no MUST behind it. A cap on leeway, refusing the implicit grant
or an http redirect URI, refusing a redirect scheme, checking `scope` syntax and enforcing
`key_ops` are left out, and may come later as opt-ins (`scope-5.0.md`).

### 4.11 TLS

Every endpoint address is https by default, in both layers. An address that is not https is a
configuration error before any request. A plain-http endpoint in a server's metadata is a
failed security check and is raised too; a metadata value that is not a URL at all is the
server's mistake and is returned.

Two settings on the HTTP client's configuration relax it (owner, 2026-12-27):

- `allow_http_on_loopback`, off by default, accepts plain http when the host is `127.0.0.1`,
  `[::1]` or `localhost`, on any port. It is for local test servers.
- `require_https`, on by default. Off, plain http is accepted at any host.

Both cover a request that carries a DPoP proof. The library's default HTTP client has both at
their defaults, so relaxing either takes a client the caller built. No request or policy type
carries one of its own.

Nine operations make no request, so they have no HTTP client to read the settings from, and
still judge a URL: the three authorization URL builders, the end-session URL builder,
creating a DPoP proof, verifying a DPoP proof and checking an introspected token's binding at
a resource server, and the two FAPI profile checks. In the contract each has inputs of the
same two names and defaults; a flow passes its HTTP client's settings to the ones it calls.
Under the FAPI profile `require_https` off is a violation.

## 5. What this changes in 5.0

A sorting to show the size, brought up to date with the decisions of section 7 on
2026-12-27. The gap collection (identity-brain#186, step 2) went rule by rule and added to
it; its seven tables are listed in section 2, and the contract files in `spec/api/` carry
each departure from today's behaviour in their notes.

**Breaking, so 5.0:**
- The callback: two functions become one flow call that runs every check, unless a check is
  turned off by name.
- Every check a specification requires is on by default, each with a named setting (4.10).
- `FAPI2ClientProfile` takes client authentication and binding as two fields
  (identity-model#1083).
- The error rule: callback checks raise; every endpoint gains an error kind for network and
  OAuth errors (identity-model#1090 covers introspection and UserInfo); the security checks
  that endpoint calls return today raise (UserInfo `sub`, signed introspection, DPoP
  `token_type`); a metadata issuer mismatch raises; `ValueError` goes.
- The algorithm policy replaces the fixed lists; `DPoPAlgorithm` stops being a closed enum.
- DPoP nonce state leaves `DPoPKey` for a per-server store; protocol calls carry the nonce
  in and out.
- Request models take client authentication and token binding as two fields; a `Bearer`
  answer to a DPoP request is rejected unless the caller accepts it.
- A client assertion's audience is the issuer, stated on the assertion.
- A signed UserInfo response is verified; today the call fails on one.
- Access token validation takes a profile, `generic` (the default) or `rfc9068`, and each kind of
  token (access token, ID Token, Logout Token) has its own validation configuration type.
- The DPoP proof window is two numbers with defaults, 60 seconds of age and 30 ahead; the
  second is no longer added to the first.
- A `code_verifier` is checked for length and characters (identity-model#1337), and `S256` is
  the default wherever the library picks the method.
- Every endpoint address is https unless the HTTP client's configuration relaxes it (4.11).
- A duplicated callback parameter is refused, and so is a key set that carries private keys.
- The process-wide default validation cache is removed; `cache` is passed, with no default.
- A flow that asked for JARM rejects a plain response by default (this overrides the sorting in
  identity-model#1084).
- Public names move under `protocol` and `flows`, with no re-exports of the old names.
- The fastapi package is rebuilt on the flows layer and makes no security decisions, with
  the two named exceptions of 4.7.

**Later, because each only adds** (`scope-5.0.md`): refresh, device and logout flows as flow
objects; `client_secret_jwt`; DPoP on client credentials, the device poll and token exchange;
reading the `Authorization` header and building challenges in the library
(identity-model#1089).

**Held until this is approved**, because each changes behaviour this design may redraw:
identity-model#1223, identity-model#1255, identity-model#1123, identity-model#1134,
identity-model#1135.

## 6. Out of scope

- Fixing anything. This document changes no code.
- Go, Rust and TypeScript implementation (identity-brain#164 builds from this once approved).
- Changing any algorithm default (identity-brain#192).
- Async client load and failure testing, except that its findings on caching feed 4.1.

## 7. Decisions

Answered by the owner on 2026-12-24, and changed on 2026-12-27 where a row says so.

| Question | Decision |
|---|---|
| Which checks can be turned off (2026-12-27) | All but three: signature verification, refusing `alg: none`, and the caller's allowed algorithms. The specification is the default and each check has its own named setting (4.10). This replaces the rule that a MUST has no option |
| What 5.0 carries (2026-12-27) | [`scope-5.0.md`](scope-5.0.md): what changes a default, a signature or how a failure arrives. What only adds comes later |
| Kept in 5.0 although the sorting had them later (2026-12-27) | Verifying a signed UserInfo response; checking a PKCE verifier's length and characters; refusing a duplicated callback parameter; refusing a key set that carries private keys. The checks have settings like any other |
| Checking a presented token's binding (2026-12-27) | On by default, with a setting, `check_token_binding` |
| How the layers show in Python | Public modules `py_identity_model.protocol` and `py_identity_model.flows`. **No re-exports of today's names**: 5.0 is a clean break. (The draft proposed keeping them for 5.x; the owner rejected that) |
| Security-check failures in Python | Raise. A result that is not inspected fails open; an exception that is not caught fails closed |
| Order of the callback checks | `state`, then `iss`. The gap collection confirms this against RFC 9207 section 2.4 and the security BCP before it is fixed |
| How much flow ships in 5.0 (changed 2026-12-27) | Start and complete for the authorization code flow. Logout, refresh and device flows are later; logout keeps its two functions, which the conformance tests use |
| The fastapi rebuild | **In 5.0.** (The draft proposed 5.1; the owner decided otherwise) |
| Single use of flow state | Guaranteed where it is stored. The flow layer stays stateless |
| JARM at the callback | Required in 5.0 when the flow asked for it, by default (`require_signed_response`) |
| `form_post` in the rebuilt fastapi package | Kept, so the flow completes from a form-post body in 5.0 |
| The fastapi package's public names | May change in any way the design needs |
| Where the specification and this document disagree | Verify against the specification text and use what it says. Applied to 4.2 (nonce), 4.3 (binding) on 2026-12-24 |
| Async spelling in Python | `protocol.aio` and `flows.aio`, same names as the sync modules |
| The process-wide default validation cache | Removed. Every call that fetches to validate is passed a cache; there is no default |
| The default HTTP client | Stays. It is a connection pool, not a memory of any answer |
| Private packages | Renamed `_core`, `_sync`, `_aio` |
| Security checks in protocol calls that return an error kind today (UserInfo `sub`, signed introspection, DPoP `token_type`) | All raise |
| DPoP on client credentials, device and token exchange (changed 2026-12-27) | Later. It only adds |
| Where the flow gets the server's metadata | It reads it itself from the configured issuer; the caller passes no discovery document |
| The contract before the loop | Every capability's file in `spec/api/` is written and merged before any story is built |
| `client_secret_jwt` (changed 2026-12-27) | Later. It only adds |
| Where gap collection stops | Every capability is audited rule by rule before 5.0 locks, not only the first two |
| DPoP proof time window at a resource server (changed 2026-12-27) | Two numbers with today's values as defaults: 60 seconds of age, 30 seconds ahead. RFC 9449 section 11.1 requires a limit and fixes no number |
| Signed UserInfo responses | Verified in 5.0 (OIDC Core section 5.3.2; confirmed 2026-12-27); today the call fails on one |
| PKCE `plain` (changed 2026-12-27) | `S256` is the default (RFC 7636 section 4.2); `plain` is sent only when the caller states it |
| A client assertion's audience | The authorization server's issuer, stated on the assertion in a protocol call and filled from the configured issuer in a flow |
| Access token validation profile (changed 2026-12-27) | `generic` by default (other known JWT types refused); `rfc9068` when stated (RFC 9068 section 4: `typ` must be `at+jwt`, and the profile's required claims) |
| Which choices must be stated (changed 2026-12-27) | Only those with no possible default; 4.10 lists them. Every other choice defaults to the specification, or to its strict reading |
| Conformance | Every rule in the contract is held against the OpenID Foundation tests the repository runs; the contract may not make a certified test fail |
| Error kinds on introspection and UserInfo (identity-model#1090) | In 5.0; the issue sorted it later, and the error rule supersedes that |
| Reading the `Authorization` header and building challenges in the library (identity-model#1089; changed 2026-12-27) | Later. The fastapi package keeps doing it |
| Plain http (changed 2026-12-27) | Every endpoint address is https by default. Two settings on the HTTP client configuration relax it: `allow_http_on_loopback` (off) for `127.0.0.1`, `[::1]` and `localhost`, and `require_https` (on) for any host. An operation that has no HTTP client takes inputs of the same names (4.11) |
| Discovery document checks | Every failed security check raises: issuer mismatch, an advertised URL that is not https, an endpoint off the issuer's authority when that rule is on, an mTLS alias at an internal address (OIDC Discovery section 4.3: what fails validation "MUST NOT be used"). Network failures, a non-2xx answer, a body that is not JSON and missing required members stay returned. The issuer comparison has a setting, `validate_issuer` (2026-12-27) |
| Required binding at a resource server (changed 2026-12-27) | `none` by default, so an unbound token is accepted; a bound token is checked either way |
| Expected issuer of an ID Token and a Logout Token | Exactly one issuer string (OIDC Core section 3.1.3.7 item 2; Back-Channel Logout section 2.6) |
| Encryption | Encrypted tokens, encrypted UserInfo and introspection responses, and encrypted request objects are not supported in 5.0; each is refused with a kind that says so |
| Token response details | When the server sends no `scope` the result's `scope` is null and the caller reads the requested scope. A duplicated member in a JSON response and the response media type are not checked in 5.0: no rule binds the client, and providers vary. `scope` is not sent on the code exchange (RFC 6749 section 4.1.3 defines no such parameter) |
| The fastapi token manager | Keeps replacing a rotated refresh token in 5.0, a named exception to "the middleware makes no security decisions", until the refresh flow exists |
| A caller's own claims validator | Runs after every standard check has passed, for access tokens, ID Tokens and Logout Tokens, so custom code never sees a token that failed one (today it runs before the token-specific checks) |
| The overall design | Approved by the owner on 2026-12-24. The surface is reviewed separately, from the language-neutral contract files in `spec/api/` (the older `spec/contract/` manifests are replaced as each capability is built) |
