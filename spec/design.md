# identity-model API design

**Status: DRAFT until its pull request is merged.** The owner approved the overall design and
answered its open decisions on 2026-12-24. On 2026-12-27 they set the rule for checks (4.10) and
approved what 5.0 carries. Section 7 holds the decisions section 4 does not state.
[`scope-5.0.md`](scope-5.0.md) says what 5.0 carries and lists the switches.

This document says where a capability lives and why. It holds decisions only: it does not
describe the code, and it lists no signatures.

**Running tests and conformance plans are the source of truth** for what the library does. Each
story settles its own names and signatures in its issue and pull request, within these two
documents. What is not the story's to choose is what must match across languages: a capability's
entry points, meaning which calls exist and what each does, and their required inputs (4.8).

Where the specification and this document disagree, a story follows the specification text and
says so in its pull request. For any other departure it stops and asks the owner.

[`contract/`](contract/README.md) is the older record of the Python surface and tests read it, so
it stays. A story updates any entry there that it makes false.

## 1. The problem

A public API that grows one capability at a time can be correct piece by piece and still leave
the caller to assemble the pieces safely. Two cases drive this design. Each is a defect until the
story that fixes it lands:

1. **One step split in two.** The authorization callback's `state` and `iss` checks are two
   functions the caller must know to call, and both return early on an error response.
2. **Two choices joined into one.** `FAPI2ClientProfile` takes one field for client
   authentication and works out token binding from it.

## 2. What a design rule has to do

A caller who forgets a call or leaves out a value must not lose a security check by it. A check is
skipped only because someone turned it off by name. The result says so; a call with no result to
carry that has the setting in the call itself (4.10).

## 3. Duende IdentityModel

The direction is to stay close to Duende's shape. **Copy its shape, not its checks** (read from
its source, `DuendeSoftware/foss` commit `f6cf6ce1`).

- Copied: typed request in and typed response out, failures of the server returned, and the
  one-way dependency. Duende has it between two libraries; here it is between two layers of one
  package.
- Not copied: its flows library returns the authorize `error` before comparing `state`, never
  checks `nonce` or the RFC 9207 `iss`, and ships only a no-validation ID Token validator.

The trust checks in the flows layer, the split between client authentication and binding, and the
algorithm policy are this project's own design, with no reference implementation to lean on.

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

**The protocol layer holds no state at all.** A cache is a value the caller creates and passes in,
never a module global that a protocol call reaches for. There is no process-wide default
validation cache: every call that fetches in order to validate is passed a cache, with no
default, and an explicit null means fetch every time and keep nothing. The default HTTP client
stays. It is a connection pool and remembers no answer.

Sync and async are two transports for the same logic, present in both layers. They are not
layers. In Python they are spelled `protocol.aio` and `flows.aio`, with the same names as the
sync modules.

**In Python the layers are the public API.** Callers import from `py_identity_model.protocol` and
`py_identity_model.flows`. 5.0 is a clean break: names from the old top-level package are **not**
kept as re-exports, and there are no compatibility shims. The implementation packages are private
and named `_core`, `_sync` and `_aio`. The upgrade guide maps every old import to its new home.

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
raises. A metadata fetch or a pushed request that fails is returned. In order, start checks its
inputs, reads the metadata, generates the values, builds the request (a URL, a signed request
object, or a pushed request and its `request_uri` URL) and returns the URL and the flow state.

A profile such as FAPI 2.0 is checked by start in **two operations**, because half of it needs
no network and half needs the metadata: the client half (the pair of client authentication
and binding, and the client's own values) before any request, and the server half (what the
metadata offers) after the metadata is read and before anything is sent to the authorization
endpoint. Both raise every violation at once. Under a profile start always pushes the request
(FAPI 2.0 Security Profile section 5.3.3.2 item 2), limits algorithms to the profile's set, and
uses the metadata's mTLS endpoint aliases when the client presents a certificate.

Complete runs every check, in this fixed order, the same in every language:

1. Check its own inputs: one callback input; the client's issuer, `client_id` and redirect
   URI equal the flow state's; a DPoP key whose thumbprint is the stored one.
2. Parse the callback, by the response mode stored in the flow state, never by what the
   callback looks like. When the flow asked for JARM, a plain response is rejected unless the
   caller turned that check off. For a JARM response this step validates the response JWT,
   including its own `iss`, before anything inside it is used: JARM section 2.4 fixes that order.
   A parameter that appears twice is rejected.
3. Compare `state`.
4. Check `iss` (RFC 9207 section 2.4). Compare it **whenever it is present**. Reject a response
   without it when the server's metadata says it sends one.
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

The two public callback functions, one for `state` and one for `iss`, are removed. This one call
replaces them. A check in it is skipped only when the client configuration turns it off by name
(4.10), and the result lists what was skipped.

The same pattern covers logout, refresh and device authorization, and none of the three is a
flow in 5.0: each only adds, so it comes in a later minor release. RP-initiated logout keeps its
two functions, `build_end_session_url` and `validate_post_logout_state`, which the OpenID
Foundation logout tests use. For the device flow the value is not written once: RFC 8628 section
3.5 says a `slow_down` answer increases the polling interval by 5 seconds "for this and all
subsequent requests", so **the device flow's state changes on every poll**. Each poll returns the
state to store for the next one.

**DPoP's server nonce is not part of the key**, and not part of the per-login flow state either.
RFC 9449 section 8.2 says the client "MUST use the new nonce value supplied for the next token
request and for all subsequent token requests until the authorization server supplies a new
nonce", and section 9 says a nonce is used "only at the issuing server". So a nonce belongs to a
server and outlives a login. Protocol calls take a nonce in and return the server's new one,
remembering nothing; an error raised after the server answered carries the new nonce as well, so
the caller's store stays current whichever way the call ends. The flows layer keeps one nonce per
server (the authorization server, and each resource server separately) in a store the caller owns.

### 4.3 Client authentication and token binding are two fields

- **Client authentication**: how the client proves who it is to the authorization server.
  One of: none, client secret (basic or post), `private_key_jwt`, mTLS. `client_secret_jwt` is
  later than 5.0; it adds one more value here and changes nothing else.
- **Token binding**: how a token is tied to a key the client holds. None, DPoP, mTLS, or
  both. No rule forbids both: RFC 8705 section 3 binds whenever mTLS is used at the token
  endpoint, and FAPI 2.0 section 5.3.3.1 item 1 says clients support "one or both".

They are two independent fields wherever a request has both, and no request or profile works
one out from the other. A profile such as FAPI 2.0 **validates the pair**; it never derives one
from the other. So `private_key_jwt` with mTLS-bound tokens can be expressed (identity-model#1083).

| Request, in 5.0 | Takes |
|---|---|
| Authorization code, refresh, client credentials, pushed authorization request | Both |
| Device poll, token exchange | Client authentication only; the binding field is added later |
| Introspection, revocation, device authorization request (they issue no token) | Client authentication only |
| UserInfo (the access token is the credential) | Binding only |

**The audience of a client assertion** (`private_key_jwt`) is the
authorization server's issuer identifier, never an endpoint URL. A protocol call has no
metadata to read it from, so the caller states it on the assertion value, and leaving it out
is a configuration error before any request. A flow fills it from its configured issuer, and
a stated value that differs from the issuer is a configuration error.

A TLS connection presents one client certificate. If mTLS is used for both, it is the same
certificate.

**What the client can and cannot confirm.** A token response says whether a token is
DPoP-bound (`token_type`). RFC 9449 section 5 leaves what to do with a `Bearer` answer to the
application: "The client MUST discard the response in this case if this protection is deemed
important for the security of the application; otherwise, the client may continue as in a
regular OAuth interaction". So it is a setting, `if_bearer` (4.10): reject, the default, which
raises, or accept, which returns the token marked as not bound. The choice is a field beside
the binding, not part of it, and exists only on a request whose response carries a
`token_type` and on a flow's client configuration; it is refused without a DPoP key. The raised
error carries the response the server sent, so a token it already issued, such as a rotated
refresh token, is not lost.

A token response does not say whether a token is certificate-bound, so on the client side mTLS
binding has no such option and the response does not claim the token is bound. That is true of
clients only. A resource server can check, and must: RFC 8705 section 3 says the protected
resource "MUST verify that the certificate matches the certificate associated with the access
token" (4.10).

### 4.4 One error rule

| What happened | How it is reported |
|---|---|
| The caller passed something wrong or left out a required input | Raised, as a configuration error, before any network call |
| The server or the network said no | **Returned**: a typed response with `is_successful` false and an error kind. Every endpoint has a kind for a network failure, an unexpected status and an OAuth error |
| The server answered 200 with something that is not a valid response (not JSON, or without a member the specification requires) | **Returned**, with the kind `invalid_response`. It is the server's answer that is wrong. A token response returned this way carries the object the server sent, so a token in it is not lost |
| Introspection answered `active: false` | A **successful** result whose `active` is false. RFC 7662 section 2.3: such an answer "is not considered an error response by this specification" |
| A security check failed (signature, claim, `state`, `iss`, `nonce`, binding) | Raised in Python, as a typed validation error carrying a kind |
| A security check failed inside an endpoint call (the DPoP `token_type`, a signed introspection response, the UserInfo `sub`) | Raised, the same way |
| The UserInfo `sub` is missing or is not the expected one | Raised. It is a protocol check, not a flow check, because the expected value is an argument of the one call (OIDC Core section 5.3.2) |
| The metadata document's issuer is not the issuer that was asked for | Raised (`issuer_mismatch`), with both values |
| A validation call cannot fetch the metadata or the keys | Raised. A call that returns claims has no response to return the failure on. The kind says whether a retry may help (unavailable) or not (the document is wrong) |
| A check failed after the server had answered | The raised error carries what the caller must not lose: the server's new DPoP nonce, and, when a token response is refused for its `token_type`, the rejected response, which on a refresh may hold a rotated refresh token |
| Cancellation | Propagates untouched |

Security checks raise because a result that is not inspected fails open, and an exception that is
not caught fails closed.

What must be the same in every language is the **kind**: one vocabulary. How it travels is the
language's idiom: an exception in Python, an error value in Go, a `Result` in Rust.

In Python, a caller's mistake is always a configuration error, never a plain `ValueError`. The
FAPI validators return a list of violations, because reporting all of them at once is their
purpose. A profile that is not met is a configuration error, raised once with every violation. A
flow's start and complete calls have both channels, raised checks and returned refusals.

### 4.5 Algorithms are a policy

In 5.0, because it changes public signatures. Detail belongs to identity-brain#191.

- One **algorithm policy** value: the algorithms allowed for verification, the allowed
  algorithms for each thing the client signs (client assertion, request object, DPoP proof), a
  default for the DPoP proof only, and the key-strength floors.
- No function reads a fixed list. The policy is passed in, like a cache; there is one documented
  default.
- An HMAC algorithm is never accepted for verifying a token unless the policy names it.
- **Narrowing is always allowed.** A profile (FAPI 2.0) is a policy, and the effective set is
  the intersection of the profile and the caller's policy.
- **Widening beyond a profile is explicit** and named, never a side effect.
- Algorithm names are strings checked against the policy, not a closed enum, and no type
  assumes a key or signature size. That is all identity-brain#190 needs from 5.0.

Done means: one setting removes P-256 and Ed25519, and the suite passes. The policy's default
set does not change in 5.0. What does change is that a caller who signs states the algorithm:
`private_key_jwt` and request-object keys have no default algorithm (owner, 2026-12-27).

### 4.6 The core is spec by default

The protocol and flows layers do what the specifications say unless the caller turns a check
off. Each check has its own named setting (4.10), so a provider that deviates is met with the
one setting it needs, visible in the calling code. No provider's name or special case lives in
the core, and the core never relaxes a check by itself because of what a server sent.

This replaces rule 3 of the [`contract/`](contract/README.md) manifest, under which no flag could
turn a MUST off. The first change that adds a named setting corrects that rule.

### 4.7 Middleware makes no security decisions

Framework packages stay separate and import the flows layer. They own what is about the
framework: sessions, cookies, routes, request and response objects, and where a value is
stored.

A **security decision** is anything a specification rule governs. Who makes each:

| Decision | Made by |
|---|---|
| Generating `state`, `nonce` and the PKCE verifier; `S256` | Flow start |
| The order of the callback checks, including when an error is believed | Flow complete |
| The required claims and expiry | Flow complete and the validation defaults |
| The ID Token audience | Flow complete |
| Whether UserInfo is called for a token that is not Bearer | Flow |
| Which kind of token this is | Protocol validation: the access token profile (4.10), and one validation call and one configuration type per kind of token |
| Parsing the `Authorization` scheme and building `WWW-Authenticate` challenges (identity-model#1089) | The middleware in 5.0; two protocol calls for it are a later addition |

The fastapi package is rebuilt on the flows layer **as part of 5.0**, not after it. It is
versioned on its own, so the rebuild is a breaking release of that package, shipped with the
core's 5.0.0. Its public names may change in any way the design needs, and it keeps
`form_post`, so the flow completes from a form-post body in 5.0.

**Two named exceptions in 5.0.** The refresh flow comes later, so the fastapi token manager
calls the protocol refresh and replaces a rotated refresh token itself, which is a decision a
specification rule governs (RFC 6749 section 6). And the package reads the `Authorization` header
and builds the challenge for a refusal (identity-model#1089).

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
| Each capability's entry points (which calls exist and what each does) and required inputs | The names of calls, types and fields; functional options, builders, keyword arguments |
| The order of checks in a flow | Sync, async, or both |
| The stored form of a flow state | The type that holds it in memory |
| Error kinds | Exceptions, error values, `Result` |
| The algorithm policy's meaning and its default | How a policy value is built |
| The shared vectors, including one per fixed gap | Test runner |

### 4.9 How it is enforced

- **Behaviour**: running tests are the authority. Every gap fixed under identity-brain#186 adds a
  shared vector in `vectors/`, so no language can reintroduce it.
- **Conformance**: the design may not make an OpenID Foundation test the repository runs fail.
- **Shape**: shared vectors hold the error kinds and the stored form of a flow state the same in
  every language.
- **Import direction**: a CI check per language that fails when protocol imports flows, or
  when either imports a framework package.

### 4.10 The specification is the default, and the caller can turn a check off

Owner's rule, 2026-12-27: "conformance by default and the ability to disable as needed".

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

The settings. Each is on by default unless the table says otherwise. What each one means when off,
and the rule behind it, is in [`scope-5.0.md`](scope-5.0.md).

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
null), an assertion's `audience` and `algorithm`, the `algorithm` of a request object, `cache`,
a resource server's replay cache, and
`scope` on an authorization request (null leaves it out). No option is offered that does
nothing: on the client side mTLS binding has no setting, because a client cannot check it (4.3).

**Not in 5.0**: strictness with no MUST behind it. A cap on leeway, refusing the implicit grant
or an http redirect URI, refusing a redirect scheme, checking `scope` syntax and enforcing
`key_ops` are left out, and may come later as opt-ins ([`scope-5.0.md`](scope-5.0.md)).

### 4.11 TLS

Every endpoint address is https by default, in both layers. An address that is not https is a
configuration error before any request. A plain-http endpoint in a server's metadata is a
failed security check and is raised too; a metadata value that is not a URL at all is the
server's mistake and is returned.

Two settings on the HTTP client's configuration relax it:

- `allow_http_on_loopback`, off by default, accepts plain http when the host is `127.0.0.1`,
  `[::1]` or `localhost`, on any port. It is for local test servers.
- `require_https`, on by default. Off, plain http is accepted at any host.

Both cover a request that carries a DPoP proof. The library's default HTTP client has both at
their defaults, so relaxing either takes a client the caller built. No request or policy type
carries one of its own.

Nine operations make no request, so they have no HTTP client to read the settings from, and
still judge a URL: the three authorization URL builders, the end-session URL builder,
creating a DPoP proof, verifying a DPoP proof and checking an introspected token's binding at
a resource server, and the two FAPI profile checks. Each has inputs of the same two names and
defaults; a flow passes its HTTP client's settings to the ones it calls. Under the FAPI profile
`require_https` off is a violation. Its two checks raise a caller's http issuer as
`https_required`, and report a server's http endpoint with the other violations.

## 5. What breaks in 5.0

[`scope-5.0.md`](scope-5.0.md) decides what is in 5.0 and what is later. Every rule in section 4
that changes a default, a signature or how a failure arrives is in 5.0, including the rebuild of
the fastapi package.

## 6. Out of scope

- Go, Rust and TypeScript implementation (identity-brain#164 builds from this once approved).
- Changing any algorithm default (identity-brain#192).
- Async client load and failure testing, except that its findings on caching feed 4.1.

## 7. Decisions

The owner approved the overall design on 2026-12-24 and answered the questions put to them, some of
them changed on 2026-12-27. Section 4 states those answers where they apply; the rule of 4.10
replaced one under which a MUST had no option. This table holds the owner's decisions that section 4
does not state. Unmarked rows are from 2026-12-24.

| Question | Decision |
|---|---|
| The source of truth (2026-12-27) | Running tests and conformance plans. A detailed contract would describe code the refactor changes, so every story would have to keep it true |
| Names and signatures (2026-12-27) | Each story settles its own in its issue and pull request, within these two documents. The owner reviews them there. This replaces the rule that a contract file for every capability is merged before any story is built |
| What 5.0 carries (2026-12-27) | [`scope-5.0.md`](scope-5.0.md): what changes a default, a signature or how a failure arrives. What only adds comes later |
| Kept in 5.0 although the sorting had them later (2026-12-27) | Verifying a signed UserInfo response; checking a PKCE verifier's length and characters; refusing a duplicated callback parameter; refusing a key set that carries private keys. The checks have settings like any other |
| DPoP on client credentials, and plain OAuth servers (2027-01-01) | Both in 5.0, so every claimed FAPI 2.0 combination can run (identity-model#1410, identity-model#1409). See [`scope-5.0.md`](scope-5.0.md) |
| JARM at the callback | Required in 5.0 when the flow asked for it, by default (`require_signed_response`). This overrides the sorting in identity-model#1084 |
| Where the specification and this document disagree | Verify against the specification text and use what it says |
| Where gap collection stops | Every capability is audited rule by rule before 5.0 locks, not only the first two |
| DPoP proof time window at a resource server (changed 2026-12-27) | Two separate numbers with defaults: 60 seconds of age, 30 seconds ahead. The allowance for the future is not added to the maximum age. RFC 9449 section 11.1 requires a limit and fixes no number |
| Access token validation profile (changed 2026-12-27) | `generic` by default (other known JWT types refused); `rfc9068` when stated (RFC 9068 section 4: `typ` must be `at+jwt`, and the profile's required claims) |
| Error kinds on introspection and UserInfo (identity-model#1090) | In 5.0; the issue sorted it later, and the error rule supersedes that |
| Discovery document checks | Every failed security check raises: issuer mismatch, an advertised URL that is not https, an endpoint off the issuer's authority when that rule is on, an mTLS alias at an internal address (OIDC Discovery section 4.3: what fails validation "MUST NOT be used"). Network failures, a non-2xx answer, a body that is not JSON and missing required members are returned. The issuer comparison has a setting, `validate_issuer` (2026-12-27) |
| Expected issuer of an ID Token and a Logout Token | Exactly one issuer string (OIDC Core section 3.1.3.7 item 2; Back-Channel Logout section 2.6). `allowed_issuers` stays: it pins which single issuer the caller will validate against, and is not a list of expected ones |
| Encryption | Encrypted tokens, encrypted UserInfo and introspection responses, and encrypted request objects are not supported in 5.0; each is refused with a kind that says so |
| Token response details | When the server sends no `scope` the result's `scope` is null and the caller reads the requested scope. A duplicated member in a JSON response and the response media type are not checked in 5.0: no rule binds the client, and providers vary. `scope` is not sent on the code exchange (RFC 6749 section 4.1.3 defines no such parameter) |
| A caller's own claims validator | Runs after every standard check has passed, for access tokens, ID Tokens and Logout Tokens, so custom code never sees a token that failed one |
| Endpoints on the issuer's authority | Opt-in, `require_same_authority`, off by default. The settings that widen it are accepted only with it, since without it they would do nothing |
| Clock leeway on token validation | `leeway` defaults to 0 for access tokens, ID Tokens and Logout Tokens |
| Telling an ID Token from an access token by its claims | `reject_id_token_claims`, opt-in and off by default: under `generic` it refuses a token that carries `nonce` or `at_hash`. With `rfc9068` it is a configuration error, because the `typ` check already tells the two apart |
| Turning off pushed requests under the FAPI profile | `use_par` false is a violation, so a setting is never silently overridden |
| `sub` in a request object | Refused only when it equals `client_id`; any other value is signed as given (RFC 9101 section 10.8 names only the client ID as the value to avoid) |
| Updating a registered client | `update_client` takes the whole metadata object, as `read_client` returned it, so read, change and update is one round trip |
| Device poll errors | `authorization_pending`, `slow_down`, `access_denied` and `expired_token` are error kinds of their own, because a caller branches on them. They replace `error_code` |
| Token exchange that issues no access token | A response whose `token_type` is `N_A` is exempt from `if_bearer`, because there is no access token to bind. It is reported as not bound |
| What is checked on a signed UserInfo response | Its signature under the algorithm policy, `iss` and `aud` when present, then `sub` as for a plain response |
| The overall design | Approved by the owner on 2026-12-24 |
