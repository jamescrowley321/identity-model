# Python public API for the protocol and flows layers

**Status: DRAFT for the owner's approval.** It applies [`design.md`](design.md) to the Python
library: every public name 5.0 exports from `py_identity_model.protocol` and
`py_identity_model.flows`, with its signature, and where each of today's public names goes.
It changes no code.

| | |
|---|---|
| Drafted | 2026-12-24 |
| Python measured at | `release/v5` commit `17c55029` (this branch, `adab9480`, adds only `spec/design.md` to it) |
| Rule it designs to | [`design.md`](design.md), sections 4.1 to 4.7 and the decisions in section 7 |
| Gaps it must close | Gaps 1 to 8 and 10 of the authorization callback gap table (`spec/gaps/authorization-callback.md`, on the branch `docs/gaps-authorization-callback`) |
| Tracks | identity-brain#186 (design), identity-brain#191 (algorithm policy), identity-model#1083 (client authentication and binding) |
| Owner decisions folded in | 2026-12-24, after `design.md` was last edited: callback gap 8 is 5.0; the fastapi package keeps `form_post`, so gap 10 is 5.0; the fastapi package's public names may change wherever the design needs. Four rulings from the specification text, the same day, on client authentication, token binding and the DPoP nonce (sections 3.1 and 3.2) |

**How to read it.** A signature with no mark is today's, printed with `inspect.signature` and
unchanged. **CHANGED** marks a name that stays with a different signature, field set or error
type. **NEW** marks a name the library does not have today. Paths are under
`py/src/py_identity_model/` unless they start with `py/packages/`. "Gap N" is a numbered gap in
the callback gap table. † marks a name that reads the algorithm policy; its shape belongs to
identity-brain#191 and is not counted as a change here.

Section 9 lists ten things the owner has to decide. Section 11 lists where `design.md`
could not be followed as written.

> **Where a capability has a file in [`api/`](api/README.md), that file is the contract** for
> its types, the order of its checks and how failures arrive, and this document is only the
> Python spelling: the names, and where each of today's names goes (section 7). The first is
> the authorization code flow, [`api/authorization-code-flow.json`](api/authorization-code-flow.json);
> sections 5.1 to 5.4 here describe the same thing and give way to it where they differ.
> (Owner, 2026-12-24: one thing to review per capability, a JSON file and its examples.)

## 1. Today's public surface

Measured 2026-12-24 by importing the packages and reading `__all__`
(`uv run --directory py python`, then `inspect`).

| Surface | Names | Classes | Functions | Values |
|---|---|---|---|---|
| `py_identity_model.__all__` | 207 | 141 | 59 | 7 |
| `py_identity_model.aio.__all__` | 138 | 77 | 55 | 6 |
| `py_identity_model.sync.__all__` | 140 | 77 | 57 | 6 |
| `fastapi_identity_model.__all__` | 18 | 6 | 12 | 0 |

The earlier measurement (207 and 138, `design.md` section 2) is confirmed. No list has a
duplicate.

| Fact | Count |
|---|---|
| Names in `aio` that are also at the top level | 135 |
| Of those, the same object in both | 113 |
| Of those, an async counterpart with the same name | 22 |
| Names only in `aio` (`AsyncHTTPClient`, `AsyncValidationCache`, `get_default_async_validation_cache`) | 3 |
| Top-level names missing from `aio` | 72 |
| Names in `sync` that are not the same object as the top-level name | 0 |
| **Distinct names across the core library** (207 + 3) | **210** |

`py_identity_model.sync` is importable and has an `__all__`, but it adds nothing: its 140
names are a subset of the top level and every one is the same object. The README documents
only the top level and `aio`.

`aio` is not a mirror of the top level. The 72 missing names include all 55 exception classes
and kinds from `exceptions.py`, `HTTPConfig`, `CacheConfig`, the claims model, and
`clear_discovery_cache` and `clear_jwks_cache`, whose async versions exist
(`aio/token_validation.py:191`, `:342`) and are not exported. An async caller today imports
from two places.

The 22 async counterparts all have the sync signature with `AsyncHTTPClient` for `HTTPClient`
and `AsyncValidationCache` for `ValidationCache`. Twenty are endpoint or validation calls; the
other two are `verify_dpop_proof` and `check_introspection_binding` (`aio/token_binding.py:34`,
`:73`), async because the replay cache may be.

Not counted, because they are in no `__all__`, but importable today as module paths:
`py_identity_model.exceptions`, `.identity`, `.oidc_constants` (601 lines),
`.jwt_claim_types` (220), `.config_helpers`, `.logging_config`, `.ssl_config`, the shim modules
`.discovery`, `.jwks`, `.token_client` and `.token_validation` ("re-exports from sync for
backward compatibility", `discovery.py:1`), and four empty packages (`client`, `internal`,
`jwk`, `messages`). Section 7 gives each a home.

## 2. How sync and async are spelled

`design.md` section 4.1 leaves this open. Three options.

**A. An `aio` submodule under each layer, same names.**

```python
from py_identity_model import protocol
disco = protocol.get_discovery_document(protocol.DiscoveryDocumentRequest(issuer=iss))

from py_identity_model.protocol import aio as protocol
disco = await protocol.get_discovery_document(protocol.DiscoveryDocumentRequest(issuer=iss))
```

**B. One module per layer, async names carry a suffix.**

```python
from py_identity_model import protocol
disco = protocol.get_discovery_document(request)
disco = await protocol.get_discovery_document_async(request)
```

**C. Client objects that hold the transport.**

```python
client = protocol.Client(http_client)            # or protocol.AsyncClient(async_http_client)
disco = client.get_discovery_document(request)
```

| | A: `protocol.aio`, `flows.aio` | B: `_async` suffix | C: client objects |
|---|---|---|---|
| Matches today's spelling | Yes: today is `py_identity_model` and `py_identity_model.aio` with the same names | No | No |
| Names a caller learns | One set | 24 more names in protocol, two per flow call | One set, plus two classes per layer |
| Mixing sync and async by mistake | Decided by one import line | Both in scope in every module | Decided at construction |
| Fits "the protocol layer holds no state" (4.1) | Yes | Yes | No: the object exists to hold the HTTP client and, soon, a cache |
| Size of the move | Rename only | Rename 22 functions | Rewrite every call site |

**Recommendation: A.** It is how the library already spells async, so the upgrade guide has one
rule for it (`py_identity_model.aio.X` becomes `py_identity_model.protocol.aio.X`). B doubles the
function list for no gain. C reintroduces the stateful client that section 3 of `design.md`
records as the point where Duende departs from its own shape.

Three rules make A exact:

1. **`protocol.aio.__all__` has the same names as `protocol.__all__`**, with two exceptions
   that are types a caller may hold side by side: `HTTPClient` / `AsyncHTTPClient`,
   `ValidationCache` / `AsyncValidationCache`. A name with no I/O is the same object in both.
   The same rule holds for `flows` and `flows.aio`. This fixes the 72 missing names: an async
   caller imports from one module.
2. **A test holds the two lists equal**, next to the import-direction check of `design.md` 4.9.
3. **Each name has one home.** `flows` does not re-export protocol types. A flows caller
   imports `ValidationCache`, `PrivateKeyJwt`, `DPoPKey` and the exceptions from `protocol`.

The top-level package exports nothing in 5.0. `py_identity_model.aio` and
`py_identity_model.sync` stop being public.

## 3. Types shared by both layers

These are protocol names. They are listed first because every later section uses them.

### 3.1 Client authentication and token binding (`design.md` 4.3)

Today a request model carries five separate fields: `client_secret`, `private_key_jwt`,
`mtls`, `client_auth_method` and (on four models) `dpop_key`, and two of them carry a sixth,
`require_dpop_token_type`. When `client_auth_method` is `None` the method is picked by
precedence (`core/client_auth.py:65-86`). In 5.0 every request model carries two:

```python
client_auth: ClientSecret | PrivateKeyJwt | MtlsClientAuth | None = None   # None: a public client
binding: ClientBinding | None = None                                       # None: no key presented
```

```python
@dataclass(frozen=True, kw_only=True)
class ClientSecret:                                                  # NEW
    secret: str                                                      # repr suppressed
    method: ClientAuthMethod = ClientAuthMethod.CLIENT_SECRET_BASIC  # or CLIENT_SECRET_POST

@dataclass(frozen=True, kw_only=True)
class ClientCertificate:                                             # NEW
    certificate_path: str
    private_key_path: str                                            # repr suppressed
    password: str | None = None                                      # repr suppressed

@dataclass(frozen=True, kw_only=True)
class MtlsClientAuth:                                                # CHANGED
    certificate: ClientCertificate
    auth_method: ClientAuthMethod = ClientAuthMethod.TLS_CLIENT_AUTH

@dataclass(frozen=True, kw_only=True)
class ClientBinding:                                                 # NEW
    dpop_key: DPoPKey | None = None
    certificate: ClientCertificate | None = None
    if_bearer: BearerTokenPolicy | None = None                       # no usable default; see below

class BearerTokenPolicy(Enum):                                       # NEW
    REJECT = "reject"   # a token_type other than DPoP raises TokenResponseBindingError
    ACCEPT = "accept"   # the response is returned; its dpop_bound says what was issued

class PrivateKeyJwt: ...     # †  fields unchanged: issuer, private_key, algorithm, kid, lifetime
class ClientAuthMethod: ...  # unchanged: six members (core/client_auth_method.py:12)
```

The rulings these follow were checked against the specification text on 2026-12-24 at the
owner's instruction.

| Rule | Text | In the signatures |
|---|---|---|
| The two are independent, and neither is derived from the other | RFC 8705 section 4: the two "can be used independently of each other". FAPI 2.0 Security Profile section 5.3.3.1 lists sender constraining (item 1) and client authentication (item 2) separately | Two fields. No function reads one to fill the other. The precedence rule and the `client_auth_method` field go: each value names its own method |
| Binding is DPoP, mTLS, or both | No rule forbids both. FAPI 2.0 section 5.3.3.1 item 1 says "one or both" | `ClientBinding` has a field for each. A `ClientBinding` with neither raises a configuration error |
| mTLS at the token endpoint binds the token whether or not the client asked | RFC 8705 section 3 | `binding.certificate` says the client depends on it. With `MtlsClientAuth` and no `binding`, the certificate is on the connection anyway and whether the token is bound is the server's choice |
| A `Bearer` `token_type` in answer to a DPoP request is discarded when the protection matters, and may be used otherwise | RFC 9449 section 5 | `ClientBinding.if_bearer`, which the caller must state. `REJECT`: a token response whose `token_type` is not `DPoP` raises `TokenResponseBindingError`, a failed security check. `ACCEPT`: the response is returned as it is, and its `dpop_bound` is false |

- `if_bearer` replaces `require_dpop_token_type` (`core/models.py:948`, `:1047`), which is
  opt-in today and returns `TokenErrorKind.DPOP_TOKEN_TYPE_MISMATCH` instead of raising
  (`core/token_client_logic.py:236`, `:317`).
- **`if_bearer` has no default that works** (owner, 2026-12-24: where the specification
  leaves a security choice to the application, the caller states it). RFC 9449 section 5
  leaves this one to the application. With `dpop_key` set and `if_bearer` left `None`, the
  call raises a configuration error before any request. A default of `REJECT` would hide a
  rejection from the reader of the calling code; a default of `ACCEPT` would hide a
  downgrade to a bearer token.
- `if_bearer` applies to DPoP only. A token response does not say whether a token is
  certificate-bound, so for a certificate there is nothing to compare, and setting
  `if_bearer` without a `dpop_key` raises a configuration error: an option that does nothing
  is not offered.
- **The response says what was issued.** `AuthorizationCodeTokenResponse` and `RefreshTokenResponse` gain `dpop_bound: bool`, true when
  `token_type` is `DPoP`. There is no such field for a certificate, for the reason above; the
  client learns whether a token is certificate-bound only when a resource server enforces it.
- Under the FAPI 2.0 profile only `REJECT` is valid; `ACCEPT` is reported as a violation.
- `MtlsClientAuth` today holds the three certificate fields itself (`core/models.py:798`). They
  move into `ClientCertificate` so the binding can use the same value.
- The physical constraint of 4.3 is one comparison: when `client_auth` is an `MtlsClientAuth`
  and `binding.certificate` is set, the two certificates must be equal, or the call raises a
  configuration error before any request.
- `private_key_jwt` with a certificate-bound token is `client_auth=PrivateKeyJwt(...)`,
  `binding=ClientBinding(certificate=...)`. That is the combination identity-model#1083 asks
  for.
- `TokenBinding` (`none`, `dpop`, `mtls`; `core/token_binding.py:123`) stays as it is. It is
  the resource server's setting for what a presented token must be bound to.

No function builds a client assertion in today's public surface. `build_client_assertion`
exists (`core/client_assertion.py:34`) and is not exported; the capability is the
`PrivateKeyJwt` value. That stays so.

### 3.2 The DPoP server nonce (`design.md` 4.2)

Today `DPoPKey` stores the latest `DPoP-Nonce` per origin and role (`core/dpop.py:163-191`),
and the request builders read it back (`core/token_client_logic.py:185`, `:286`;
`core/par_logic.py:68`; `core/userinfo_logic.py:62`).

The rule, checked against the text on 2026-12-24: a nonce belongs to a **server**, not to a
key and not to a login. RFC 9449 section 8.2: "The client MUST use the new nonce value
supplied for the next token request and for all subsequent token requests until the
authorization server supplies a new nonce". Section 9: a nonce "issued by any of them should
be used only at the issuing server". So it has two parts.

**In `protocol`, the nonce goes in and comes out.**

```python
# on AuthorizationCodeTokenRequest, RefreshTokenRequest, PushedAuthorizationRequest,
# SignedPushedAuthorizationRequest and UserInfoRequest:
dpop_nonce: str | None = None        # NEW: the last nonce this server sent, if the caller has one

# on AuthorizationCodeTokenResponse, RefreshTokenResponse, PushedAuthorizationResponse
# and UserInfoResponse, readable on success and on failure:
dpop_nonce: str | None = None        # NEW: the latest DPoP-Nonce header the server sent
```

`DPoPKey.nonce_for` and `DPoPKey.remember_nonce` are removed. The one retry on a
`use_dpop_nonce` challenge stays inside the protocol call (`sync/token_client.py:124-146`,
`sync/par.py:68`, `sync/userinfo.py:62`): the nonce it uses arrives in that call's own
response, so no earlier step is involved.

**In `flows`, one nonce is kept per server, in a store the caller creates and passes in.**

```python
class DPoPNonceStore(Protocol):                                            # NEW, in flows
    def get(self, server: str, *, resource_server: bool) -> str | None: ...
    def set(self, server: str, nonce: str, *, resource_server: bool) -> None: ...

class AsyncDPoPNonceStore(Protocol): ...                                   # NEW: the same two methods, awaited
class InMemoryDPoPNonceStore: ...                                          # NEW: satisfies DPoPNonceStore
```

- `server` is any URL at the server; the store keys on its origin (scheme, host, port) and on
  the role, which is the key `DPoPKey` uses today (`core/dpop.py:139`, `:530`). An
  authorization server's nonce and each resource server's are kept apart, also on a shared
  origin.
- It is not in the per-login flow state. A nonce outlives a login: the next token request,
  every refresh and every resource call to that server use it. `design.md` 4.2 says the nonce
  "moves out of `DPoPKey` into the flow state"; by the text it moves into this store
  (section 11).
- It is the same pattern as the validation cache and the DPoP replay cache
  (`core/dpop_verify.py:232`, `:268`, `:285`): state that the caller owns and passes in, with
  an in-memory implementation and a protocol for a shared one. The flow layer itself still
  holds nothing.
- Every flow call takes `dpop_nonces`. It is required when `binding.dpop_key` is set: without
  it the flow could not meet the MUST of section 8.2, so the call raises a configuration
  error instead of quietly sending no nonce.
- A caller making its own DPoP resource requests reads and writes the same store around
  `create_dpop_proof(..., nonce=...)`.

### 3.3 Transport, cache and configuration

```python
class HTTPConfig: ...           # unchanged, six fields (core/config.py:210)
class CacheConfig: ...          # unchanged, four fields (core/config.py:246)
class ConfigIssue: ...          # unchanged
class HTTPClient:               # unchanged (sync/managed_client.py:39)
    def __init__(self, client: httpx.Client | None = None, *, config: HTTPConfig | None = None) -> None
class AsyncHTTPClient:          # unchanged, protocol.aio only (aio/managed_client.py:39)
    def __init__(self, client: httpx.AsyncClient | None = None, *, config: HTTPConfig | None = None) -> None
class ValidationCache:          # CHANGED: gains `counters`
    def __init__(self, *, config: CacheConfig | None = None) -> None
    counters: CacheCounters     # NEW attribute; replaces get_cache_counters()
class AsyncValidationCache: ... # CHANGED the same way, protocol.aio only
class CacheCounters: ...        # unchanged fields (core/cache_metrics.py:31)

def clear_discovery_cache(cache: ValidationCache) -> None   # CHANGED: `cache` required
def clear_jwks_cache(cache: ValidationCache) -> None        # CHANGED: `cache` required
```

`design.md` 4.1 says a cache "is never a module global that a protocol call reaches for".
Three module globals do that today:

| Global | Where | 5.0 |
|---|---|---|
| The default validation cache | `sync/validation_cache.py:95`, `aio/validation_cache.py:120` | Removed, with `get_default_validation_cache` and `get_default_async_validation_cache`. `cache` becomes a keyword with no default on every call that fetches in order to validate (question 2) |
| The cache counters | `core/cache_metrics.py:119` | Removed. The counters belong to the cache that counted |
| The default HTTP client | `sync/http_client.py:78`, `aio/http_client.py:154` | Kept (question 3). It is a connection pool; it remembers no answer |

## 4. The `protocol` listing

Every async counterpart is in `protocol.aio` under the same name, as `async def`, with
`AsyncHTTPClient` and `AsyncValidationCache`. They are not repeated.

Request models are frozen dataclasses. Only changed fields are shown; "client fields" means
the two fields of section 3.1 in place of today's `client_secret`, `private_key_jwt`, `mtls`
and `client_auth_method`.

### 4.1 Discovery

```python
def get_discovery_document(disco_doc_req: DiscoveryDocumentRequest, http_client: HTTPClient | None = None) -> DiscoveryDocumentResponse
```

Types, unchanged: `DiscoveryDocumentRequest` (`issuer`, `policy`), `DiscoveryDocumentResponse`,
`DiscoveryErrorKind` (nine members), `DiscoveryPolicy`, `DiscoveryLocation`.

### 4.2 JWKS

```python
def get_jwks(jwks_request: JwksRequest, http_client: HTTPClient | None = None) -> JwksResponse
def jwk_from_dict(keys_dict: dict) -> JsonWebKey      # RENAMED from jwks_from_dict: it parses one key (core/parsers.py:241)
```

Types, unchanged: `JwksRequest`, `JwksResponse`, `JwksErrorKind`, `JsonWebKey`,
`JsonWebKeyParameterNames`. `JsonWebAlgorithmsKeyTypes` is removed: it lists `EC`, `RSA` and
`oct` and not `OKP`, and no library code reads it.

### 4.3 Token endpoint grants

```python
def request_client_credentials_token(request: ClientCredentialsTokenRequest, http_client: HTTPClient | None = None) -> ClientCredentialsTokenResponse
def request_authorization_code_token(request: AuthorizationCodeTokenRequest, http_client: HTTPClient | None = None) -> AuthorizationCodeTokenResponse
def refresh_token(request: RefreshTokenRequest, http_client: HTTPClient | None = None) -> RefreshTokenResponse
```

| Type | 5.0 fields |
|---|---|
| `ClientCredentialsTokenRequest` CHANGED | `address`, `client_id`, `scope`, client fields. It has no DPoP key today (`core/models.py:852`); see question 6 |
| `AuthorizationCodeTokenRequest` CHANGED | `address`, `client_id`, `code`, `redirect_uri`, `code_verifier`, `scope`, client fields, `dpop_nonce`. `require_dpop_token_type` goes; it is `binding.if_bearer` |
| `RefreshTokenRequest` CHANGED | `address`, `client_id`, `refresh_token`, `scope`, client fields, `dpop_nonce`. `require_dpop_token_type` goes the same way |
| `ClientCredentialsTokenResponse` | Unchanged: `is_successful`, `error`, `error_kind`, `token` |
| `AuthorizationCodeTokenResponse`, `RefreshTokenResponse` CHANGED | Today's fields plus `dpop_nonce` and `dpop_bound` |
| `TokenErrorKind` CHANGED | Gains the common kinds of section 6.2; loses `dpop_token_type_mismatch`, which is raised (section 3.1). Today it has two members (`core/models.py:963`) and a network or OAuth error has no kind |

### 4.4 Token exchange

```python
def exchange_token(request: TokenExchangeRequest, http_client: HTTPClient | None = None) -> TokenExchangeResponse
```

`TokenExchangeRequest` CHANGED: client fields. `TokenExchangeResponse` unchanged.

### 4.5 Device authorization

```python
def request_device_authorization(request: DeviceAuthorizationRequest, http_client: HTTPClient | None = None) -> DeviceAuthorizationResponse
def poll_device_token(request: DeviceTokenRequest, http_client: HTTPClient | None = None) -> DeviceTokenResponse
```

`poll_device_token` makes one attempt and never sleeps (`sync/device_auth.py:77`); that stays.
`DeviceAuthorizationRequest` and `DeviceTokenRequest` CHANGED: client fields.
`DeviceAuthorizationResponse` and `DeviceTokenResponse` CHANGED: gain
`error_kind: DeviceErrorKind | None` (NEW enum). `DeviceTokenResponse.error_code` stays.

### 4.6 Introspection

```python
def introspect_token(request: TokenIntrospectionRequest, http_client: HTTPClient | None = None, *, cache: ValidationCache | None) -> TokenIntrospectionResponse   # CHANGED: `cache` has no default
```

`TokenIntrospectionRequest` CHANGED: client fields. `SignedIntrospectionOptions` † and
`TokenIntrospectionResponse` unchanged. `IntrospectionErrorKind` CHANGED: gains the common
kinds.

### 4.7 Revocation

```python
def revoke_token(request: TokenRevocationRequest, http_client: HTTPClient | None = None) -> TokenRevocationResponse
```

`TokenRevocationRequest` CHANGED: client fields. `TokenRevocationResponse` CHANGED: gains
`error_kind: RevocationErrorKind | None` (NEW enum).

### 4.8 UserInfo

```python
def get_userinfo(request: UserInfoRequest, http_client: HTTPClient | None = None) -> UserInfoResponse
```

`UserInfoRequest` CHANGED: `address`, `token`, `expected_sub`, `binding`, `dpop_nonce`. It has
no client authentication, so no `client_auth`. `UserInfoResponse` CHANGED: gains `dpop_nonce`.
`UserInfoErrorKind` CHANGED: gains the common kinds.

### 4.9 Pushed authorization requests

```python
def push_authorization_request(request: PushedAuthorizationRequest | SignedPushedAuthorizationRequest, http_client: HTTPClient | None = None) -> PushedAuthorizationResponse
def build_par_authorization_url(authorization_endpoint: str, client_id: str, request_uri: str) -> str   # CHANGED: error type
```

`PushedAuthorizationRequest` and `SignedPushedAuthorizationRequest` CHANGED: client fields,
`dpop_nonce`. `PushedAuthorizationResponse` CHANGED: gains `dpop_nonce` and
`error_kind: ParErrorKind | None` (NEW enum).

### 4.10 Request objects (JAR)

```python
def create_request_object(private_key: str | bytes, algorithm: str, client_id: str, audience: str, redirect_uri: str, scope: str = 'openid', response_type: str = 'code', state: str | None = None, nonce: str | None = None, code_challenge: str | None = None, code_challenge_method: str | None = None, lifetime: int = 300, kid: str | None = None, **extra_claims: Any) -> str   # † CHANGED: error type
def build_jar_authorization_url(authorization_endpoint: str, client_id: str, request_object: str, scope: str | None = None, response_type: str | None = None) -> str
```

Types, unchanged: `RequestObjectKey` †, `RequestObjectError`, `RequestObjectErrorKind`.

### 4.11 Authorization URL and PKCE

```python
def build_authorization_url(authorization_endpoint: str, client_id: str, redirect_uri: str, scope: str = 'openid', response_type: str = 'code', state: str | None = None, nonce: str | None = None, code_challenge: str | None = None, code_challenge_method: str | None = None, **extra_params: str) -> str   # CHANGED: error type
def generate_code_verifier(length: int = 128) -> str                                       # CHANGED: error type
def generate_code_challenge(verifier: str, method: str = 'S256') -> str                    # CHANGED: error type
def generate_pkce_pair(method: str = 'S256', verifier_length: int = 128) -> tuple[str, str]   # CHANGED: error type
```

"Error type" means the function raises `InvalidArgumentError`, a `ConfigurationException`, where
it raises `ValueError` today. `design.md` 4.4 names one such function. There are twelve, over
24 `raise ValueError` lines in six modules: `core/authorize_url.py` (7), `core/jar.py` (5),
`core/claims_validation.py` (4), `core/mtls.py` (3), `core/pkce.py` (3) and
`core/logout_logic.py` (2).

`build_authorization_url` stays public and keeps optional `state`, `nonce` and
`code_challenge`: it is a pure builder and the protocol layer passes everything in. A caller
who wants the values generated and checked uses the flow.

### 4.12 Parsing the authorization response

```python
def parse_authorize_callback_response(redirect_uri: str, *, response_mode: str = "query") -> AuthorizeCallbackResponse   # CHANGED
def parse_form_post_response(body: str | bytes) -> AuthorizeCallbackResponse                                             # NEW (gap 10)
def process_jarm_response(response: str, *, client_id: str, issuer: str, jwks: JwksResponse | None = None, algorithms: list[str] | None = None, require_https: bool = True, leeway: float = 0, http_client: HTTPClient | None = None, is_jwt: bool = False, cache: ValidationCache | None) -> AuthorizeCallbackResponse   # † CHANGED: `cache` added
```

| Change | Why |
|---|---|
| A parameter that appears twice raises `AuthorizeCallbackException` | Gap 5. Today the first value wins (`core/authorize_response.py:181`) |
| `AuthorizeCallbackResponse.issuer` is readable when `is_successful` is false | Gap 2. Today it is guarded (`core/authorize_response.py:56`) |
| `response_mode` (`"query"` or `"fragment"`) says which part of the URL is read | Today the fragment wins when both are present (`core/authorize_response.py:175`) and no rule supports that |
| `parse_form_post_response` | Gap 10. Today the fastapi package rebuilds a URL from the body to reuse the URL parser |
| `process_jarm_response` takes `cache` | It fetches discovery and JWKS on every call today (`sync/jarm.py:69`, `:83`) |
| `AuthorizeCallbackException` carries `kind: AuthorizeCallbackErrorKind` | `design.md` 4.4: a typed validation error carrying a kind |

Parsing is protocol: it needs nothing but the response. It decides nothing. `is_successful`
false means only that the response has an `error` parameter, not that the error is genuine.
The checks that decide are in `flows.complete_authorization` and nowhere else.

Gone from the public surface: `validate_authorize_callback_state`,
`validate_authorize_callback_issuer`, `StateValidationResult`, `is_jarm_response` (removed),
and `extract_jarm_response_jwt` (private).

### 4.13 Token, ID Token and logout token validation

```python
def validate_token(jwt: str, token_validation_config: TokenValidationConfig, issuer: str | None = None, http_client: HTTPClient | None = None, *, cache: ValidationCache | None, presentation: TokenPresentation | None = None) -> dict
def validate_id_token(id_token: str, token_validation_config: TokenValidationConfig, issuer: str | None = None, http_client: HTTPClient | None = None, *, nonce: str | RefreshNonce | None, cache: ValidationCache | None, trusted_audiences: Iterable[str] | None = None, validate_azp: bool = False, access_token: str | None = None, code: str | None = None, access_token_issued_with_id_token: bool = True, code_issued_with_id_token: bool = True, max_age: int | None = None) -> dict
def validate_logout_token(logout_token: str, token_validation_config: TokenValidationConfig, issuer: str | None = None, http_client: HTTPClient | None = None, *, trusted_audiences: Iterable[str] | None = None, cache: ValidationCache | None) -> dict
```

All three CHANGED in one way: `cache` has no default. `validate_id_token` stays protocol
although it takes a `nonce`: the nonce is an argument of the one call. Remembering it is the
flow's job.

Types, unchanged: `TokenValidationConfig` † (fifteen fields, `core/models.py:1852`),
`RefreshNonce`.

Claims validators, unchanged apart from the error type on three:

```python
def combine_claims_validators(validators: Iterable[ClaimsValidator], *, require: Literal['all', 'any'] = 'all') -> ClaimsValidator   # CHANGED: error type
def require_claims(*names: str) -> ClaimsValidator                 # CHANGED: error type
def require_claim_value(name: str, value: Any) -> ClaimsValidator
def require_scopes(*scopes: str) -> ClaimsValidator                # CHANGED: error type
```

Claims model, unchanged: `Claim`, `ClaimsIdentity`, `ClaimsPrincipal`,
`to_principal(token_claims: dict, authentication_type: str = 'Bearer') -> ClaimsPrincipal`.

### 4.14 Checking a presented token's binding (resource server)

```python
def verify_dpop_proof(proof: str, request: DPoPProofRequest, options: DPoPVerificationOptions, *, now: float | None = None) -> DPoPProof   # †
def check_introspection_binding(response: TokenIntrospectionResponse, access_token: str, presentation: TokenPresentation | None, *, required_binding: TokenBinding = TokenBinding.NONE, dpop: DPoPVerificationOptions | None = None) -> None
def validate_certificate_binding(claims: dict, cert: str | bytes) -> None
def compute_certificate_thumbprint(cert: str | bytes) -> str     # CHANGED: error type
def certificate_thumbprint_from_file(path: str) -> str           # CHANGED: error type
def resolve_mtls_endpoint(disco: DiscoveryDocumentResponse, endpoint: str) -> str | None
```

Types, unchanged: `DPoPProofRequest`, `DPoPProof`, `DPoPVerificationOptions` †,
`DPoPReplayCache`, `AsyncDPoPReplayCache`, `DPoPReplayCheck`, `InMemoryDPoPReplayCache`,
`TokenPresentation`, `TokenBinding`, `AuthorizationScheme`. The replay cache is state, and it is
state the caller creates and passes in, which is what 4.1 asks for.

### 4.15 Creating DPoP proofs

```python
def generate_dpop_key(algorithm: str = "ES256") -> DPoPKey   # † CHANGED: a string, not DPoPAlgorithm
def create_dpop_proof(key: DPoPKey, method: str, uri: str, access_token: str | None = None, nonce: str | None = None) -> str
def build_dpop_headers(proof: str, access_token: str | None = None) -> dict[str, str]
def compute_ath(access_token: str) -> str
def compute_jwk_thumbprint(jwk: dict) -> str
def extract_dpop_nonce(response: httpx.Response) -> str | None
```

`DPoPKey` CHANGED: `from_pem`, `from_jwk`, `algorithm`, `private_key_pem`, `public_jwk` and
`jwk_thumbprint` stay; `nonce_for` and `remember_nonce` go (section 3.2). `DPoPAlgorithm` is
removed (`design.md` 4.5). `create_dpop_proof` already takes the nonce as an argument and does
not change.

### 4.16 Logout

```python
def build_end_session_url(end_session_endpoint: str, id_token_hint: str | None = None, client_id: str | None = None, post_logout_redirect_uri: str | None = None, state: str | None = None, logout_hint: str | None = None, ui_locales: str | None = None, **extra_params: str) -> str   # CHANGED: error type
```

`validate_logout_token` is in 4.13. `validate_post_logout_state` moves to `flows` (section 5.6).

### 4.17 Dynamic client registration

```python
def register_client(request: ClientRegistrationRequest, http_client: HTTPClient | None = None) -> ClientRegistrationResponse
def read_client(request: ClientReadRequest, http_client: HTTPClient | None = None) -> ClientRegistrationResponse
def update_client(request: ClientUpdateRequest, http_client: HTTPClient | None = None) -> ClientRegistrationResponse
def delete_client(request: ClientDeleteRequest, http_client: HTTPClient | None = None) -> ClientDeleteResponse
```

The four request types are unchanged. `ClientRegistrationResponse` and `ClientDeleteResponse`
CHANGED: gain `error_kind: RegistrationErrorKind | None` (NEW enum).

### 4.18 FAPI 2.0 validators

```python
def validate_fapi_discovery(discovery: DiscoveryDocumentResponse) -> FAPIValidationResult
def validate_fapi_authorization_request(request: PushedAuthorizationRequest | SignedPushedAuthorizationRequest, *, native_app: bool = False) -> FAPIValidationResult
def validate_fapi_client_config(*, issuer: str, client_auth: ClientSecret | PrivateKeyJwt | MtlsClientAuth | None, binding: ClientBinding | None) -> FAPIValidationResult   # CHANGED
```

They are pure and keep returning every violation at once (`design.md` 4.4).
`validate_fapi_client_config` takes `private_key_jwt`, `mtls` and `dpop_key` today
(`core/fapi.py:649`); it takes the pair in 5.0, and reports a violation when `binding` is absent or `if_bearer` is not `REJECT`.
Types unchanged: `FAPIValidationResult`, `FAPIViolation`. `FAPIViolationCode` CHANGED: it loses
`mtls_with_dpop`, which only the profile raises today and which the text does not support
("one or both"). Constants kept: `FAPI2_ALLOWED_AUTH_METHODS`,
`FAPI2_MAX_NONCE_LENGTH`, `FAPI2_MAX_REQUEST_OBJECT_LIFETIME`, `FAPI2_REQUIRED_PKCE_METHOD`,
`FAPI2_REQUIRED_RESPONSE_TYPE`. `FAPI2_ALLOWED_SIGNING_ALGORITHMS` and
`DEFAULT_ALLOWED_ALGORITHMS` become policy values under identity-brain#191 and stop being
exported constants. The profile object is in `flows` (section 5.5).

## 5. The `flows` listing

5.0 ships one flow, the authorization code flow (`design.md` section 7). Everything in 5.1 to
5.5 is NEW. Section 5.6 sketches refresh, device and logout so that their shape is agreed now;
they ship in 5.1.

### 5.1 Client configuration

```python
@dataclass(frozen=True, kw_only=True)
class ClientConfig:                                                        # NEW
    issuer: str
    client_id: str
    redirect_uri: str
    scope: str = "openid"
    client_auth: ClientSecret | PrivateKeyJwt | MtlsClientAuth | None = None
    binding: ClientBinding | None = None
    use_par: bool | None = None             # None: push when the server's metadata requires it
    request_object_key: RequestObjectKey | None = None      # set: send a signed request object (JAR)
    response_mode: str | None = None        # None, "form_post", or a JARM mode: "jwt", "query.jwt", "form_post.jwt"
    require_iss_parameter: bool = False     # today's `require` (core/state_validation.py:108)
    profile: FAPI2ClientProfile | None = None
    trusted_audiences: tuple[str, ...] = ()
    validate_azp: bool = False
    leeway: float | None = None
    discovery_policy: DiscoveryPolicy | None = None
    algorithms: AlgorithmPolicy | None = None               # † identity-brain#191
```

- `client_auth` and `binding` are the two independent fields. Nothing derives one from the
  other. This replaces `FAPI2ClientProfile.client_auth: PrivateKeyJwt | MtlsClientAuth`
  (`core/fapi.py:1150`) and the rule that no mTLS means DPoP (`core/fapi.py:619`). The binding
  may be a DPoP key, a certificate, or both.
- PKCE is not an option. Start always sends an `S256` challenge. PAR, JAR, JARM and DPoP are
  fields of this one value, not separate flows. RFC 9207 `iss` is always checked; the one
  setting is the strict opt-in that requires it from a server that does not advertise it.
- The flow reads the server's metadata itself, from `issuer`, through the cache it is given
  (question 7). The caller does not pass endpoints.

### 5.2 Flow state

```python
@dataclass(frozen=True, kw_only=True)
class AuthorizationFlowState:                                              # NEW
    issuer: str                       # the server the request went to
    client_id: str
    redirect_uri: str
    state: str                        # generated by start
    nonce: str                        # generated by start
    code_verifier: str                # generated by start
    iss_parameter_supported: bool     # what the server's metadata said at start
    response_mode: str | None         # what start asked for
    max_age: int | None
    dpop_jkt: str | None              # thumbprint of the DPoP key, when the binding has one

    def to_dict(self) -> dict[str, str | int | bool | None]: ...
    @classmethod
    def from_dict(cls, data: Mapping[str, object]) -> AuthorizationFlowState: ...
```

- It is plain data: strings, an integer, a boolean. `to_dict` and `from_dict` round-trip
  through JSON. `repr` hides `state`, `nonce` and `code_verifier`.
- `design.md` 4.2 says the state holds "the DPoP key reference". It holds the key's
  thumbprint. A private key does not belong in a session cookie; the caller passes the key
  again in `ClientConfig.binding`, and complete refuses a key with another thumbprint.
- **The DPoP server nonce does not live here.** It is per server and outlives the login, so it
  is in the `DPoPNonceStore` the caller passes to start and complete (section 3.2).
- Single use is the storage's job (`design.md` section 7). The value has no "used" flag.

### 5.3 Start

```python
def start_authorization(
    client: ClientConfig,
    *,
    cache: ValidationCache | None,
    http_client: HTTPClient | None = None,
    dpop_nonces: DPoPNonceStore | None = None,
    max_age: int | None = None,
    extra_params: Mapping[str, str] | None = None,
) -> AuthorizationStart                                                    # NEW

@dataclass(frozen=True, kw_only=True)
class AuthorizationStart:                                                  # NEW
    is_successful: bool
    error: str | None = None
    error_kind: FlowErrorKind | None = None
    url: str | None = None                                # guarded
    flow_state: AuthorizationFlowState | None = None      # guarded
```

What start does, in order: read the metadata; apply `client.profile` if set; generate `state`,
`nonce` and the PKCE verifier; build the request (a plain URL, or a request object, or a pushed
request and its `request_uri` URL); return the URL and the flow state. A pushed request sent
with a DPoP key reads its nonce from `dpop_nonces` and writes back the one the server returns.

Under the error rule, a wrong `ClientConfig`, a DPoP key with no `dpop_nonces`, a profile
violation, or an `extra_params` name
that collides with a parameter the flow sets is raised before any network call. A metadata or
pushed-request failure is returned with `is_successful` false. `url` and `flow_state` are
guarded the way response fields are today (`core/models.py:47-71`): reading them on a failed
result raises `FailedResponseAccessError`.

### 5.4 Complete

```python
def complete_authorization(
    client: ClientConfig,
    flow_state: AuthorizationFlowState,
    *,
    callback_url: str | None = None,
    form_body: str | bytes | None = None,
    cache: ValidationCache | None,
    http_client: HTTPClient | None = None,
    dpop_nonces: DPoPNonceStore | None = None,
    fetch_userinfo: bool = False,
) -> AuthorizationResult                                                   # NEW

@dataclass(frozen=True, kw_only=True)
class AuthorizationResult:                                                 # NEW
    is_successful: bool
    error: str | None = None
    error_description: str | None = None
    error_kind: FlowErrorKind | None = None
    token: dict | None = None            # guarded; the token response, as on AuthorizationCodeTokenResponse
    claims: dict | None = None           # guarded; the validated ID Token claims
    userinfo: dict | None = None         # guarded
```

Exactly one of `callback_url` and `form_body` is given. There is no other way to hand in a
callback and no way to hand in a parsed one.

**The order, which is `design.md` 4.2 and is part of the contract:**

| Step | What complete does | On failure |
|---|---|---|
| 0 | Checks its own inputs: one callback input; `client.issuer`, `client_id` and `redirect_uri` equal the flow state's; a DPoP key whose thumbprint is `flow_state.dpop_jkt`; `dpop_nonces` when there is a DPoP key | Raises `InvalidArgumentError` |
| 1 | Parses the callback the way `flow_state.response_mode` says: the query, the form body, or a JARM response. A JARM response JWT is verified here, its `iss` against `flow_state.issuer`, before any parameter inside it is read | Raises `AuthorizeCallbackException` or `JarmValidationException` |
| 2 | Compares `state` with `flow_state.state`, in constant time | Raises `AuthorizeCallbackException` (`state_missing`, `state_mismatch`) |
| 3 | Checks `iss`. Present: it must equal `flow_state.issuer`. Absent: rejected when `flow_state.iss_parameter_supported` or `client.require_iss_parameter` | Raises `AuthorizeCallbackException` (`issuer_mismatch`, `issuer_missing`) |
| 4 | **Only now** looks at `error`. Then requires a `code` | An error response is **returned**, `error_kind` `authorization_error`. No code and no error raises `AuthorizeCallbackException` (`code_missing`) |
| 5 | Exchanges the code with `flow_state.code_verifier`, `client.client_auth`, `client.binding` and the authorization server's nonce from `dpop_nonces`, and stores the nonce the server returns | A refusal is returned, `error_kind` `token_request_failed`. A `token_type` other than `DPoP` when `binding.if_bearer` is `REJECT` raises `TokenResponseBindingError` |
| 6 | Validates the ID Token: issuer `flow_state.issuer`, audience `client.client_id`, nonce `flow_state.nonce`, `max_age`, and `at_hash` against the access token | Raises the ID Token exceptions of section 6. No ID Token raises too |
| 7 | With `fetch_userinfo`: calls UserInfo with the binding and the resource server's nonce from `dpop_nonces`, and compares `sub` with the ID Token's. It is skipped when the token cannot be presented (a `token_type` that is neither Bearer nor a DPoP token for the held key) | A `sub` that is missing or different raises. A failed fetch leaves `userinfo` as `None`, as today (`py/packages/` fastapi `login.py:369-371`) |

**Why the checks cannot be skipped.** The steps are one function body. `state` and `iss` have no
parameters of their own: both come from `flow_state`, which is a required argument. The two
public functions that made them separate calls are gone (section 4.12).

**Why failure cannot be truthy.** Steps 1, 2, 3 and 6 return nothing on failure: they raise. A
caller who forgets to check gets an exception, not a value. Steps 4 and 5 can return a failed
result, for a refusal that has already passed steps 2 and 3; on it, `token`, `claims` and
`userinfo` raise `FailedResponseAccessError` when read. No path yields a value that reads as
success.

**How each gap is closed:**

| Gap | Closed by |
|---|---|
| 1. An error callback is believed before `state` and `iss` are checked | Step order: `error` is first read in step 4 |
| 2. The parsed error response hides `iss` | `AuthorizeCallbackResponse.issuer` is not guarded (section 4.12), so step 3 can read it on an error response |
| 3. The checks are separate calls that return results | One function. Both checks raise. `StateValidationResult` and the two validators are removed |
| 4. Nothing remembers which server the request went to, or whether it sends `iss` | `AuthorizationFlowState.issuer` and `.iss_parameter_supported`, written by start. Complete takes neither as an argument, so there is no lenient default to forget |
| 5. Duplicated response parameters are accepted | Both parsers refuse a parameter that appears twice (section 4.12), so step 1 raises |
| 6. A callback with neither a code nor an error counts as a success | Step 4 raises `code_missing` |
| 7. The middleware makes the callback's security decisions | Start generates the values, complete orders the checks. The fastapi package calls the two functions (section 8) |
| 8. Asking for JARM does not make JARM required at the callback | Step 1 parses by `flow_state.response_mode`, which start wrote. When the flow asked for JARM, a plain response is not parsed as one: complete raises `JarmValidationException`. Nothing in the callback chooses the mode |
| 10. No library entry point takes a form-post body | `form_body` on complete, `parse_form_post_response` in protocol. The same holds the other way: a URL callback to a flow that asked for `form_post` is refused |

The owner put gaps 8 and 10 in 5.0 on 2026-12-24. The gap table had left gap 8's release to a
person, and identity-model#1084 had sorted it later; that issue's scope shrinks to whatever
the profile adds on top. Gaps 9 and 11 are 5.1 and are not closed here.

### 5.5 The FAPI 2.0 profile

```python
@dataclass(frozen=True, kw_only=True)
class FAPI2ClientProfile:                                                  # CHANGED, moved to flows
    native_app: bool = False
    message_signing: bool = False     # also require a signed request object and a JARM response

class FAPIProfileError(ConfigurationException): ...                        # moved to flows; `violations`, `codes` unchanged
```

Today the profile is a client: it takes the discovery document and `client_auth`, derives the
binding, and has six request-building and checking methods
(`core/fapi.py:1301`, `:1320`, `:1400`, `:1422`, `:1431`, `:1471`). In 5.0 it is a value on
`ClientConfig.profile`. Start runs `validate_fapi_discovery` and `validate_fapi_client_config`
on the metadata and on the pair, and raises `FAPIProfileError` with every violation. It
validates the pair and never fills it in: the profile needs a `binding` with a DPoP key, a
certificate or both (FAPI 2.0 section 5.3.3.1 item 1), and `required` must be true. Today's
profile refuses mTLS with a DPoP key and `private_key_jwt` with a certificate-bound token
(`core/fapi.py:1087-1091`); both become valid. The
profile builds nothing and derives nothing; the flow builds the requests for every client.
Its methods are removed, including `validate_callback_issuer`, which returns early on an
error response today (gap 1, third place).

The exact field list of the profile belongs to the client authentication and binding gap
plan (identity-model#1083). The two shown are what today's `native_app`, `jarm` and
`request_object_key` reduce to once the key and the response mode are on `ClientConfig`.

### 5.6 Flows that follow in 5.1

Shapes only. Each is a value plus calls, like 5.2 to 5.4.

```python
# Refresh. The state carries what the next refresh must compare against.
class TokenState:   # issuer, client_id, refresh_token, nonce, sub, dpop_jkt; to_dict / from_dict
def refresh(client: ClientConfig, token_state: TokenState, *, cache: ValidationCache | None, http_client: HTTPClient | None = None, dpop_nonces: DPoPNonceStore | None = None, scope: str | None = None) -> RefreshResult

# Device authorization. One poll per call; the caller owns the waiting.
class DeviceFlowState:   # issuer, client_id, device_code, interval, expires_at
def start_device_authorization(client: ClientConfig, *, cache: ValidationCache | None, http_client: HTTPClient | None = None) -> DeviceStart
def poll_device_authorization(client: ClientConfig, flow_state: DeviceFlowState, *, cache: ValidationCache | None, http_client: HTTPClient | None = None) -> DeviceResult

# RP-initiated logout.
class LogoutFlowState:   # issuer, state, post_logout_redirect_uri
def start_logout(client: ClientConfig, *, id_token_hint: str | None = None, post_logout_redirect_uri: str | None = None, cache: ValidationCache | None, http_client: HTTPClient | None = None) -> LogoutStart
def complete_logout(flow_state: LogoutFlowState, callback_url: str) -> None
```

**Client credentials has no flow in this listing.** Nothing in it depends on an earlier step
except a DPoP nonce, and today's client credentials request has no DPoP key at all
(`core/models.py:852`). If question 6 adds one, RFC 9449 section 8.2 applies to it like any
token request, and it then needs a flows call that takes `dpop_nonces`. That call is part of
question 6.

One name ships in `flows` in 5.0 without a flow around it:

```python
def validate_post_logout_state(expected_state: str | None, returned_state: str | None) -> None   # raises LogoutStateValidationException
```

It compares against a value from an earlier step, so by the test of 4.1 it is a flow rule. It
already raises. Its signature is unchanged (`core/logout_logic.py:260`), and the 5.1 logout flow
calls it.

A constraint the 5.1 list has to respect: 5.1 is additive, and 5.0 is the only break. So
anything a 5.1 flow would replace is either gone in 5.0 or stays for good. Nothing in this
section removes a 5.0 name.

## 6. Errors

### 6.1 The rule, per layer

| What happened | `protocol` | `flows` |
|---|---|---|
| The caller passed something wrong | Raises a `ConfigurationException` subclass | The same |
| The server or the network said no | An endpoint call returns its response, `is_successful` false, with an `error_kind` | Start and complete return their result, `is_successful` false, with a `FlowErrorKind` |
| A security check failed | A validation call raises a `ValidationException` subclass | Complete raises a `ValidationException` subclass |
| Cancellation | Propagates | Propagates |

A caller can therefore sort every outcome with three tests: `ConfigurationException` is the
caller's mistake, `ValidationException` is a failed check, and `is_successful` false is the
server or the network.

Two places where the table of `design.md` 4.4 does not decide by itself, and what this
listing does:

1. **A validation call that has to fetch.** `validate_token` returns claims, so it has no
   response to return a fetch failure on. It keeps raising `DiscoveryException` or
   `JwksException`, which are `NetworkException`, not validation errors
   (`core/token_validation_logic.py:82`, `:154`). The fastapi package already tells the two
   apart this way (`login.py:296-316`). Question 4.
2. **A security check inside an endpoint call.** Three endpoint calls return one as an
   `error_kind` on a failed response today: the token calls return
   `dpop_token_type_mismatch` (`core/token_client_logic.py:236`), `get_userinfo` returns
   `sub_mismatch` (`core/userinfo_logic.py:144`) and `introspect_token` returns `signature`
   (`core/introspection_jwt.py:216`). The first is settled: it raises (section 3.1). The
   listing still shows the other two as returned, which is today's behaviour, with the flow
   raising for the UserInfo one. Question 5 asks whether they raise as well; the
   recommendation is yes.

### 6.2 Error kinds

Kinds are per capability, as they are today. The contract manifests already list kinds per
capability (`spec/contract/*.json`, key `errors`).

| Enum | 5.0 |
|---|---|
| `DiscoveryErrorKind`, `JwksErrorKind` | Unchanged. They already have `network_error` and `unexpected_status` |
| `TokenErrorKind`, `IntrospectionErrorKind`, `UserInfoErrorKind` | CHANGED: gain the common kinds. `TokenErrorKind` loses `dpop_token_type_mismatch` |
| `ParErrorKind`, `RevocationErrorKind`, `RegistrationErrorKind`, `DeviceErrorKind` | NEW, with the common kinds |
| `AuthorizeCallbackErrorKind` | RENAMED from `AuthorizeCallbackValidationResult`. Keeps `state_mismatch`, `missing_state`, `issuer_mismatch`, `missing_issuer`; loses `success` and `error_response`; gains kinds for a malformed response, a duplicated parameter and a missing code |
| `FlowErrorKind` | NEW, in `flows`: `discovery_failed`, `jwks_failed`, `par_failed`, `authorization_error`, `token_request_failed` |
| `FlowValidationErrorKind` | NEW, in `flows`: `id_token_missing`, `userinfo_sub_missing`, `userinfo_sub_mismatch`, `userinfo_sub_unverifiable` |
| `TokenResponseBindingErrorKind` | NEW, in `protocol`: `dpop_token_type_mismatch`, moved from `TokenErrorKind` |

The common kinds are `network_error`, `unexpected_status`, `oauth_error` (the server answered
with an OAuth error; `error` holds its code) and `invalid_response`. The exact members are for
each capability's gap table; the point here is that every failed response has one.

`design.md` section 2 says four endpoints have no kind. Measured, seven do for the common
cases: the token, introspection and UserInfo handlers also build their failed response with no
kind (`core/error_handlers.py:184-313` sets `error_kind` nowhere; every `error_kind=` in that
file is in the discovery and JWKS handlers at `:58-180`).

### 6.3 Exception classes

All 55 names from `exceptions.py` and the five exception classes defined in `core/` are
accounted for in section 7. In summary:

| | Classes |
|---|---|
| **Stay, in `protocol`** | `PyIdentityModelException` and the three bases `ValidationException`, `ConfigurationException`, `NetworkException`; every `TokenValidationException` subclass; the `DiscoveryValidationError` family; `JwksValidationError`; `DiscoveryException`, `JwksException`; every `ConfigurationException` subclass; `FailedResponseAccessError`, `SuccessfulResponseAccessError`; `JarmValidationException`; `ClaimsValidationError`, `DPoPValidationError`, `IntrospectedTokenError`, `ConfigError` |
| **Stay, changed** | `AuthorizeCallbackException`: gains `kind` |
| **Move to `flows`** | `LogoutStateValidationException`, `FAPIProfileError` |
| **New, in `protocol`** | `TokenResponseBindingError(ValidationException)`, with `kind: TokenResponseBindingErrorKind` |
| **New, in `flows`** | `FlowValidationError(ValidationException)`, with `kind: FlowValidationErrorKind` |
| **Go** | `TokenRequestException`, `UserInfoException`: no library code constructs either (searched `py/src` and `py/packages`, 2026-12-24) |

## 7. Where every name goes

The table accounts for all 210 names of section 1: the 207 at the top level and the 3 only in
`aio`. It was generated from a list and checked against `__all__` by script, with no name
missing and none extra.

| Disposition | Names |
|---|---|
| `protocol`, unchanged | 138 |
| `protocol`, same name, changed | 52 |
| Renamed, in `protocol` | 2 |
| Moved to `flows` | 4 |
| Made private | 1 |
| Removed | 13 |
| **Total** | **210** |

New names, not in the table because they do not exist today: in `protocol`, `ClientSecret`,
`ClientCertificate`, `ClientBinding`, `TokenResponseBindingError`,
`TokenResponseBindingErrorKind`, `parse_form_post_response`, `ParErrorKind`,
`RevocationErrorKind`, `RegistrationErrorKind`, `DeviceErrorKind` and `AlgorithmPolicy`
(identity-brain#191); in `flows`, `ClientConfig`, `AuthorizationFlowState`,
`AuthorizationStart`, `AuthorizationResult`, `start_authorization`, `complete_authorization`,
`DPoPNonceStore`, `AsyncDPoPNonceStore`, `InMemoryDPoPNonceStore`, `FlowErrorKind`,
`FlowValidationError` and `FlowValidationErrorKind`.

"`protocol.aio.X`" in the table means the name is only in the async module. Every other
protocol name is in both.

| Today's name | 5.0 | Why |
|---|---|---|
| `AccessTokenTypeError` | `protocol.AccessTokenTypeError` | typed error or its kind (section 6) |
| `AccessTokenTypeErrorKind` | `protocol.AccessTokenTypeErrorKind` | typed error or its kind (section 6) |
| `AmbiguousKeyException` | `protocol.AmbiguousKeyException` | typed error or its kind (section 6) |
| `AsyncDPoPReplayCache` | `protocol.AsyncDPoPReplayCache` | one proof, everything passed in |
| `AsyncHTTPClient` | `protocol.aio.AsyncHTTPClient` | configuration and transport values |
| `AsyncValidationCache` | `protocol.aio.AsyncValidationCache`, changed | gains `counters` |
| `AuthorizationCodeTokenRequest` | `protocol.AuthorizationCodeTokenRequest`, changed | client authentication and binding become two fields (4.3); gains `dpop_nonce`; `require_dpop_token_type` becomes `binding.if_bearer` |
| `AuthorizationCodeTokenResponse` | `protocol.AuthorizationCodeTokenResponse`, changed | gains `dpop_nonce` (4.2) |
| `AuthorizationScheme` | `protocol.AuthorizationScheme` | one presented token, everything passed in |
| `AuthorizeCallbackException` | `protocol.AuthorizeCallbackException`, changed | gains `kind` (4.4) |
| `AuthorizeCallbackResponse` | `protocol.AuthorizeCallbackResponse`, changed | `issuer` readable on an error response (gap 2) |
| `AuthorizeCallbackValidationResult` | renamed `protocol.AuthorizeCallbackErrorKind` | an error kind, not a result; loses `success` and `error_response` |
| `AzpRequiresClientIdError` | `protocol.AzpRequiresClientIdError` | typed error or its kind (section 6) |
| `BaseRequest` | `protocol.BaseRequest` | base types |
| `BaseResponse` | `protocol.BaseResponse` | base types |
| `CacheConfig` | `protocol.CacheConfig` | configuration and transport values |
| `CacheCounters` | `protocol.CacheCounters` | read from the cache that owns it |
| `CertificateBindingError` | `protocol.CertificateBindingError` | typed error or its kind (section 6) |
| `CertificateBindingErrorKind` | `protocol.CertificateBindingErrorKind` | typed error or its kind (section 6) |
| `Claim` | `protocol.Claim` | pure |
| `ClaimsIdentity` | `protocol.ClaimsIdentity` | pure |
| `ClaimsPrincipal` | `protocol.ClaimsPrincipal` | pure |
| `ClaimsValidationError` | `protocol.ClaimsValidationError` | pure, one call |
| `ClaimsValidator` | `protocol.ClaimsValidator` | pure, one call |
| `ClientAuthMethod` | `protocol.ClientAuthMethod` | client authentication value |
| `ClientAuthMethodError` | `protocol.ClientAuthMethodError` | typed error or its kind (section 6) |
| `ClientAuthMethodErrorReason` | `protocol.ClientAuthMethodErrorReason` | typed error or its kind (section 6) |
| `ClientCredentialsTokenRequest` | `protocol.ClientCredentialsTokenRequest`, changed | client authentication and binding become two fields (4.3) |
| `ClientCredentialsTokenResponse` | `protocol.ClientCredentialsTokenResponse` | response of one call |
| `ClientDeleteRequest` | `protocol.ClientDeleteRequest` | one endpoint, one call |
| `ClientDeleteResponse` | `protocol.ClientDeleteResponse`, changed | gains `error_kind` (4.4) |
| `ClientReadRequest` | `protocol.ClientReadRequest` | one endpoint, one call |
| `ClientRegistrationRequest` | `protocol.ClientRegistrationRequest` | one endpoint, one call |
| `ClientRegistrationResponse` | `protocol.ClientRegistrationResponse`, changed | gains `error_kind` (4.4) |
| `ClientUpdateRequest` | `protocol.ClientUpdateRequest` | one endpoint, one call |
| `ConfigError` | `protocol.ConfigError` | configuration and transport values |
| `ConfigIssue` | `protocol.ConfigIssue` | configuration and transport values |
| `ConfigurationException` | `protocol.ConfigurationException` | typed error or its kind (section 6) |
| `DEFAULT_ALLOWED_ALGORITHMS` | removed | a fixed list; becomes a policy value (4.5, identity-brain#191) |
| `DPoPAlgorithm` | removed | algorithm names are strings checked against the policy (4.5) |
| `DPoPErrorKind` | `protocol.DPoPErrorKind` | one proof, everything passed in |
| `DPoPKey` | `protocol.DPoPKey`, changed | loses `nonce_for` and `remember_nonce`; a key is a key (4.2) |
| `DPoPKeyError` | `protocol.DPoPKeyError` | typed error or its kind (section 6) |
| `DPoPKeyErrorKind` | `protocol.DPoPKeyErrorKind` | typed error or its kind (section 6) |
| `DPoPProof` | `protocol.DPoPProof` | one proof, everything passed in |
| `DPoPProofRequest` | `protocol.DPoPProofRequest` | one proof, everything passed in |
| `DPoPReplayCache` | `protocol.DPoPReplayCache` | one proof, everything passed in |
| `DPoPReplayCacheError` | `protocol.DPoPReplayCacheError` | typed error or its kind (section 6) |
| `DPoPReplayCheck` | `protocol.DPoPReplayCheck` | one proof, everything passed in |
| `DPoPValidationError` | `protocol.DPoPValidationError` | one proof, everything passed in |
| `DPoPVerificationOptions` | `protocol.DPoPVerificationOptions` † | one proof, everything passed in |
| `DeviceAuthorizationRequest` | `protocol.DeviceAuthorizationRequest`, changed | client authentication and binding become two fields (4.3) |
| `DeviceAuthorizationResponse` | `protocol.DeviceAuthorizationResponse`, changed | gains `error_kind` (4.4) |
| `DeviceTokenRequest` | `protocol.DeviceTokenRequest`, changed | client authentication and binding become two fields (4.3) |
| `DeviceTokenResponse` | `protocol.DeviceTokenResponse`, changed | gains `error_kind` (4.4) |
| `DiscoveryDocumentRequest` | `protocol.DiscoveryDocumentRequest` | one endpoint, one call |
| `DiscoveryDocumentResponse` | `protocol.DiscoveryDocumentResponse` | one endpoint, one call |
| `DiscoveryErrorKind` | `protocol.DiscoveryErrorKind` | one endpoint, one call |
| `DiscoveryException` | `protocol.DiscoveryException` | typed error or its kind (section 6) |
| `DiscoveryHTTPSRequiredError` | `protocol.DiscoveryHTTPSRequiredError` | typed error or its kind (section 6) |
| `DiscoveryIssuerMismatchError` | `protocol.DiscoveryIssuerMismatchError` | typed error or its kind (section 6) |
| `DiscoveryLocation` | `protocol.DiscoveryLocation` | one endpoint, one call |
| `DiscoveryMissingFieldsError` | `protocol.DiscoveryMissingFieldsError` | typed error or its kind (section 6) |
| `DiscoveryParseError` | `protocol.DiscoveryParseError` | typed error or its kind (section 6) |
| `DiscoveryPolicy` | `protocol.DiscoveryPolicy` | one endpoint, one call |
| `DiscoveryValidationError` | `protocol.DiscoveryValidationError` | typed error or its kind (section 6) |
| `FAPI2ClientProfile` | `flows.FAPI2ClientProfile`, changed | a value on `ClientConfig.profile` that validates; builds nothing, derives nothing (4.3) |
| `FAPI2_ALLOWED_AUTH_METHODS` | `protocol.FAPI2_ALLOWED_AUTH_METHODS` | facts of the profile |
| `FAPI2_ALLOWED_SIGNING_ALGORITHMS` | removed | a fixed list; becomes a policy value (4.5, identity-brain#191) |
| `FAPI2_MAX_NONCE_LENGTH` | `protocol.FAPI2_MAX_NONCE_LENGTH` | facts of the profile |
| `FAPI2_MAX_REQUEST_OBJECT_LIFETIME` | `protocol.FAPI2_MAX_REQUEST_OBJECT_LIFETIME` | facts of the profile |
| `FAPI2_REQUIRED_PKCE_METHOD` | `protocol.FAPI2_REQUIRED_PKCE_METHOD` | facts of the profile |
| `FAPI2_REQUIRED_RESPONSE_TYPE` | `protocol.FAPI2_REQUIRED_RESPONSE_TYPE` | facts of the profile |
| `FAPIProfileError` | `flows.FAPIProfileError` | raised by flow start when the profile is not met |
| `FAPIValidationResult` | `protocol.FAPIValidationResult` | pure; keeps returning all violations (4.4) |
| `FAPIViolation` | `protocol.FAPIViolation` | pure; keeps returning all violations (4.4) |
| `FAPIViolationCode` | `protocol.FAPIViolationCode`, changed | loses `mtls_with_dpop`; DPoP and mTLS together are allowed (4.3) |
| `FailedResponseAccessError` | `protocol.FailedResponseAccessError` | typed error or its kind (section 6) |
| `HTTPClient` | `protocol.HTTPClient` | configuration and transport values |
| `HTTPConfig` | `protocol.HTTPConfig` | configuration and transport values |
| `IdTokenMissingClaimError` | `protocol.IdTokenMissingClaimError` | typed error or its kind (section 6) |
| `IdTokenNonceError` | `protocol.IdTokenNonceError` | typed error or its kind (section 6) |
| `IdTokenRequiredClaim` | `protocol.IdTokenRequiredClaim` | typed error or its kind (section 6) |
| `IdTokenValidationException` | `protocol.IdTokenValidationException` | typed error or its kind (section 6) |
| `InMemoryDPoPReplayCache` | `protocol.InMemoryDPoPReplayCache` | one proof, everything passed in |
| `IntrospectedTokenError` | `protocol.IntrospectedTokenError` | one presented token, everything passed in |
| `IntrospectedTokenErrorKind` | `protocol.IntrospectedTokenErrorKind` | one presented token, everything passed in |
| `IntrospectionErrorKind` | `protocol.IntrospectionErrorKind`, changed | gains the transport and OAuth-error kinds (4.4) |
| `InvalidArgumentError` | `protocol.InvalidArgumentError` | typed error or its kind (section 6) |
| `InvalidArgumentKind` | `protocol.InvalidArgumentKind` | typed error or its kind (section 6) |
| `InvalidAudienceException` | `protocol.InvalidAudienceException` | typed error or its kind (section 6) |
| `InvalidIssuerException` | `protocol.InvalidIssuerException` | typed error or its kind (section 6) |
| `JarmValidationException` | `protocol.JarmValidationException` | typed error or its kind (section 6) |
| `JsonWebAlgorithmsKeyTypes` | removed | closed list without `OKP`; the library never reads it (4.5) |
| `JsonWebKey` | `protocol.JsonWebKey` | one endpoint, one call |
| `JsonWebKeyParameterNames` | `protocol.JsonWebKeyParameterNames` | one endpoint, one call |
| `JwksErrorKind` | `protocol.JwksErrorKind` | one endpoint, one call |
| `JwksException` | `protocol.JwksException` | typed error or its kind (section 6) |
| `JwksRequest` | `protocol.JwksRequest` | one endpoint, one call |
| `JwksResponse` | `protocol.JwksResponse` | one endpoint, one call |
| `JwksValidationError` | `protocol.JwksValidationError` | typed error or its kind (section 6) |
| `KeyAlgorithmMismatchException` | `protocol.KeyAlgorithmMismatchException` | typed error or its kind (section 6) |
| `KeyNotFoundException` | `protocol.KeyNotFoundException` | typed error or its kind (section 6) |
| `LogoutStateValidationException` | `flows.LogoutStateValidationException` | raised only by `validate_post_logout_state` |
| `LogoutTokenValidationException` | `protocol.LogoutTokenValidationException` | typed error or its kind (section 6) |
| `MalformedTokenException` | `protocol.MalformedTokenException` | typed error or its kind (section 6) |
| `MtlsClientAuth` | `protocol.MtlsClientAuth`, changed | holds a `ClientCertificate`, shared with `ClientBinding` (4.3) |
| `NetworkException` | `protocol.NetworkException` | typed error or its kind (section 6) |
| `NumericDateClaim` | `protocol.NumericDateClaim` | typed error or its kind (section 6) |
| `NumericDateClaimError` | `protocol.NumericDateClaimError` | typed error or its kind (section 6) |
| `PrivateKeyJwt` | `protocol.PrivateKeyJwt` † | client authentication value |
| `ProtocolParameterError` | `protocol.ProtocolParameterError` | typed error or its kind (section 6) |
| `ProtocolParameterErrorReason` | `protocol.ProtocolParameterErrorReason` | typed error or its kind (section 6) |
| `PushedAuthorizationRequest` | `protocol.PushedAuthorizationRequest`, changed | client authentication and binding become two fields (4.3); gains `dpop_nonce` |
| `PushedAuthorizationResponse` | `protocol.PushedAuthorizationResponse`, changed | gains `dpop_nonce` (4.2); gains `error_kind` (4.4) |
| `PyIdentityModelException` | `protocol.PyIdentityModelException` | typed error or its kind (section 6) |
| `RefreshNonce` | `protocol.RefreshNonce` | passed to `validate_id_token` |
| `RefreshTokenRequest` | `protocol.RefreshTokenRequest`, changed | client authentication and binding become two fields (4.3); gains `dpop_nonce`; `require_dpop_token_type` becomes `binding.if_bearer` |
| `RefreshTokenResponse` | `protocol.RefreshTokenResponse`, changed | gains `dpop_nonce` (4.2) |
| `RequestObjectError` | `protocol.RequestObjectError` | typed error or its kind (section 6) |
| `RequestObjectErrorKind` | `protocol.RequestObjectErrorKind` | typed error or its kind (section 6) |
| `RequestObjectKey` | `protocol.RequestObjectKey` † | configuration value |
| `SignatureVerificationException` | `protocol.SignatureVerificationException` | typed error or its kind (section 6) |
| `SignedIntrospectionOptions` | `protocol.SignedIntrospectionOptions` † | configuration value |
| `SignedPushedAuthorizationRequest` | `protocol.SignedPushedAuthorizationRequest`, changed | client authentication and binding become two fields (4.3); gains `dpop_nonce` |
| `StateValidationResult` | removed | callback checks raise (4.4, gap 3) |
| `SuccessfulResponseAccessError` | `protocol.SuccessfulResponseAccessError` | typed error or its kind (section 6) |
| `TokenBinding` | `protocol.TokenBinding` | one presented token, everything passed in |
| `TokenErrorKind` | `protocol.TokenErrorKind`, changed | gains the transport and OAuth-error kinds (4.4); loses `dpop_token_type_mismatch`, which is raised |
| `TokenExchangeRequest` | `protocol.TokenExchangeRequest`, changed | client authentication and binding become two fields (4.3) |
| `TokenExchangeResponse` | `protocol.TokenExchangeResponse` | response of one call |
| `TokenExpiredException` | `protocol.TokenExpiredException` | typed error or its kind (section 6) |
| `TokenIntrospectionRequest` | `protocol.TokenIntrospectionRequest`, changed | client authentication and binding become two fields (4.3) |
| `TokenIntrospectionResponse` | `protocol.TokenIntrospectionResponse` | response of one call |
| `TokenPresentation` | `protocol.TokenPresentation` | one presented token, everything passed in |
| `TokenRequestException` | removed | never raised by the library |
| `TokenRevocationRequest` | `protocol.TokenRevocationRequest`, changed | client authentication and binding become two fields (4.3) |
| `TokenRevocationResponse` | `protocol.TokenRevocationResponse`, changed | gains `error_kind` (4.4) |
| `TokenValidationConfig` | `protocol.TokenValidationConfig` † | configuration value |
| `TokenValidationErrorKind` | `protocol.TokenValidationErrorKind` | typed error or its kind (section 6) |
| `TokenValidationException` | `protocol.TokenValidationException` | typed error or its kind (section 6) |
| `UntrustedAudienceException` | `protocol.UntrustedAudienceException` | typed error or its kind (section 6) |
| `UserInfoErrorKind` | `protocol.UserInfoErrorKind`, changed | gains the transport and OAuth-error kinds (4.4) |
| `UserInfoException` | removed | never raised by the library |
| `UserInfoRequest` | `protocol.UserInfoRequest`, changed | `dpop_key` and `mtls` become one `binding`; gains `dpop_nonce` |
| `UserInfoResponse` | `protocol.UserInfoResponse`, changed | gains `dpop_nonce` (4.2) |
| `ValidationCache` | `protocol.ValidationCache`, changed | gains `counters` |
| `ValidationException` | `protocol.ValidationException` | typed error or its kind (section 6) |
| `WeakKeyException` | `protocol.WeakKeyException` | typed error or its kind (section 6) |
| `WeakSigningKeyError` | `protocol.WeakSigningKeyError` | typed error or its kind (section 6) |
| `build_authorization_url` | `protocol.build_authorization_url`, changed | raises `InvalidArgumentError`, not `ValueError` (4.4) |
| `build_dpop_headers` | `protocol.build_dpop_headers` | pure; the nonce is already an argument |
| `build_end_session_url` | `protocol.build_end_session_url`, changed | raises `InvalidArgumentError`, not `ValueError` (4.4) |
| `build_jar_authorization_url` | `protocol.build_jar_authorization_url` | pure, one call |
| `build_par_authorization_url` | `protocol.build_par_authorization_url`, changed | raises `InvalidArgumentError`, not `ValueError` (4.4) |
| `certificate_thumbprint_from_file` | `protocol.certificate_thumbprint_from_file`, changed | raises `InvalidArgumentError`, not `ValueError` (4.4) |
| `check_introspection_binding` | `protocol.check_introspection_binding` | one presented token, everything passed in |
| `clear_discovery_cache` | `protocol.clear_discovery_cache`, changed | `cache` is required; no default cache to clear |
| `clear_jwks_cache` | `protocol.clear_jwks_cache`, changed | `cache` is required; no default cache to clear |
| `combine_claims_validators` | `protocol.combine_claims_validators`, changed | raises `InvalidArgumentError`, not `ValueError` (4.4) |
| `compute_ath` | `protocol.compute_ath` | pure; the nonce is already an argument |
| `compute_certificate_thumbprint` | `protocol.compute_certificate_thumbprint`, changed | raises `InvalidArgumentError`, not `ValueError` (4.4) |
| `compute_jwk_thumbprint` | `protocol.compute_jwk_thumbprint` | pure; the nonce is already an argument |
| `create_dpop_proof` | `protocol.create_dpop_proof` | pure; the nonce is already an argument |
| `create_request_object` | `protocol.create_request_object`, changed † | raises `InvalidArgumentError`, not `ValueError` (4.4) |
| `delete_client` | `protocol.delete_client` | one endpoint, one call |
| `exchange_token` | `protocol.exchange_token` | one endpoint, one call |
| `extract_dpop_nonce` | `protocol.extract_dpop_nonce` | pure; the nonce is already an argument |
| `extract_jarm_response_jwt` | private | hands back an unverified JWT; one step of `process_jarm_response` |
| `generate_code_challenge` | `protocol.generate_code_challenge`, changed | raises `InvalidArgumentError`, not `ValueError` (4.4) |
| `generate_code_verifier` | `protocol.generate_code_verifier`, changed | raises `InvalidArgumentError`, not `ValueError` (4.4) |
| `generate_dpop_key` | `protocol.generate_dpop_key`, changed † | `algorithm` is a string; default from the policy (4.5) |
| `generate_pkce_pair` | `protocol.generate_pkce_pair`, changed | raises `InvalidArgumentError`, not `ValueError` (4.4) |
| `get_cache_counters` | removed | module-global counters; read `ValidationCache.counters` (4.1) |
| `get_default_async_validation_cache` | removed | no module-global cache (4.1) |
| `get_default_validation_cache` | removed | no module-global cache (4.1) |
| `get_discovery_document` | `protocol.get_discovery_document` | one endpoint, one call |
| `get_jwks` | `protocol.get_jwks` | one endpoint, one call |
| `get_userinfo` | `protocol.get_userinfo` | one endpoint, one call |
| `introspect_token` | `protocol.introspect_token`, changed | `cache` has no default; no module-global cache (4.1) |
| `is_jarm_response` | removed | the request fixes the response mode, not the response (gap table, functions with no rule) |
| `jwks_from_dict` | renamed `protocol.jwk_from_dict` | it parses one key, not a key set (`core/parsers.py:241`) |
| `parse_authorize_callback_response` | `protocol.parse_authorize_callback_response`, changed | refuses duplicated parameters (gap 5); reads the part named by `response_mode` |
| `poll_device_token` | `protocol.poll_device_token` | one endpoint, one call |
| `process_jarm_response` | `protocol.process_jarm_response`, changed † | takes `cache`; today it fetches uncached |
| `push_authorization_request` | `protocol.push_authorization_request` | one endpoint, one call |
| `read_client` | `protocol.read_client` | one endpoint, one call |
| `refresh_token` | `protocol.refresh_token` | one endpoint, one call |
| `register_client` | `protocol.register_client` | one endpoint, one call |
| `request_authorization_code_token` | `protocol.request_authorization_code_token` | one endpoint, one call |
| `request_client_credentials_token` | `protocol.request_client_credentials_token` | one endpoint, one call |
| `request_device_authorization` | `protocol.request_device_authorization` | one endpoint, one call |
| `require_claim_value` | `protocol.require_claim_value` | pure, one call |
| `require_claims` | `protocol.require_claims`, changed | raises `InvalidArgumentError`, not `ValueError` (4.4) |
| `require_scopes` | `protocol.require_scopes`, changed | raises `InvalidArgumentError`, not `ValueError` (4.4) |
| `resolve_mtls_endpoint` | `protocol.resolve_mtls_endpoint` | pure, one call |
| `revoke_token` | `protocol.revoke_token` | one endpoint, one call |
| `to_principal` | `protocol.to_principal` | pure |
| `update_client` | `protocol.update_client` | one endpoint, one call |
| `validate_authorize_callback_issuer` | removed | inside `flows.complete_authorization` (4.2, gaps 1, 3) |
| `validate_authorize_callback_state` | removed | inside `flows.complete_authorization` (4.2, gaps 1, 3) |
| `validate_certificate_binding` | `protocol.validate_certificate_binding` | pure, one call |
| `validate_fapi_authorization_request` | `protocol.validate_fapi_authorization_request` | pure; keeps returning all violations (4.4) |
| `validate_fapi_client_config` | `protocol.validate_fapi_client_config`, changed | takes `client_auth` and `binding`, not three keys (4.3) |
| `validate_fapi_discovery` | `protocol.validate_fapi_discovery` | pure; keeps returning all violations (4.4) |
| `validate_id_token` | `protocol.validate_id_token`, changed | `cache` has no default; no module-global cache (4.1) |
| `validate_logout_token` | `protocol.validate_logout_token`, changed | `cache` has no default; no module-global cache (4.1) |
| `validate_post_logout_state` | `flows.validate_post_logout_state` | compares against a value from an earlier step (4.1) |
| `validate_token` | `protocol.validate_token`, changed | `cache` has no default; no module-global cache (4.1) |
| `verify_dpop_proof` | `protocol.verify_dpop_proof` † | one proof, everything passed in |

Module paths that are importable today and in no `__all__`:

| Today | 5.0 |
|---|---|
| `py_identity_model.exceptions`, `.identity` | Private. Their names are exported from `protocol` |
| `py_identity_model.discovery`, `.jwks`, `.token_client`, `.token_validation` | Removed. They are compatibility shims |
| `py_identity_model.client`, `.internal`, `.jwk`, `.messages` | Removed. They are empty |
| `py_identity_model.core`, `.sync`, `.aio` | Private (question 8) |
| `py_identity_model.config_helpers` | Stays a public module. The library never imports it; it is the one place that reads the environment |
| `py_identity_model.oidc_constants`, `.jwt_claim_types` | Stay public modules, unchanged. They are constants from the specifications, 821 lines, and belong to neither layer |
| `py_identity_model.logging_config`, `.ssl_config`, `.logging_utils` | Private |

## 8. The fastapi package

The owner decided on 2026-12-24 that the package's public names may change wherever the design
needs, and that it keeps `form_post`. So nothing below is kept for its own sake. Of the 18
names, 14 stay as they are, 4 change, and none is removed. A name stays when what it does is
about the framework.

The package imports `flows.aio` for login and `protocol.aio` for the resource-server side,
which has no flow. `design.md` 4.9 forbids the library importing a framework package, not the
reverse.

| Name | 5.0 | Calls | Stops deciding |
|---|---|---|---|
| `build_oidc_router` | CHANGED | `GET /login`: `flows.aio.start_authorization`, then stores `flow_state.to_dict()` in the session. `GET /callback`: removes the stored state, then `flows.aio.complete_authorization(callback_url=...)`. `POST /callback`: the same with `form_body=...`. `POST /logout`: session only, as today | Generating `state`, `nonce` and the verifier (`login.py:213-215`); `S256` (`:229`); the order of the callback checks and rejecting an error first (`:399-442`); whether `iss` is required (`:429-435`); the ID Token audience, required claims and `verify_exp` (`:275-281`); skipping UserInfo for a non-Bearer token (`:461`); rebuilding a URL from a form-post body (`:546-566`) |
| `OIDCSettings` | CHANGED | Builds a `flows.ClientConfig` | Which client authentication method a secret means. Today it has `client_secret` only (`config.py:96`) and the library picks HTTP Basic by precedence |
| `TokenValidationMiddleware`, `build_ws_authenticator` | CHANGED | `protocol.aio.validate_token` | Classifying a token as an ID Token by its claims (`middleware.py:68`, `:495`) |
| `oidc_public_paths` | Unchanged | Nothing in the library | Nothing. Which paths are public is deployment wiring |
| `AuthOptions` | Unchanged | Passed through as `required_binding`, `dpop` and the `TokenPresentation` | Nothing. Which header carries the client certificate and what the public origin is are deployment wiring |
| `TokenManager`, `TokenManagerError`, `TokenManagerErrorKind` | Unchanged in 5.0 | `protocol.aio.refresh_token` in 5.0; `flows.aio.refresh` in 5.1 (question 10) | Nothing in 5.0 |
| `get_current_user`, `get_claims`, `get_token`, `get_claim_value`, `get_claim_values`, `require_claim`, `require_scope`, `CurrentUser`, `Claims` | Unchanged | Nothing in the library beyond `ClaimsPrincipal` | Nothing. They read what the middleware stored |

The four changes:

| Name | Change | Why |
|---|---|---|
| `build_oidc_router` | Gains an optional `cache` (an `AsyncValidationCache`); with none given, the router creates one for its lifetime | The library has no default cache (section 3.3). The middleware and the WebSocket authenticator already take `cache` |
| `build_oidc_router` | A missing `redirect_uri` raises the library's configuration error, not `ValueError` | `design.md` 4.4 |
| `OIDCSettings` | `client_secret` is replaced by `client_auth` and `binding`, the two fields of section 3.1; gains `response_mode` | The package no longer implies a method, and `private_key_jwt`, mTLS and DPoP logins become possible without the package deciding anything. `response_mode` is how a deployment asks for `form_post` or JARM |
| `TokenValidationMiddleware`, `build_ws_authenticator` | Lose `require_access_token_marker` and `access_token_marker_claims` | They are the package's own rule for telling an access token from an ID Token. That check moves into protocol validation (`design.md` 4.7); how it is spelled there is for the token validation gap table |

What stays in the package: sessions and cookies, routes, redirects, mapping the three outcomes
of section 6.1 to HTTP statuses, and deleting the flow state on first use (`login.py:391`
already removes it before any check).

## 9. Open questions for the owner

Each takes one word. The recommendation is the answer this document was written to.

| # | Question | Recommendation |
|---|---|---|
| 1 | Spell async as `protocol.aio` and `flows.aio`, with the same names as the sync modules? | **Yes** |
| 2 | Remove the default validation cache, and make `cache` a keyword with no default on every call that fetches to validate (`None` allowed, meaning fetch every time)? | **Yes.** It is what 4.1 says. The alternative, a default of `None`, turns a forgotten argument into a discovery and JWKS fetch per token |
| 3 | Keep the default HTTP client when `http_client` is omitted? | **Yes.** It is a connection pool, not a memory of any answer |
| 4 | A validation call that cannot fetch its keys keeps raising `DiscoveryException` or `JwksException`? | **Yes.** It has no response to return the failure on |
| 5 | The UserInfo `sub` check and the signed-introspection checks raise from the protocol call, as the DPoP `token_type` check now does, instead of returning an `error_kind`? | **Yes.** It is 4.4 as written, and it matches the ruling on `token_type`. It costs two exception classes that carry the existing kinds |
| 6 | Add DPoP to client credentials, device and token exchange in 5.0? Otherwise a `binding.dpop_key` on those three requests raises a configuration error | **No.** It is new capability. Accepting the key in 5.1 is additive |
| 7 | The flow reads the server's metadata itself from `ClientConfig.issuer`, instead of the caller passing a discovery document? | **Yes.** One fewer value the caller can pass from the wrong server |
| 8 | Rename the private packages `_core`, `_sync`, `_aio`? | **Yes.** A leading underscore is the only "private" Python tools enforce |
| 9 | Answered 2026-12-24: there is no default. `ClientBinding.if_bearer` must be stated when a DPoP key is set (section 3.1) | Closed |
| 10 | `TokenManager` calls the protocol refresh in 5.0 and moves to the refresh flow in 5.1? | **Yes.** It keeps refresh out of 5.0, as decided |

## 10. Suggested story split

Ordered. Each is one reviewable slice and one issue. Until the last slice, today's top-level
names keep working, so the test suite and the fastapi package stay green between slices.

1. **The two modules and their checks.** Create `protocol`, `protocol.aio`, `flows`,
   `flows.aio`, empty. Add the import-direction check and the test that holds a module's
   `__all__` equal to its `aio` twin's. Moves nothing.
2. **Errors, configuration and transport.** `exceptions.py`, `core/config.py`,
   `sync/managed_client.py`, `aio/managed_client.py`, `sync/http_client.py`,
   `aio/http_client.py`. Removes the two exceptions nothing raises.
3. **Caches.** `sync/validation_cache.py`, `aio/validation_cache.py`,
   `core/cache_metrics.py`, `core/jwks_cache.py`. Removes the default cache and the global
   counters; `cache` loses its default.
4. **Discovery and JWKS.** `core/discovery_logic.py`, `core/discovery_policy.py`,
   `core/jwks_logic.py`, `core/parsers.py`, `sync/discovery.py`, `sync/jwks.py` and their `aio`
   twins.
5. **Token validation.** `core/token_validation_logic.py`, `core/id_token_logic.py`,
   `core/claims_validation.py`, `identity.py`, `sync/token_validation.py`, `sync/id_token.py`,
   `sync/logout.py` and twins. Includes the ID Token classification that leaves the middleware.
6. **Binding checks for resource servers.** `core/dpop_verify.py`, `core/token_binding.py`,
   `core/mtls.py`, `aio/token_binding.py`.
7. **Client authentication and binding as two fields.** `core/models.py` (the eleven request
   models), `core/client_auth.py`, `core/client_auth_method.py`, `core/client_assertion.py`.
   Adds `ClientSecret`, `ClientCertificate` and `ClientBinding`. This is identity-model#1083's
   change.
8. **The token endpoint, and the nonce out of the key.** `core/dpop.py`,
   `core/token_client_logic.py`, `core/token_exchange_logic.py`, `core/device_auth_logic.py`,
   `sync/token_client.py`, `sync/token_exchange.py`, `sync/device_auth.py` and twins. Adds
   `dpop_nonce`, `TokenResponseBindingError` and the token and device error kinds.
9. **The other endpoints.** `core/introspection_logic.py`, `core/introspection_jwt.py`,
   `core/revocation_logic.py`, `core/userinfo_logic.py`, `core/par_logic.py`,
   `core/registration_logic.py`, `core/error_handlers.py` and the matching `sync` and `aio`
   modules. Adds the remaining error kinds.
10. **Building the authorization request.** `core/authorize_url.py`, `core/jar.py`,
    `core/pkce.py`, `core/logout_logic.py`. Replaces `ValueError`.
11. **Parsing the authorization response.** `core/authorize_response.py`, `core/jarm.py`,
    `sync/jarm.py`, `aio/jarm.py`. Duplicates refused, `issuer` readable, the form-post parser.
12. **The authorization code flow.** New `flows` code: `ClientConfig`,
    `AuthorizationFlowState`, the DPoP nonce store, start, complete. One shared vector per gap 1 to 8 and 10.
13. **FAPI.** `core/fapi.py`: the validators to `protocol`, the profile to `flows`.
14. **The fastapi package on the flow.** `py/packages/fastapi-identity-model/`: `login.py`,
    `middleware.py`, `websocket.py`, `token_manager.py`, `config.py`.
15. **Remove the old surface.** Empty the top-level `__all__`; delete
    `core/state_validation.py` and the shim modules; rename the private packages; write the
    upgrade guide from the table in section 7; point the `python.entry_points` of the
    contract manifests at the new paths.

The algorithm policy (identity-brain#191) is its own work. It touches slices 5, 6, 8 and 13
and is easiest after slice 7.

## 11. Where `design.md` could not be followed as written

Found while writing signatures. None blocks the design; each needs a sentence changed or a
question answered.

| `design.md` | What happened |
|---|---|
| 4.2: complete "returns tokens and validated claims, or one typed failure" | Under 4.4 it has two failure channels: a failed check raises, a server refusal is returned. Section 5.4 follows 4.4 |
| 4.4, row 2: the server or the network saying no is returned | Cannot hold for a validation call that fetches, which returns claims (section 6.1, question 4) |
| 4.4, row 3: a failed security check is raised | Three endpoint calls return one as an `error_kind` today (section 6.1, question 5). 4.4 does not list them among its consequences |
| Section 2: four endpoints have no error kind | Seven have none for network and OAuth errors (section 6.2) |
| 4.4: "the plain `ValueError` in `build_authorization_url`" | Twelve public functions raise `ValueError`, from 24 lines in six modules (section 4.11) |
| 4.2: the flow state holds "the DPoP key reference" | It can hold only the thumbprint; the key is passed again (section 5.2) |
| 4.2: "DPoP's server nonce moves out of `DPoPKey` into the flow state" | RFC 9449 sections 8.2 and 9 make the nonce per server and longer-lived than a login. It moves into a store the caller passes in (section 3.2) |
| 4.3: token binding is "one of: none, DPoP, mTLS" | The text allows both together (FAPI 2.0 section 5.3.3.1 item 1). `ClientBinding` has a field for each (section 3.1) |
| 4.1: `sync` and `aio` "stay as they are" | Today's `aio` is not a mirror: 72 top-level names are missing from it (section 1). Section 2 makes it one |
| 4.1: the protocol layer holds no state | Names caches only. The global cache counters and the default HTTP client are also module state (section 3.3, question 3) |
| Section 7: refresh follows in 5.1; 4.7: the fastapi package is rebuilt on the flows layer | `TokenManager` refreshes today, so in 5.0 it calls the protocol layer (question 10) |
| Section 5: refresh, logout and device flows are additive in 5.1 | True only if nothing they replace survives 5.0 under a name that must then be removed (section 5.6) |
