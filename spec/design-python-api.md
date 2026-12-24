# Python public API for the protocol and flows layers

**Status: DRAFT for the owner's approval.** It applies [`design.md`](design.md) to the Python
library: every public name 5.0 exports from `py_identity_model.protocol` and
`py_identity_model.flows`, with its signature, and where each of today's public names goes.
It changes no code.

| | |
|---|---|
| Drafted | 2026-12-24 |
| Python measured at | `release/v5` commit `17c55029` |
| Rule it designs to | [`design.md`](design.md), sections 4.1 to 4.11 and the decisions in section 7 |
| Contract it spells | The 26 files in [`api/`](api/README.md), read on 2026-12-24. Other sessions were still editing them that day; sections 3 to 6 were held against the files as they stood when this listing was last revised |
| Gaps it must close | The seven gap tables listed in `design.md` section 2 (identity-model#1315, #1317, #1322, #1323, #1324, #1325, #1326). The contract files cite the gap each departure closes |
| Tracks | identity-brain#186 (design), identity-brain#191 (algorithm policy), identity-model#1083 (client authentication and binding) |
| Owner decisions folded in | All rows of `design.md` section 7, answered 2026-12-24. The listing was first written before most of them and was revised to them, and to the contract, the same day |

**How to read it.** A signature with no mark is today's, printed with `inspect.signature` and
unchanged. **CHANGED** marks a name that stays with a different signature, field set or error
type. **NEW** marks a name the library does not have today. Paths are under
`py/src/py_identity_model/` unless they start with `py/packages/`. "Callback gap N" is a
numbered gap in the authorization callback gap table. † marks a name that reads the algorithm
policy; the policy's own shape belongs to identity-brain#191 and is not counted as a change
here.

Field names are the contract's. Two Python spellings differ from it and are noted where they
occur: `DPoPVerificationOptions.max_age` and `.max_future` (the contract's `max_age_seconds`
and `max_future_seconds`), and every returned string that the contract wraps in a one-field
object so that its examples can show it (a URL, a request object), which Python returns as a
`str`.

Section 9 records what the owner has decided and what is still open. Section 11 lists where
this listing could not be reconciled with `design.md` or the contract.

> **The file in [`api/`](api/README.md) is the contract** for a capability's types, defaults,
> error kinds, the order of its steps and how failures arrive. Every capability has one. This
> document is only the Python spelling: the names, and where each of today's names goes
> (section 7). Where it differs from a contract file, the contract file is right and this
> document is stale. (Owner, 2026-12-24: one thing to review per capability, a JSON file and
> its examples.)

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

Decided by the owner on 2026-12-24: option A, `protocol.aio` and `flows.aio` with the same
names as the sync modules (`design.md` section 7). The three options that were weighed:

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

**Decided: A.** It is how the library already spells async, so the upgrade guide has one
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

These are protocol names. They are listed first because every later section uses them. The
contract for them is [`api/common.json`](api/common.json).

### 3.1 Client authentication and token binding (`design.md` 4.3)

Today a request model carries five separate fields: `client_secret`, `private_key_jwt`,
`mtls`, `client_auth_method` and (on four models) `dpop_key`, and two of them carry a sixth,
`require_dpop_token_type`. When `client_auth_method` is `None` the method is picked by
precedence (`core/client_auth.py:65-86`). In 5.0 a request model carries at most two, and
beside the binding, where the response has a `token_type`, the one choice that goes with a
DPoP key:

```python
client_auth: ClientAuth | None = None      # None: a public client
binding: ClientBinding | None = None       # None: no key presented
if_bearer: BearerTokenPolicy | None = None # only where the response carries a token_type. No usable default; see below

ClientAuth = ClientSecret | ClientSecretJwt | PrivateKeyJwt | MtlsClientAuth   # NEW alias
```

Which requests carry which is in the contract and in section 4: the token-endpoint grants and
the pushed request carry both; introspection, revocation and the device authorization request
carry `client_auth` only; UserInfo carries `binding` only. `if_bearer` is on the five
token-endpoint requests (authorization code, refresh, client credentials, the device poll,
token exchange), on `flows.ClientConfig` and on `validate_fapi_client_config`, and nowhere
else.

```python
@dataclass(frozen=True, kw_only=True)
class ClientSecret:                                                  # NEW
    secret: str                                                      # repr suppressed; empty is refused
    method: ClientAuthMethod = ClientAuthMethod.CLIENT_SECRET_BASIC  # or CLIENT_SECRET_POST

@dataclass(frozen=True, kw_only=True)
class ClientSecretJwt:                                               # NEW (owner, 2026-12-24)
    secret: str                             # repr suppressed; at least as long as the hash output of `algorithm`
    algorithm: Literal["HS256", "HS384", "HS512"]                    # stated; no default
    audience: str | None = None             # the assertion's aud: the server's issuer. See below
    lifetime_seconds: int = ...             # the contract gives a minimum of 1 and no default

@dataclass(frozen=True, kw_only=True)
class PrivateKeyJwt:                                                 # CHANGED †
    private_key: str | bytes                # repr suppressed
    algorithm: str                          # † required in the contract; today it defaults to "PS256"
    audience: str | None = None             # NEW: the assertion's aud. Today this value is the field `issuer`
    kid: str | None = None
    issuer: str | None = None               # CHANGED meaning: the assertion's iss and sub. None: the client_id
    lifetime_seconds: int = 300             # RENAMED from `lifetime`. The contract gives a minimum of 1 and no default; 300 is today's

@dataclass(frozen=True, kw_only=True)
class ClientCertificate:                                             # NEW
    certificate_path: str
    private_key_path: str                                            # repr suppressed
    password: str | None = None                                      # repr suppressed

@dataclass(frozen=True, kw_only=True)
class MtlsClientAuth:                                                # CHANGED
    certificate: ClientCertificate
    method: ClientAuthMethod = ClientAuthMethod.TLS_CLIENT_AUTH      # RENAMED from `auth_method`; or SELF_SIGNED_TLS_CLIENT_AUTH

class BearerTokenPolicy(Enum):                                       # NEW
    REJECT = "reject"   # a token_type other than DPoP raises TokenResponseBindingError (token_not_dpop_bound)
    ACCEPT = "accept"   # the response is returned; its dpop_bound says what was issued

@dataclass(frozen=True, kw_only=True)
class ClientBinding:                                                 # NEW
    dpop_key: DPoPKey | None = None
    certificate: ClientCertificate | None = None                     # at least one of the two

class ClientAuthMethod: ...  # unchanged: six members (core/client_auth_method.py:12). Not a contract type
```

The rulings these follow were checked against the specification text on 2026-12-24 at the
owner's instruction.

| Rule | Text | In the signatures |
|---|---|---|
| The two are independent, and neither is derived from the other | RFC 8705 section 4: the two "can be used independently of each other". FAPI 2.0 Security Profile section 5.3.3.1 lists sender constraining (item 1) and client authentication (item 2) separately | Two fields. No function reads one to fill the other. The precedence rule and the `client_auth_method` field go: each value names its own method |
| Binding is DPoP, mTLS, or both | No rule forbids both. FAPI 2.0 section 5.3.3.1 item 1 says "one or both" | `ClientBinding` has a field for each. A `ClientBinding` with neither raises a configuration error |
| mTLS at the token endpoint binds the token whether or not the client asked | RFC 8705 section 3 | `binding.certificate` says the client depends on it. With `MtlsClientAuth` and no `binding`, the certificate is on the connection anyway and whether the token is bound is the server's choice |
| A `Bearer` `token_type` in answer to a DPoP request is discarded when the protection matters, and may be used otherwise | RFC 9449 section 5 | `if_bearer`, a field beside `binding`, which the caller must state. `REJECT`: a token response whose `token_type` is not `DPoP` raises `TokenResponseBindingError`, a failed security check. `ACCEPT`: the response is returned as it is, and its `dpop_bound` is false |
| A client assertion's audience is the authorization server's issuer | Owner, 2026-12-24 (`design.md` section 7) | `audience` on `PrivateKeyJwt` and `ClientSecretJwt`. In a protocol call it must be stated; `None` is a configuration error before any request. In a flow `None` means `ClientConfig.issuer`, and a stated value that differs from it is a configuration error |

- **`client_secret_jwt` is new in 5.0** (owner, 2026-12-24). The assertion has the claims of
  `private_key_jwt` and an HMAC keyed by the client secret. A secret shorter than 32, 48 or
  64 bytes for `HS256`, `HS384` or `HS512` is refused before any request (RFC 7518 section
  3.2). Today the method is not implemented and an HMAC algorithm is refused for an
  assertion. It is not valid under the FAPI 2.0 profile.
- `if_bearer` replaces `require_dpop_token_type` (`core/models.py:948`, `:1047`), which is
  opt-in today and returns `TokenErrorKind.DPOP_TOKEN_TYPE_MISMATCH` instead of raising
  (`core/token_client_logic.py:236`, `:317`).
- **`if_bearer` has no default that works** (`design.md` 4.10). RFC 9449 section 5 leaves this
  one to the application. With `dpop_key` set and `if_bearer` left `None`, the call raises a
  configuration error before any request. A default of `REJECT` would hide a rejection from
  the reader of the calling code; a default of `ACCEPT` would hide a downgrade to a bearer
  token.
- **`if_bearer` is not part of `ClientBinding`** (contract, changed 2026-12-24). UserInfo and
  the pushed request take a binding and receive no `token_type`, so inside the binding the
  choice would be required where it does nothing. As a sibling field it exists only where it
  acts.
- `if_bearer` applies to DPoP only. A token response does not say whether a token is
  certificate-bound, so for a certificate there is nothing to compare, and setting
  `if_bearer` without a `dpop_key` raises a configuration error: an option that does nothing
  is not offered. That is the client's side only; a resource server always checks a
  certificate-bound token (section 4.14).
- **The response says what was issued.** Every token-endpoint result carries
  `dpop_bound: bool`, true when `token_type` is `DPoP`: the three grants of section 4.3, token
  exchange and the device poll. There is no such field for a certificate, for the reason
  above.
- **The raised error keeps what the server sent.** `TokenResponseBindingError` carries
  `rejected_response`, the full token response (repr suppressed), so a token the server
  already issued, such as a rotated refresh token, is not lost, and `dpop_nonce`.
- Under the FAPI 2.0 profile only `REJECT` is valid; `ACCEPT` is reported as a violation.
- `MtlsClientAuth` today holds the three certificate fields itself (`core/models.py:798`). They
  move into `ClientCertificate` so the binding can use the same value.
- The physical constraint of `design.md` 4.3 is one comparison: when `client_auth` is an
  `MtlsClientAuth` and `binding.certificate` is set, the two certificates must be equal, or
  the call raises a configuration error before any request.
- `private_key_jwt` with a certificate-bound token is `client_auth=PrivateKeyJwt(...)`,
  `binding=ClientBinding(certificate=...)`. That is the combination identity-model#1083 asks
  for.
- `TokenBinding` (`none`, `dpop`, `mtls`; `core/token_binding.py:123`) stays as it is. It is
  the resource server's setting for what a presented token must be bound to.

No function builds a client assertion in today's public surface. `build_client_assertion`
exists (`core/client_assertion.py:34`) and is not exported; the capability is the
`PrivateKeyJwt` and `ClientSecretJwt` values. That stays so.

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
# NEW, on every request that can carry a DPoP proof: AuthorizationCodeTokenRequest,
# RefreshTokenRequest, ClientCredentialsTokenRequest, DeviceTokenRequest, TokenExchangeRequest,
# PushedAuthorizationRequest, SignedPushedAuthorizationRequest and UserInfoRequest:
dpop_nonce: str | None = None        # the last nonce this server sent, if the caller has one

# NEW, on the result of each of those calls, readable on success and on failure:
dpop_nonce: str | None = None        # the latest DPoP-Nonce header the server sent in this call
```

An error raised after the server answered carries `dpop_nonce` too
(`TokenResponseBindingError`, `UserInfoValidationError`), so the caller's store stays current
whichever way the call ends (owner, 2026-12-24).

`DPoPKey.nonce_for` and `DPoPKey.remember_nonce` are removed. The one retry on a
`use_dpop_nonce` challenge stays inside the protocol call (`sync/token_client.py:124-146`,
`sync/par.py:68`, `sync/userinfo.py:62`): the nonce it uses arrives in that call's own
response, so no earlier step is involved.

**In `flows`, one nonce is kept per server, in a store the caller creates and passes in.**

```python
ServerRole = Literal["authorization_server", "resource_server"]            # NEW, in flows

class DPoPNonceStore(Protocol):                                            # NEW, in flows
    def get(self, server: str, role: ServerRole) -> str | None: ...
    def set(self, server: str, role: ServerRole, nonce: str) -> None: ...

class AsyncDPoPNonceStore(Protocol): ...                                   # NEW: the same two methods, awaited
class InMemoryDPoPNonceStore: ...                                          # NEW: satisfies DPoPNonceStore
```

- `server` is any URL at the server; the store keys on its origin (scheme, host, port) and on
  the role, which is the key `DPoPKey` uses today (`core/dpop.py:139`, `:530`). An
  authorization server's nonce and each resource server's are kept apart, also on a shared
  origin.
- It is not in the per-login flow state. A nonce outlives a login: the next token request,
  every refresh and every resource call to that server use it.
- It is the same pattern as the validation cache and the DPoP replay cache
  (`core/dpop_verify.py:232`, `:268`, `:285`): state that the caller owns and passes in, with
  an in-memory implementation and a protocol for a shared one. The flow layer itself still
  holds nothing.
- Every flow call that sends a proof takes `dpop_nonces`. It is required when
  `binding.dpop_key` is set: without it the flow could not meet the MUST of section 8.2, so
  the call raises a configuration error instead of quietly sending no nonce.
- A caller making its own DPoP resource requests reads and writes the same store around
  `create_dpop_proof(..., nonce=...)`.

### 3.3 Transport, cache and configuration

```python
class HTTPConfig:               # CHANGED: seven fields; gains allow_http_on_loopback (core/config.py:210)
    allow_http_on_loopback: bool = False    # NEW. The one http switch in the library (design.md 4.11)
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

**TLS** (`design.md` 4.11; the TLS note of `api/common.json`). Every endpoint address is an
absolute https URL. With `HTTPConfig.allow_http_on_loopback` true, an address may be plain
http when its host is `127.0.0.1`, `[::1]` or `localhost`, on any port, a request that
carries a DPoP proof included. For any other address a networked call raises
`https_required` before any request. The default client is built from `HTTPConfig()`, so it
has the switch off; using it takes `HTTPClient(config=HTTPConfig(allow_http_on_loopback=True))`.
No request model and no policy has an http switch: `DiscoveryPolicy.require_https`,
`TokenValidationConfig.require_https` and the `require_https` argument of
`process_jarm_response` are removed.

Nine calls make no request, so they have no HTTP client to read the setting from, and still
judge a URL. Each has a keyword `allow_http_on_loopback: bool = False` that mirrors the
client's setting: `build_authorization_url`, `build_par_authorization_url`,
`build_jar_authorization_url` (4.9 to 4.11), `build_end_session_url` (4.16),
`create_dpop_proof` (4.15), `verify_dpop_proof` and `check_introspection_binding` (4.14), and
`validate_fapi_profile_client` and `validate_fapi_profile_server` (5.5). A flow passes its
HTTP client's setting to the ones it calls. (Counted 2026-12-24 by listing every operation
in `spec/api/` with an input of that name. `design.md` section 7 says no request carries its
own switch; see section 9.2.)

`design.md` 4.1 says a cache "is never a module global that a protocol call reaches for".
Three module globals do that today:

| Global | Where | 5.0 |
|---|---|---|
| The default validation cache | `sync/validation_cache.py:95`, `aio/validation_cache.py:120` | Removed, with `get_default_validation_cache` and `get_default_async_validation_cache`. `cache` becomes a keyword with no default on every call that fetches in order to validate; an explicit `None` means fetch every time and keep nothing |
| The cache counters | `core/cache_metrics.py:119` | Removed. The counters belong to the cache that counted |
| The default HTTP client | `sync/http_client.py:78`, `aio/http_client.py:154` | Kept. It is a connection pool; it remembers no answer |

With `cache=None` the kid-miss cooldown and the one-algorithm-per-key binding cannot hold,
because both are state in the cache (`api/jwks.json`; open question in section 9).

## 4. The `protocol` listing

Every async counterpart is in `protocol.aio` under the same name, as `async def`, with
`AsyncHTTPClient` and `AsyncValidationCache`. They are not repeated.

Request models are frozen dataclasses. Each subsection names its contract file. "Common
kinds" means the four returned kinds `network_error`, `unexpected_status`, `oauth_error` and
`invalid_response` (section 6.2). Every result that can fail also has `error`,
`error_description` and `error_kind`; for `oauth_error`, `error` is the server's error code
and `error_description` its description, and the raw response body is never copied into
either. `algorithms: AlgorithmPolicy | None = None` is the algorithm policy input
(identity-brain#191); `None` is the documented default policy.

### 4.1 Discovery ([`api/discovery.json`](api/discovery.json))

```python
def get_discovery_document(disco_doc_req: DiscoveryDocumentRequest, http_client: HTTPClient | None = None) -> DiscoveryDocumentResponse   # CHANGED: what it raises

@dataclass(frozen=True, kw_only=True)
class DiscoveryPolicy:                                               # CHANGED: five fields, eight today
    require_same_authority: bool = False              # NEW: hardening beyond the specification; on by default today
    additional_endpoint_base_addresses: Sequence[str] | None = None   # only with require_same_authority
    authority: str | None = None                                      # only with require_same_authority
    allow_loopback_endpoints: bool = False            # for an mtls_endpoint_aliases URL
    location: DiscoveryLocation = DiscoveryLocation.OPENID_CONFIGURATION
```

| Change | Why |
|---|---|
| `DiscoveryPolicy` loses `require_https` and `allow_http_on_loopback` | No policy carries an http switch (section 3.3). Today `require_https=False` accepts http anywhere, http on loopback is allowed by default, and loopback means all of 127.0.0.0/8 |
| `DiscoveryPolicy` loses `validate_issuer` | It did nothing a caller could want: the document's issuer must equal the requested issuer |
| `DiscoveryPolicy` loses `validate_endpoints` | It turned off two things at once. The MUST (every advertised endpoint is an absolute https URL) always runs. The same-authority rule is hardening and becomes `require_same_authority`, default off |
| A document whose issuer is not the requested issuer **raises** `DiscoveryIssuerMismatchError` (`issuer_mismatch`), with both values | Owner, 2026-12-24: a failed security check. `DiscoveryDocumentResponse` loses `requested_issuer` and `returned_issuer` |
| A bad issuer raises (`invalid_configuration`), and a plaintext issuer raises `DiscoveryHTTPSRequiredError` (`https_required`), both before any request | A caller mistake is raised |
| **Every failed security check on the document raises** (owner, 2026-12-24): an advertised endpoint that is not https (`https_required`), with `require_same_authority` an endpoint on another authority (`authority_mismatch`, a new kind), an `mtls_endpoint_aliases` URL whose host is an internal address (`internal_endpoint`, a new kind) | OIDC Discovery section 4.3: information that fails validation MUST NOT be used, and a returned result can be read without looking at its error. Today all three are returned. What stays returned is what the server or the network got wrong with no security meaning; an advertised value that is not an absolute URL with a host is `invalid_document` |
| A `location` that is not one of the two named values raises `InvalidArgumentError` | Today any other value silently uses the OpenID location |
| `DiscoveryErrorKind` has six members, nine today | `invalid_configuration`, `issuer_mismatch` and `https_required` are only raised. Left: `unexpected_status`, `network_error`, `invalid_json`, `missing_fields`, `invalid_document`, `unexpected_error` |
| A successful `DiscoveryDocumentResponse` gives the specification's default for an omitted member where one is named, never `None` | For example `response_modes_supported` `["query", "fragment"]`, `require_pushed_authorization_requests` `False`. The list is in the contract file |

Types, unchanged: `DiscoveryDocumentRequest` (`issuer`, `policy`), `DiscoveryLocation`.

### 4.2 JWKS ([`api/jwks.json`](api/jwks.json))

```python
def get_jwks(jwks_request: JwksRequest, http_client: HTTPClient | None = None) -> JwksResponse   # CHANGED: what it raises
def jwk_from_dict(jwk: dict) -> JsonWebKey            # RENAMED from jwks_from_dict: it parses one key (core/parsers.py:241)
def select_signing_key(keys: Sequence[JsonWebKey], kid: str | None, alg: str) -> SelectedKey   # NEW

@dataclass(frozen=True)
class SelectedKey:                                    # NEW
    key: JsonWebKey
    algorithm: str                                    # the one algorithm to verify with
```

- `JwksRequest` CHANGED: `address` only. It loses `policy`; the address is https, with the one
  exception of section 3.3.
- `get_jwks` raises for a caller mistake: an empty or non-URL address (`invalid_configuration`)
  and a plaintext one (`https_required`). Today both are returned. `JwksErrorKind` CHANGED:
  five members, six today (`invalid_configuration` is only raised).
- A fetched set in which any key carries private key material or is symmetric is refused
  whole as `invalid_document`.
- `select_signing_key` is in the contract and not in today's `__all__`. It requires `alg`
  (today a missing header `alg` falls back to `RS256`, `core/parsers.py:435`, `:462`), reads
  `key_ops`, and raises `alg_none`, `key_not_found`, `ambiguous_key`, `key_selection` or
  `key_alg_mismatch`.
- `jwk_from_dict` raises `InvalidArgumentError`.

Types, unchanged: `JwksResponse`, `JsonWebKey`, `JsonWebKeyParameterNames`.
`JsonWebAlgorithmsKeyTypes` is removed: it lists `EC`, `RSA` and `oct` and not `OKP`, and no
library code reads it.

### 4.3 Token endpoint grants ([`api/token-endpoint.json`](api/token-endpoint.json))

```python
def request_client_credentials_token(request: ClientCredentialsTokenRequest, http_client: HTTPClient | None = None, *, algorithms: AlgorithmPolicy | None = None) -> ClientCredentialsTokenResponse   # CHANGED †
def request_authorization_code_token(request: AuthorizationCodeTokenRequest, http_client: HTTPClient | None = None, *, algorithms: AlgorithmPolicy | None = None) -> AuthorizationCodeTokenResponse   # CHANGED †
def refresh_token(request: RefreshTokenRequest, http_client: HTTPClient | None = None, *, algorithms: AlgorithmPolicy | None = None) -> RefreshTokenResponse   # CHANGED †
```

| Type | 5.0 fields |
|---|---|
| `AuthorizationCodeTokenRequest` CHANGED | `address`, `client_id`, `code`, `redirect_uri`, `code_verifier`, `client_auth`, `binding`, `if_bearer`, `dpop_nonce`. `require_dpop_token_type` goes; it is `if_bearer`. **`scope` goes**: RFC 6749 section 4.1.3 defines no scope parameter for this request |
| `RefreshTokenRequest` CHANGED | `address`, `client_id`, `refresh_token`, `scope`, `client_auth`, `binding`, `if_bearer`, `dpop_nonce`. `require_dpop_token_type` goes the same way |
| `ClientCredentialsTokenRequest` CHANGED | `address`, `client_id`, `scope`, `client_auth` (required: the grant is for confidential clients), `binding`, `if_bearer`, `dpop_nonce`. It has no DPoP key today (`core/models.py:852`); DPoP on every grant is in 5.0 (owner, 2026-12-24) |
| `ClientCredentialsTokenResponse`, `AuthorizationCodeTokenResponse`, `RefreshTokenResponse` CHANGED | One shape, three classes: `is_successful`, `error`, `error_description`, `error_kind`, `token` (guarded), `scope` (guarded), `dpop_bound` (guarded), `dpop_nonce`, `rejected_token`. `scope` is what the server sent and stays `None` when it sent none (owner, 2026-12-24). `rejected_token` is set with `invalid_response` only: the object the server sent, so a token in it is not lost |
| `TokenErrorKind` CHANGED | The four common kinds. `invalid_response` is today's `invalid_token_response`, renamed. It loses `dpop_token_type_mismatch`, which is raised. Today it has two members (`core/models.py:963`) and a network or OAuth error has no kind |

Raised, all before any request except the last: `InvalidArgumentError` (an empty required
field, an address with a fragment, a `scope` that does not follow the syntax of RFC 6749
section 3.3, a DPoP key without `if_bearer` or `if_bearer` without a DPoP key, an assertion
without `audience`, a short `client_secret_jwt` secret, an algorithm the policy does not
allow), `https_required`,
`pkce_required` (a public client with no `code_verifier`), `missing_credential` (client
credentials with no `client_auth`), and `TokenResponseBindingError` (`token_not_dpop_bound`,
after the server answered).

An authorization code and a refresh token are single use, so a failed attempt is not sent
again. Client credentials is retried as the HTTP client's configuration says, with a new
client assertion and a new DPoP proof on every attempt.

Decided and not checked in 5.0 (owner, 2026-12-24): a member that appears twice in a JSON
response body, and the media type of the response.

### 4.4 Token exchange ([`api/token-exchange.json`](api/token-exchange.json))

```python
def exchange_token(request: TokenExchangeRequest, http_client: HTTPClient | None = None, *, algorithms: AlgorithmPolicy | None = None) -> TokenExchangeResponse   # CHANGED †
```

`TokenExchangeRequest` CHANGED: `address`, `client_id`, `subject_token`, `subject_token_type`,
`actor_token`, `actor_token_type`, `resource`, `audience`, `scope`, `requested_token_type`,
`client_auth`, `binding`, `if_bearer`, `dpop_nonce`. `TokenExchangeResponse` CHANGED: gains
`error_description`, `dpop_bound` and `dpop_nonce`; `error_kind` is a `TokenErrorKind` with the
common kinds. An empty `subject_token` or a mismatched actor pair raises
`InvalidArgumentError` before any request; today it is a plain `ValueError` that the call
catches and returns. A `token_type` of `N_A` is not a bearer downgrade.

### 4.5 Device authorization ([`api/device-authorization.json`](api/device-authorization.json))

```python
def request_device_authorization(request: DeviceAuthorizationRequest, http_client: HTTPClient | None = None, *, algorithms: AlgorithmPolicy | None = None) -> DeviceAuthorizationResponse   # CHANGED †
def poll_device_token(request: DeviceTokenRequest, http_client: HTTPClient | None = None, *, algorithms: AlgorithmPolicy | None = None) -> DeviceTokenResponse   # CHANGED †
```

`poll_device_token` makes one attempt and never sleeps (`sync/device_auth.py:77`); that stays.

- `DeviceAuthorizationRequest` CHANGED: `address`, `client_id`, `scope`, `client_auth`. No
  binding: nothing is issued at this endpoint. **`scope` has no default**; `None` sends no
  scope parameter (RFC 8628 section 3.1 names none). Today it defaults to `openid`.
- `DeviceTokenRequest` CHANGED: `address`, `client_id`, `device_code`, `client_auth`,
  `binding`, `if_bearer`, `dpop_nonce`. The poll is a token-endpoint grant, so it takes the
  binding (owner, 2026-12-24).
- `DeviceAuthorizationResponse` CHANGED: gains `error_description` and
  `error_kind: DeviceErrorKind | None`.
- `DeviceTokenResponse` CHANGED: `is_successful`, `error`, `error_description`, `error_kind`,
  `token` (guarded), `scope` (guarded), `dpop_bound` (guarded), `dpop_nonce`. **`error_code`
  is removed** (owner, 2026-12-24; the first draft of this listing said it stays), and so is
  `interval`: the interval belongs to the device authorization response, and `slow_down`
  means add 5 seconds to the one the caller already has (RFC 8628 sections 3.2 and 3.5).
- `DeviceErrorKind` NEW: the four common kinds and the four polling answers of RFC 8628
  section 3.5, `authorization_pending`, `slow_down`, `access_denied` and `expired_token`,
  which are kinds of their own because a caller branches on them.
- A 2xx poll answer without a non-empty `access_token` and `token_type` is
  `invalid_response`; today any JSON object is a success.

### 4.6 Introspection ([`api/introspection.json`](api/introspection.json))

```python
def introspect_token(request: TokenIntrospectionRequest, http_client: HTTPClient | None = None, *, cache: ValidationCache | None, algorithms: AlgorithmPolicy | None = None) -> TokenIntrospectionResponse   # CHANGED †: `cache` has no default
```

- `TokenIntrospectionRequest` CHANGED: `address`, `token`, `client_id`, `token_type_hint`,
  `client_auth`, `signed_response`. One `client_auth` replaces the five fields; there is **no
  `binding`** (nothing is issued here, so it would be an option that does nothing).
- `SignedIntrospectionOptions` CHANGED †: `issuer`, `jwks`, `discovery_policy`,
  `leeway_seconds` (today `leeway`). It loses `algorithms`; the allowed algorithms come from
  the `algorithms` input.
- **`active: false` is a successful result**: `is_successful` true, `error_kind` `None`,
  `claims["active"]` false (RFC 7662 section 2.3). A plain 2xx answer without a boolean
  `active` is `invalid_response`; today it is accepted.
- **A signed response that fails verification raises** `SignedIntrospectionError` (NEW) with
  `kind: SignedIntrospectionErrorKind` (NEW): `malformed`, `invalid_type`,
  `unsupported_algorithm`, `signature`, `claim_validation`, which are the five values of
  today's `IntrospectionErrorKind`; `encrypted_response_unsupported` for a compact JWE, which
  is not decrypted in 5.0 (owner, 2026-12-24) and is refused as `malformed` today; and
  `discovery_unavailable`, `discovery_invalid`, `jwks_unavailable`, `jwks_invalid` for a
  fetch that failed. Today each of the first five is
  returned (`core/introspection_jwt.py:216`).
- `IntrospectionErrorKind` CHANGED: the four common kinds only.
- `TokenIntrospectionResponse` CHANGED: gains `error_description` and `status_code`; `claims`
  and `jwt_claims` are guarded.

### 4.7 Revocation ([`api/revocation.json`](api/revocation.json))

```python
def revoke_token(request: TokenRevocationRequest, http_client: HTTPClient | None = None) -> TokenRevocationResponse   # CHANGED: what it raises
```

`TokenRevocationRequest` CHANGED: `address`, `token`, `client_id`, `token_type_hint`,
`client_auth`; no `binding`. `TokenRevocationResponse` CHANGED: gains `error_description`,
`status_code` and `error_kind: RevocationErrorKind | None` (NEW enum: `network_error`,
`unexpected_status`, `oauth_error`; no `invalid_response`, because the body of a 2xx answer
is not read). A blank client secret is a configuration error; today the request goes out as
a public client.

### 4.8 UserInfo ([`api/userinfo.json`](api/userinfo.json))

```python
def get_userinfo(request: UserInfoRequest, http_client: HTTPClient | None = None, *, issuer: str | None = None, client_id: str | None = None, cache: ValidationCache | None = <not passed>, algorithms: AlgorithmPolicy | None = None) -> UserInfoResponse   # CHANGED †
```

- `UserInfoRequest` CHANGED: `address`, `token`, `expected_sub`, `binding`, `dpop_nonce`.
  **`expected_sub` is required**: OIDC Core section 5.3.2 says the two MUST match and the
  response MUST NOT be used otherwise, so there is no way to call this without the
  comparison. It has no client authentication, so no `client_auth`.
- **A signed response is verified** (owner, 2026-12-24; OIDC Core section 5.3.2): its
  signature against the provider's keys under the algorithm policy, `iss` against `issuer`
  when present, `aud` against `client_id` when present, then `sub`. Its verified claims are
  the result's `claims`. Today every signed response is refused with `unverifiable_sub`.
- `issuer` and `client_id` are given together or not at all, and are needed only when the
  response is signed. `cache` must be passed, a value or an explicit `None`, whenever
  `issuer` is given; leaving it out then raises `InvalidArgumentError`. Pass the cache the ID
  Token was validated with, so that a signed response needs no second key fetch.
- **The `sub` checks raise** `UserInfoValidationError` (NEW) with
  `kind: UserInfoValidationErrorKind` (NEW): `missing_sub`, `sub_mismatch`,
  `signed_response_unverifiable` (today's `unverifiable_sub`, renamed; the error carries the
  JWT), `encrypted_response_unsupported`, `malformed`, `invalid_algorithm`, `invalid_signature`, `invalid_issuer`,
  `invalid_audience`, `discovery_unavailable`, `discovery_invalid`, `jwks_unavailable`,
  `jwks_invalid`. The error carries `dpop_nonce`. Today the first three are returned
  (`core/userinfo_logic.py:106-150`).
- `UserInfoErrorKind` CHANGED: the four common kinds. Its three members of today move to the
  raised enum.
- `UserInfoResponse` CHANGED: `is_successful`, `error`, `error_description`, `error_kind`,
  `status_code`, `www_authenticate`, `dpop_nonce`, `claims` (guarded). It loses `raw` and
  `unverified_jwt`.
- `WwwAuthenticateChallenge` NEW: `scheme`, `realm`, `error`, `error_description`,
  `error_uri`, `scope`, `algs`. For this endpoint the OAuth error code is in that header
  (identity-model#769).
- An encrypted response (a compact JWE) is not supported in 5.0 (owner, 2026-12-24) and
  raises `encrypted_response_unsupported`, with or without `issuer` and `client_id`.
- The request has no `if_bearer`: UserInfo returns no `token_type` (section 3.1).

### 4.9 Pushed authorization requests ([`api/pushed-authorization-request.json`](api/pushed-authorization-request.json))

```python
def push_authorization_request(request: PushedAuthorizationRequest | SignedPushedAuthorizationRequest, http_client: HTTPClient | None = None) -> PushedAuthorizationResponse   # CHANGED: what it raises
def build_par_authorization_url(authorization_endpoint: str, client_id: str, request_uri: str, *, allow_http_on_loopback: bool = False) -> str   # CHANGED; in api/authorization-url.json
```

- `PushedAuthorizationRequest` CHANGED: `address`, `client_id`, `redirect_uri`, `scope`,
  `response_type`, `state`, `nonce`, `code_challenge`, `code_challenge_method` (`"S256"` or
  `None`), `response_mode`, `resource` (a list), `prompt`, `max_age`, `claims`, `acr_values`,
  `login_hint`, `client_auth`, `binding`, `dpop_nonce`. The typed inputs from `response_mode`
  to `login_hint` are new, because the flow's start pushes requests.
- `SignedPushedAuthorizationRequest` CHANGED: `address`, `client_id`, `request`,
  `client_auth`, `binding`, `dpop_nonce`. Neither form has `if_bearer`: the response to a
  pushed request carries no `token_type` (section 3.1).
- `PushedAuthorizationResponse` CHANGED: gains `error_description`, `status_code`,
  `dpop_nonce` and `error_kind: ParErrorKind | None` (NEW enum, the four common kinds).
- A missing `redirect_uri` and a `code_challenge` without its method raise
  `InvalidArgumentError`; today the first is returned as a failed response with no request
  sent. Also raised: `https_required`, `not_absolute_uri`, `uri_has_fragment`,
  `query_response_mode_forbidden`.

### 4.10 Request objects (JAR) ([`api/request-object.json`](api/request-object.json))

```python
def create_request_object(private_key: str | bytes, algorithm: str, client_id: str, audience: str, redirect_uri: str, scope: str = 'openid', response_type: str = 'code', state: str | None = None, nonce: str | None = None, code_challenge: str | None = None, code_challenge_method: Literal['S256'] | None = None, lifetime_seconds: int = 300, kid: str | None = None, *, algorithms: AlgorithmPolicy | None = None, **extra_claims: Any) -> str   # † CHANGED
def build_jar_authorization_url(authorization_endpoint: str, client_id: str, request_object: str, scope: str | None = None, response_type: str | None = None, *, allow_implicit_grant: bool = False, allow_http_redirect_uri: bool = False, allow_http_on_loopback: bool = False) -> str   # CHANGED; in api/authorization-url.json
```

- `create_request_object`: `lifetime` is renamed `lifetime_seconds`; `code_challenge_method`
  is `S256` or nothing; it raises `InvalidArgumentError` where it raises `ValueError` today,
  and `not_absolute_uri`, `uri_has_fragment`, `query_response_mode_forbidden`,
  `forbidden_claim` (`request` or `request_uri` in `extra_claims`) and `weak_signing_key`. A
  `sub` in `extra_claims` equal to `client_id` is refused.
- `build_jar_authorization_url` applies the rules of `build_authorization_url` to the request
  object's claims, requires `scope` and `response_type` in the query for an OpenID Connect
  request, and refuses a query value that differs from the object's
  (`request_object_mismatch`). It also raises `encrypted`, `not_a_jwt` and
  `client_id_mismatch`. Encrypted request objects are not supported in 5.0 (owner,
  2026-12-24): `create_request_object` signs and does not encrypt, and an encrypted one
  passed to the builder is refused as `encrypted`, never as `not_a_jwt`.
- `RequestObjectKey` CHANGED †: `private_key`, `algorithm`, `kid`, `lifetime_seconds` (today
  `lifetime`). `RequestObjectError` and `RequestObjectErrorKind` unchanged.

### 4.11 Authorization URL and PKCE ([`api/authorization-url.json`](api/authorization-url.json), [`api/pkce.json`](api/pkce.json))

```python
def build_authorization_url(authorization_endpoint: str, client_id: str, redirect_uri: str, *, scope: str | None, response_type: str = 'code', state: str | None = None, nonce: str | None = None, code_challenge: str | None = None, code_challenge_method: Literal['S256'] | None = None, resource: Sequence[str] = (), allow_implicit_grant: bool = False, allow_http_redirect_uri: bool = False, allow_http_on_loopback: bool = False, **extra_params: str) -> str   # CHANGED
def generate_code_verifier(length: int = 128) -> str                  # CHANGED: error type
def generate_code_challenge(verifier: str) -> str                     # CHANGED: no `method`
def generate_pkce_pair(verifier_length: int = 128) -> PkcePair        # CHANGED: no `method`; returns PkcePair

class PkcePair(NamedTuple):                                           # NEW
    code_verifier: str
    code_challenge: str
    code_challenge_method: Literal["S256"]
```

| Change | Why |
|---|---|
| **PKCE `plain` is refused in both layers.** `generate_code_challenge` and `generate_pkce_pair` lose `method`; `code_challenge_method` is `S256` or absent in the URL builder, the pushed request and the request object | Owner, 2026-12-24: RFC 7636 section 4.2, a client capable of `S256` MUST use it. Today `plain` is accepted (`core/authorize_url.py:101-108`) |
| `scope` has no default on `build_authorization_url`; `None` sends no scope parameter | Today it defaults to `openid`, which silently makes every request an OpenID Connect request (identity-model#1325) |
| `nonce` is required when `scope` contains `openid` and `response_type` includes `id_token` | OIDC Core sections 3.2.2.1 and 3.3.2.1 |
| An empty `state` or `nonce`, when given, raises `InvalidArgumentError` | A value that is present must be usable (RFC 6749 section 10.12). Today each is sent as an empty parameter (`core/authorize_url.py:135-138`) |
| `allow_http_on_loopback` on all three builders, default `False` | A builder makes no request and has no HTTP client to read the setting from (section 3.3). It is about the endpoint; an http redirect URI is `allow_http_redirect_uri` |
| `resource` is a typed input that takes a list | RFC 8707 section 2 allows several |
| A response type that includes `token` is refused unless `allow_implicit_grant`; an http redirect URI to a host that is not loopback is refused unless `allow_http_redirect_uri` | Kinds `implicit_grant_not_allowed` and `uri_scheme_not_allowed`. Today both are built |
| Endpoints are absolute https URLs with no fragment; a redirect URI is an absolute URI in the sense of RFC 3986 section 4.3, with no fragment | Kinds `not_absolute_uri`, `uri_has_fragment`. Today any non-empty string is an endpoint |
| An endpoint query that names a parameter the call sets is refused, in all three builders | One query-joining rule |
| `generate_code_challenge` refuses a verifier with a character outside the unreserved set | RFC 7636 section 4.1 |

"Error type" means the function raises `InvalidArgumentError`, a `ConfigurationException`, where
it raises `ValueError` today. There are twelve such public functions, over 24 `raise
ValueError` lines in six modules: `core/authorize_url.py` (7), `core/jar.py` (5),
`core/claims_validation.py` (4), `core/mtls.py` (3), `core/pkce.py` (3) and
`core/logout_logic.py` (2). (Counted 2026-12-24 with `grep -n "raise ValueError"` over those
modules. The authorization request gap table counts the fourteen in the first, second and
last of them.)

`build_authorization_url` stays public and keeps optional `state`, `nonce` and
`code_challenge`: it is a pure builder and the protocol layer passes everything in. A caller
who wants the values generated and checked uses the flow.

### 4.12 Parsing the authorization response ([`api/authorization-response.json`](api/authorization-response.json))

```python
def parse_authorize_callback_response(callback_url: str, *, response_mode: Literal["query", "fragment"]) -> AuthorizeCallbackResponse   # CHANGED
def parse_form_post_response(form_body: str | bytes) -> AuthorizeCallbackResponse                                                      # NEW (callback gap 10)
def process_jarm_response(*, callback_url: str | None = None, form_body: str | bytes | None = None, response_mode: Literal["query.jwt", "fragment.jwt"] | None = None, client_id: str, issuer: str, cache: ValidationCache | None, jwks: JwksResponse | None = None, algorithms: AlgorithmPolicy | None = None, leeway: float = 0, http_client: HTTPClient | None = None) -> AuthorizeCallbackResponse   # † CHANGED
```

| Change | Why |
|---|---|
| **`response_mode` has no default** on `parse_authorize_callback_response`; leaving it out raises `InvalidArgumentError` | Owner, 2026-12-24: the request fixes the response mode, so the caller states which part of the URL is read. Today the fragment wins when both are present (`core/authorize_response.py:175`) and no rule supports that |
| The first argument is named `callback_url`, not `redirect_uri` | It is the URL as received, not the registered redirect URI |
| **`process_jarm_response` takes a callback URL or a form body**: exactly one of `callback_url` (with `response_mode`) and `form_body`, in place of `response` and `is_jwt` | Today it searches the fragment and then the query for the JWT (`core/jarm.py:126`), so the callback chooses. With the whole body in hand a second `response` parameter is seen and refused |
| `process_jarm_response` takes `cache`, with no default, and loses `require_https` | It fetches discovery and JWKS on every call today (`sync/jarm.py:69`, `:83`). TLS is section 3.3 |
| A parameter that appears twice raises (`duplicate_parameter`) | Callback gap 5. Today the first value wins (`core/authorize_response.py:181`) |
| A response with no error and none of `code`, `access_token` and `id_token` raises (`code_missing`) | Callback gap 6. Inside the flow that check waits until `state` and `iss` have been compared |
| `AuthorizeCallbackResponse.issuer` and `.state` are readable when `is_successful` is false | Callback gap 2. Today `issuer` is guarded (`core/authorize_response.py:56`) |
| Any URL scheme parses | Today anything but http and https is refused, which refuses the private-use scheme callback of a native application |
| `parse_form_post_response` | Callback gap 10. Today the fastapi package rebuilds a URL from the body to reuse the URL parser |
| `AuthorizeCallbackException` and `JarmValidationException` carry a `kind` | `design.md` 4.4: a typed validation error carrying a kind |

`AuthorizeCallbackResponse` CHANGED: `is_successful`, `error`, `error_description`,
`error_kind` (`authorization_error` or `None`), `state`, `issuer`, `raw`, `values`, and,
guarded, `code`, `access_token`, `identity_token`, `token_type`, `expires_in`, `scope`,
`refresh_token`, `session_state`.

`process_jarm_response` raises, in the contract's order: `invalid_argument`;
`callback_malformed`, `duplicate_parameter`, `jarm_response_missing`; `discovery_unavailable`,
`jwks_unavailable`; `jarm_invalid`, `alg_none`, `invalid_algorithm`; `key_selection`;
`invalid_signature`, `invalid_issuer`, `invalid_audience`, `invalid_expiration`;
`code_missing`. An error claim in a verified response is returned, `authorization_error`.

Parsing is protocol: it needs nothing but the response. It decides nothing. `is_successful`
false means only that the response has an `error` parameter, not that the error is genuine.
The checks that decide are in `flows.complete_authorization` and nowhere else.

Gone from the public surface: `validate_authorize_callback_state`,
`validate_authorize_callback_issuer`, `StateValidationResult`, `is_jarm_response` (removed),
and `extract_jarm_response_jwt` (private).

### 4.13 Token, ID Token and logout token validation ([`api/token-validation.json`](api/token-validation.json), [`api/id-token-validation.json`](api/id-token-validation.json), [`api/logout-token-validation.json`](api/logout-token-validation.json))

```python
def validate_token(jwt: str, token_validation_config: TokenValidationConfig, issuer: str | None = None, http_client: HTTPClient | None = None, *, profile: AccessTokenProfile, cache: ValidationCache | None, presentation: TokenPresentation | None = None, reject_id_token_claims: bool = False) -> dict   # CHANGED
def validate_id_token(id_token: str, token_validation_config: IdTokenValidationConfig, issuer: str | None = None, http_client: HTTPClient | None = None, *, nonce: str | RefreshNonce | None, cache: ValidationCache | None, trusted_audiences: Iterable[str] = (), validate_azp: bool = False, access_token: str | None = None, code: str | None = None, access_token_issued_with_id_token: bool | None = None, code_issued_with_id_token: bool | None = None, max_age: int | None = None) -> dict   # CHANGED
def validate_logout_token(logout_token: str, token_validation_config: LogoutTokenValidationConfig, issuer: str | None = None, http_client: HTTPClient | None = None, *, trusted_audiences: Iterable[str] = (), cache: ValidationCache | None) -> dict   # CHANGED

class AccessTokenProfile(Enum):                                      # NEW
    RFC9068 = "rfc9068"    # typ must be at+jwt; iss, exp, aud, sub, client_id, iat and jti must be present
    GENERIC = "generic"    # a typ that names another kind of JWT is refused; exp, iat, iss and aud must be present
```

**Three configuration types, one per kind of token**, each with only the fields its call
reads (token validation audit, 2026-12-24). Today all three calls take `TokenValidationConfig`
(fifteen fields, `core/models.py:1852`) and the ID Token and Logout Token calls silently
ignore `required_binding`, `dpop` and `token_issuers`.

```python
@dataclass(frozen=True, kw_only=True)
class TokenValidationConfig:                                         # CHANGED †: the access token's; fourteen fields
    perform_disco: bool                    # True: discovery mode. False: key mode. Exactly one
    key: JsonWebKey | None = None          # key mode only
    audience: str                          # CHANGED: required. The resource server's own identifier
    issuer: str | Sequence[str] | None = None   # key mode only, and required there
    algorithms: AlgorithmPolicy | None = None   # †
    subject: str | None = None
    required_claims: Sequence[str] = ()    # NEW: replaces `options`. It can only add
    claims_validator: ClaimsValidator | None = None
    leeway: float = 0                      # CHANGED: default 0, maximum 300
    allowed_issuers: Sequence[str] | None = None
    discovery_policy: DiscoveryPolicy | None = None
    token_issuers: Sequence[str] | None = None  # discovery mode only
    required_binding: TokenBinding         # CHANGED: required, no default. NONE, DPOP or MTLS
    dpop: DPoPVerificationOptions | None = None

@dataclass(frozen=True, kw_only=True)
class IdTokenValidationConfig:                                       # NEW: eleven fields
    perform_disco: bool
    key: JsonWebKey | None = None
    client_id: str                         # required; aud must contain it. Today's `audience`
    issuer: str | None = None              # key mode only. One string: a list is refused
    algorithms: AlgorithmPolicy | None = None   # †
    subject: str | None = None
    required_claims: Sequence[str] = ()
    claims_validator: ClaimsValidator | None = None
    leeway: float = 0
    allowed_issuers: Sequence[str] | None = None
    discovery_policy: DiscoveryPolicy | None = None

class LogoutTokenValidationConfig: ...                               # NEW: the same eleven fields
```

| Change | Why |
|---|---|
| **`profile` is a required argument of `validate_token`, with no default** | Owner, 2026-12-24 (`design.md` 4.10). Under `RFC9068` a `typ` other than `at+jwt`, or none, is refused with `token_type` (RFC 9068 section 4). Today there is no such choice and every token gets what `GENERIC` describes |
| `reject_id_token_claims`, for `GENERIC` only, default off | Opt-in hardening: refuse a token that carries `nonce` or `at_hash`. With `RFC9068` it raises `InvalidArgumentError` |
| `cache` has no default on all three | No process-wide cache (section 3.3) |
| `TokenValidationConfig` loses `options` and `require_https`; `audience` is required; in key mode `issuer` is required; in discovery mode a `key` or `issuer` on the config is a configuration error | RFC 9068 section 4 makes the `aud` check a MUST, and a missing input a MUST depends on is a configuration error. `require_https` is section 3.3. `options` was a dictionary of decode options of which only `require` had an effect |
| **`TokenValidationConfig.required_binding` has no default**; a config without it raises `InvalidArgumentError` before any request | Owner, 2026-12-24 (`design.md` 4.10). Today it defaults to `none`, so a resource server accepts bearer tokens without having said so |
| On `IdTokenValidationConfig` and `LogoutTokenValidationConfig` the key-mode `issuer` is one string, never a list | Owner, 2026-12-24: OIDC Core section 3.1.3.7 item 2, the issuer MUST exactly match `iss`. `allowed_issuers` stays; it pins which single issuer the caller will validate against. The access token's config keeps a list |
| **`leeway` defaults to 0 and is capped at 300 seconds**; a larger value raises `InvalidArgumentError` | Owner, 2026-12-24. Today the default is `None`, which also means 0, and there is no maximum |
| `access_token_issued_with_id_token` and `code_issued_with_id_token` have no usable default: each must be stated when `access_token` or `code` is given, and given without it raises `InvalidArgumentError` | Owner, 2026-12-24. They say whether `at_hash` and `c_hash` are required, which is a property of the flow used; the flow sets them. Today both default to `True` |
| `validate_azp` stays opt-in, default `False` | OIDC Core section 3.1.3.7 items 4 and 5 are a SHOULD and a MAY (`design.md` 4.10) |
| `validate_id_token` refuses a Logout Token and an `at+jwt` access token (`token_type`); `validate_logout_token` refuses an `at+jwt` | Today neither call reads `typ` |
| A validation call that cannot fetch raises `discovery_unavailable`, `jwks_unavailable` (`DiscoveryException`, `JwksException`; a retry may help) or `discovery_invalid`, `jwks_invalid` (`DiscoveryValidationError`, `JwksValidationError`; it will not) | It returns claims, so it has no response to return the failure on. A metadata document that fails a security check raises with the kind discovery raises: `issuer_mismatch`, `https_required`, `authority_mismatch`, `internal_endpoint` (section 4.1) |
| `AzpRequiresClientIdError` is removed | With `client_id` required the failure cannot happen, and no kind is offered that cannot occur |
| A Logout Token's `sub` or `sid`, when present, must be a non-empty string; the back-channel logout member of `events` must be an object | Back-Channel Logout 1.0 sections 2.4 and 2.6. Kinds `invalid_subject`, `invalid_sid`, `invalid_events` |

`validate_id_token` stays protocol although it takes a `nonce`: the nonce is an argument of
the one call. Remembering it is the flow's job. `nonce` keeps having no default.

`TokenValidationErrorKind` CHANGED: it keeps today's thirteen values and gains the names the
three contract files use for failures that share `key_selection` or the catch-all today:
`malformed`, `token_type`, `weak_key`, `key_not_found`, `ambiguous_key`, `key_alg_mismatch`,
`claims_validation`, `missing_claim`, `unsupported_critical_header`, `invalid_azp`,
`invalid_auth_time`, `invalid_sid`, `invalid_events`, the four fetch kinds above,
`https_required`, `authority_mismatch`, `internal_endpoint`, and for a sender-constraint failure inside `validate_token` the two
summary kinds `dpop_binding_failed` and `certificate_binding_failed`, which carry the
`DPoPErrorKind` or `CertificateBindingErrorKind` as detail. How the kinds are grouped into
Python enums and exception classes is not in the contract; the kind strings are.

`RefreshNonce` unchanged.

Claims validators, unchanged apart from the error type on three:

```python
def combine_claims_validators(validators: Iterable[ClaimsValidator], *, require: Literal['all', 'any'] = 'all') -> ClaimsValidator   # CHANGED: error type
def require_claims(*names: str) -> ClaimsValidator                 # CHANGED: error type
def require_claim_value(name: str, value: Any) -> ClaimsValidator
def require_scopes(*scopes: str) -> ClaimsValidator                # CHANGED: error type
```

Claims model, unchanged and not in a contract file: `Claim`, `ClaimsIdentity`,
`ClaimsPrincipal`,
`to_principal(token_claims: dict, authentication_type: str = 'Bearer') -> ClaimsPrincipal`.

### 4.14 Checking a presented token's binding (resource server) ([`api/resource-server-binding.json`](api/resource-server-binding.json))

```python
def verify_dpop_proof(proof: str, request: DPoPProofRequest, options: DPoPVerificationOptions, *, algorithms: AlgorithmPolicy | None = None, allow_http_on_loopback: bool = False, now: float | None = None) -> DPoPProof   # † CHANGED
def check_introspection_binding(response: TokenIntrospectionResponse, access_token: str, presentation: TokenPresentation | None, *, required_binding: TokenBinding, dpop: DPoPVerificationOptions | None = None, allow_http_on_loopback: bool = False, algorithms: AlgorithmPolicy | None = None) -> None   # † CHANGED: `required_binding` has no default
def validate_certificate_binding(claims: dict, cert: str | bytes) -> None       # CHANGED: error type
def compute_certificate_thumbprint(cert: str | bytes) -> str     # CHANGED: error type
def certificate_thumbprint_from_file(path: str) -> str           # CHANGED: error type; not in a contract file
def resolve_mtls_endpoint(disco: DiscoveryDocumentResponse, endpoint: str) -> str | None   # not in a contract file

@dataclass(frozen=True, kw_only=True)
class DPoPVerificationOptions:                                       # CHANGED: three fields, all required
    replay_cache: DPoPReplayCache | AsyncDPoPReplayCache
    max_age: float       # contract: max_age_seconds. How long after its iat a proof is accepted. No default; 60 today
    max_future: float    # NEW. Contract: max_future_seconds. How far ahead its iat may be; 0 means not at all. No default
```

| Change | Why |
|---|---|
| **The proof's time window is two required numbers, `max_age` and `max_future`, with no default** | Owner, 2026-12-24: RFC 9449 section 11.1 requires a limit and fixes no number. Today `max_age` defaults to 60 and one `iat_leeway` (default 30) is used both ways: added to the maximum age and also the future offset (`core/dpop_verify.py:53-55`, `:739-743`, `:780`). The future offset is no longer added to the maximum age |
| `DPoPVerificationOptions` loses `algorithms` and `iat_leeway` | The allowed proof algorithms come from the `algorithms` input (`design.md` 4.5) |
| **`required_binding` has no default on `check_introspection_binding`** | Whether a resource server accepts unbound tokens is left to the application, so the caller states it (`design.md` 4.10). `TokenBinding.NONE` may be stated, and a bound token is still checked under it. Today it defaults to `NONE` (`core/token_binding.py:233`) |
| **A certificate-bound token is always checked**; there is no setting for it | RFC 8705 section 3: the protected resource "MUST verify that the certificate matches the certificate associated with the access token". A token with `cnf` `x5t#S256` and no presented certificate raises |
| `validate_certificate_binding` raises `CertificateBindingError` (`invalid_certificate`) for a certificate that does not parse, and `compute_certificate_thumbprint` raises `InvalidArgumentError` | Today both raise a plain `ValueError` (`core/mtls.py:58`, `:69`) |
| The URL a proof is checked against (`request.url`, `presentation.url`) must be an absolute https URL, or raises `https_required` before the proof is read; `allow_http_on_loopback`, default `False`, on both calls | Section 3.3. These calls take no HTTP client, so they take the boolean. Today any http or https URL is accepted |
| A replay cache that answers something other than recorded, replayed or full raises with the kind `replay_cache_error` | It names what `DPoPReplayCacheError` raises today |

The replay check runs last, after every other check of the call, so a refused token never
records its proof. A proof stays in the replay cache until `iat + max_age`.

Types, unchanged: `DPoPProofRequest` (`method`, `url`, `access_token`, `expected_jkt`,
`expected_nonce`), `DPoPProof`, `DPoPReplayCache`, `AsyncDPoPReplayCache`, `DPoPReplayCheck`,
`InMemoryDPoPReplayCache`, `TokenPresentation`, `TokenBinding`, `AuthorizationScheme`,
`DPoPErrorKind`, `CertificateBindingErrorKind`, `IntrospectedTokenErrorKind`. The replay cache
is state, and it is state the caller creates and passes in, which is what `design.md` 4.1
asks for.

### 4.15 Creating DPoP proofs ([`api/dpop-proof.json`](api/dpop-proof.json))

```python
def generate_dpop_key(algorithm: str = "ES256", *, algorithms: AlgorithmPolicy | None = None) -> DPoPKey   # † CHANGED: a string, not DPoPAlgorithm
def create_dpop_proof(key: DPoPKey, method: str, uri: str, access_token: str | None = None, nonce: str | None = None, *, allow_http_on_loopback: bool = False, algorithms: AlgorithmPolicy | None = None) -> str   # † CHANGED
def build_dpop_headers(proof: str, access_token: str | None = None) -> dict[str, str]
def compute_ath(access_token: str) -> str
def compute_jwk_thumbprint(jwk: dict) -> str                           # not in a contract file
def extract_dpop_nonce(response: httpx.Response) -> str | None         # not in a contract file
```

`create_dpop_proof` refuses a `uri` that is not https with `https_required`, unless
`allow_http_on_loopback` is true and the host is loopback; today a proof is created for any
http URI. It takes no HTTP client, so the input mirrors the client setting of the same name
(section 3.3). It raises `unsupported_algorithm` for a key the policy does not allow.

`DPoPKey` CHANGED: `from_pem`, `from_jwk`, `algorithm`, `private_key_pem`, `public_jwk` and
`jwk_thumbprint` stay; `nonce_for` and `remember_nonce` go (section 3.2). `DPoPAlgorithm` is
removed (`design.md` 4.5). The default of `generate_dpop_key` comes from the policy and does
not change in 5.0.

### 4.16 Logout ([`api/logout.json`](api/logout.json))

```python
def build_end_session_url(end_session_endpoint: str, id_token_hint: str | None = None, client_id: str | None = None, post_logout_redirect_uri: str | None = None, state: str | None = None, logout_hint: str | None = None, ui_locales: str | None = None, *, allow_http_on_loopback: bool = False, **extra_params: str) -> str   # CHANGED: error type and new refusals
```

New refusals, all `InvalidArgumentError` unless named: `state` without
`post_logout_redirect_uri`; `post_logout_redirect_uri` with neither `id_token_hint` nor
`client_id`; an endpoint that is not an absolute https URL or has a fragment; an endpoint
query that already names a parameter the call sets; a `post_logout_redirect_uri` that is not
an absolute URI (`not_absolute_uri`) or has a fragment (`uri_has_fragment`).

`validate_logout_token` is in 4.13. Generating `state` and comparing it on the way back is
the logout flow (section 5.6).

### 4.17 Dynamic client registration ([`api/dynamic-registration.json`](api/dynamic-registration.json))

```python
def register_client(request: ClientRegistrationRequest, http_client: HTTPClient | None = None) -> ClientRegistrationResponse   # CHANGED: what it raises
def read_client(request: ClientReadRequest, http_client: HTTPClient | None = None) -> ClientRegistrationResponse               # CHANGED: what it raises
def update_client(request: ClientUpdateRequest, http_client: HTTPClient | None = None) -> ClientRegistrationResponse           # CHANGED
def delete_client(request: ClientDeleteRequest, http_client: HTTPClient | None = None) -> ClientDeleteResponse                 # CHANGED: what it raises
```

- `ClientUpdateRequest` CHANGED: `address`, `registration_access_token`, `client_id`,
  `metadata`. It takes the client metadata object whole, as `read_client` returned it (owner,
  2026-12-24), in place of the typed fields plus `extra_metadata`.
- `ClientRegistrationRequest`, `ClientReadRequest` and `ClientDeleteRequest` keep their fields.
  New refusals, raised before any request: an address that is not https (`https_required`),
  an empty `registration_access_token`, `jwks_uri` together with `jwks`, an `extra_metadata`
  name that a typed field has, and an empty `redirect_uris` for a client that uses a
  redirect. Each registered redirect URI must be an absolute URI with no fragment
  (`not_absolute_uri`, `uri_has_fragment`; RFC 6749 section 3.1.2), in `register_client` and
  in `update_client`'s `metadata`. `update_client` also raises `client_id_mismatch`.
- A 2xx answer that carries `client_secret` without `client_secret_expires_at` is
  `invalid_response` (RFC 7591 section 3.2.1).
- `ClientRegistrationResponse` and `ClientDeleteResponse` CHANGED: gain `error_description`,
  `status_code` and `error_kind: RegistrationErrorKind | None` (NEW enum, the four common
  kinds). `client_id_issued_at`, `client_secret_expires_at` and `metadata` become guarded.

### 4.18 FAPI 2.0 validators ([`api/fapi.json`](api/fapi.json))

```python
def validate_fapi_discovery(discovery: DiscoveryDocumentResponse, *, algorithms: AlgorithmPolicy | None = None) -> FAPIValidationResult   # † CHANGED
def validate_fapi_authorization_request(request: PushedAuthorizationRequest | SignedPushedAuthorizationRequest, *, native_app: bool = False, algorithms: AlgorithmPolicy | None = None) -> FAPIValidationResult   # † CHANGED
def validate_fapi_client_config(*, issuer: str, client_auth: ClientAuth | None, binding: ClientBinding | None, if_bearer: BearerTokenPolicy | None = None, algorithms: AlgorithmPolicy | None = None) -> FAPIValidationResult   # † CHANGED
```

They are pure and keep returning every violation at once (`design.md` 4.4). A value that is
not a valid configuration at all (an empty issuer; for `validate_fapi_client_config` a DPoP
key without `if_bearer` beside it, or `if_bearer` without a DPoP key) raises
`InvalidArgumentError` instead. `validate_fapi_authorization_request` never reports
`bearer_token_accepted`: a pushed request has no `if_bearer`.
`validate_fapi_client_config` takes `private_key_jwt`, `mtls` and `dpop_key` today
(`core/fapi.py:649`); it takes the pair in 5.0, and reports a violation when `binding` is
absent (`sender_constraint_missing`, whatever `client_auth` is), when `if_bearer` is not
`REJECT` (`bearer_token_accepted`), and when `client_auth` is a client secret or
`client_secret_jwt` (`client_auth_method_not_allowed`).
Types unchanged: `FAPIValidationResult`, `FAPIViolation`. `FAPIViolationCode` CHANGED: 42
values in the contract. It loses `mtls_with_dpop`, which only the profile raises today and
which the text does not support ("one or both"), and gains `bearer_token_accepted`,
`request_object_key_missing`, `response_mode_not_jarm` and `pushed_request_disabled`.
(Counted 2026-12-24 from the enum in `api/fapi.json`; today's has 39.)
Constants kept: `FAPI2_ALLOWED_AUTH_METHODS`,
`FAPI2_MAX_NONCE_LENGTH`, `FAPI2_MAX_REQUEST_OBJECT_LIFETIME`, `FAPI2_REQUIRED_PKCE_METHOD`,
`FAPI2_REQUIRED_RESPONSE_TYPE`. `FAPI2_ALLOWED_SIGNING_ALGORITHMS` and
`DEFAULT_ALLOWED_ALGORITHMS` become policy values under identity-brain#191 and stop being
exported constants. The profile object is in `flows` (section 5.5).

### 4.19 Reading a resource request and answering with a challenge ([`api/resource-request.json`](api/resource-request.json))

Both calls are NEW in the library (identity-model#1089; owner, 2026-12-24: in 5.0). Today the
fastapi package does this itself (`parse_authorization` and `AuthChallenge` in its
`middleware.py`, `_extract_ws_token` in `websocket.py`). They are pure: neither talks to a
server, validates a token or verifies a proof.

```python
def parse_authorization_header(authorization: Sequence[str], dpop: Sequence[str], *, method: str | None = None, url: str | None = None, client_certificate: str | bytes | None = None, expected_nonce: str | None = None) -> PresentedToken   # NEW
def build_www_authenticate_challenge(*, required_binding: TokenBinding, reason: ChallengeReason, presented_scheme: AuthorizationScheme | None = None, realm: str | None = None, scope: str | None = None, dpop_algorithms: Sequence[str] | None = None, dpop_nonce: str | None = None) -> Challenge   # NEW

@dataclass(frozen=True)
class PresentedToken:                                                # NEW
    token: str                               # repr suppressed
    presentation: TokenPresentation          # what validate_token and check_introspection_binding take

class ChallengeReason(Enum): ...             # NEW: no_credentials, invalid_request, invalid_token, insufficient_scope, invalid_dpop_proof, use_dpop_nonce

@dataclass(frozen=True)
class Challenge:                                                     # NEW
    status: Literal[400, 401, 403]
    www_authenticate: tuple[str, ...]        # one challenge in 5.0
    dpop_nonce: str | None                   # the value for a DPoP-Nonce response header, when one was given
```

- `authorization` and `dpop` are every value of that header as received, one item per header
  line; an empty sequence means the request had none.
- `parse_authorization_header` raises `ResourceRequestError` (NEW) with
  `kind: ResourceRequestErrorKind` (NEW), in the contract's order:
  `multiple_authorization_headers`, `missing_credentials`, `unsupported_scheme`,
  `malformed_credentials` (the credential must be one token68), `multiple_dpop_proofs`,
  `proof_required` (the `DPoP` scheme with no `DPoP` header). Today the first
  `Authorization` header is read and the rest ignored, and anything without whitespace is
  taken as the token.
- `method`, `url`, `client_certificate` and `expected_nonce` are copied to the returned
  presentation unchanged. Which header or connection the certificate comes from, and the
  external URL behind a proxy, are deployment wiring.
- `build_www_authenticate_challenge` raises `InvalidArgumentError` for a `realm` or `scope`
  that holds a double quote, a backslash, or a control or non-ASCII character, for a DPoP
  challenge with no `dpop_algorithms`, and for `use_dpop_nonce` with no `dpop_nonce`.
  `required_binding` and `reason` have no default.
- A challenge never contains an access token, a proof, a claim value or the text of an
  error. Which `reason` to pass for each raised kind is a table in the contract file's notes.
- A token in a WebSocket query parameter is not read by this call; that stays the fastapi
  package's own opt-in (RFC 6750 section 2.3 says the method SHOULD NOT be used).

## 5. The `flows` listing

5.0 ships two flows: the authorization code flow and RP-initiated logout. Everything in 5.1
to 5.6 is NEW. Section 5.7 sketches refresh and device authorization so that their shape is
agreed now; they ship in 5.1.

### 5.1 Client configuration ([`api/authorization-code-flow.json`](api/authorization-code-flow.json))

```python
@dataclass(frozen=True, kw_only=True)
class ClientConfig:                                                        # NEW
    issuer: str
    client_id: str
    redirect_uri: str
    scope: str                              # no default; it must contain "openid" (this flow validates an ID Token)
    client_auth: ClientAuth | None = None
    binding: ClientBinding | None = None
    if_bearer: BearerTokenPolicy | None = None   # required exactly when binding has a dpop_key (section 3.1)
    use_par: bool | None = None             # None: push when the server's metadata requires it
    request_object_key: RequestObjectKey | None = None      # set: send a signed request object (JAR)
    response_mode: str | None = None        # None, "form_post", or a JARM mode: "jwt", "query.jwt", "form_post.jwt"
    require_iss_parameter: bool = False     # hardening beyond RFC 9207; today's `require` (core/state_validation.py:108)
    profile: FAPI2ClientProfile | None = None
    trusted_audiences: tuple[str, ...] = ()
    validate_azp: bool = False
    leeway_seconds: float = 0               # for the ID Token's time claims; more than 300 is a configuration error
    discovery_policy: DiscoveryPolicy | None = None
    algorithms: AlgorithmPolicy | None = None               # † identity-brain#191
```

- `client_auth` and `binding` are the two independent fields. Nothing derives one from the
  other. This replaces `FAPI2ClientProfile.client_auth: PrivateKeyJwt | MtlsClientAuth`
  (`core/fapi.py:1150`) and the rule that no mTLS means DPoP (`core/fapi.py:619`). The binding
  may be a DPoP key, a certificate, or both.
- An assertion's `audience` may be left `None` here: the flow fills it from `issuer`
  (section 3.1).
- PKCE is not an option. Start always sends an `S256` challenge. PAR, JAR, JARM and DPoP are
  fields of this one value, not separate flows. RFC 9207 `iss` is always checked; the one
  setting is the strict opt-in that requires it from a server that does not advertise it.
- The flow reads the server's metadata itself, from `issuer`, through the cache it is given
  (owner, 2026-12-24). The caller does not pass endpoints.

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
  through JSON, and the dictionary is the contract's schema for this type, which is the
  stored format in every language. `repr` hides `state`, `nonce` and `code_verifier`.
- It holds the DPoP key's thumbprint, not the key. A private key does not belong in a
  session cookie; the caller passes the key again in `ClientConfig.binding`, and complete
  refuses a key with another thumbprint.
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
) -> AuthorizationStart                                                    # NEW

@dataclass(frozen=True, kw_only=True)
class AuthorizationStart:                                                  # NEW
    is_successful: bool
    error: str | None = None
    error_kind: FlowErrorKind | None = None
    url: str | None = None                                # guarded
    flow_state: AuthorizationFlowState | None = None      # guarded
    request_uri_expires_at: int | None = None             # guarded; when the request was pushed, the time after which the URL no longer works
```

The steps, in the contract's order:

| Step | What start does | On failure |
|---|---|---|
| 1 | Checks its inputs, and applies the **client half** of `client.profile` to the pair of `client_auth` and `binding` (`validate_fapi_profile_client`, section 5.5). `scope` must contain `openid`. With a DPoP key in the binding `if_bearer` must be stated; without one it must be absent. No request has been made | Raises `InvalidArgumentError`, `https_required` for an issuer that is not https, or `FAPIProfileError` (`profile_violation`) |
| 2 | Reads the server's metadata for `client.issuer`; the document's issuer must equal it. Then applies the **server half** of the profile to the metadata (`validate_fapi_profile_server`). Nothing has been sent to the authorization endpoint | A fetch that fails is **returned**, `metadata_unavailable`. An issuer mismatch raises (`metadata_issuer_mismatch`); a profile violation raises `FAPIProfileError` |
| 3 | Generates `state`, `nonce` and the PKCE verifier (challenge method `S256`) | |
| 4 | Builds the request: a URL, a signed request object, or a pushed request and its `request_uri` URL. A pushed request with a DPoP key reads its nonce from `dpop_nonces` and stores the one the server returns. **Under a FAPI profile the request is always pushed.** With a client certificate the endpoints in `mtls_endpoint_aliases` are used where present | A pushed request that fails is **returned**, `pushed_request_failed` |
| 5 | Returns the URL and the flow state | |

There is no `extra_params` input: the contract has none (the first draft of this listing
had one). `url` and `flow_state` are guarded the way response fields are today
(`core/models.py:47-71`): reading them on a failed result raises `FailedResponseAccessError`.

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
    token: dict | None = None            # guarded; the token response
    dpop_bound: bool | None = None       # guarded; whether the access token's token_type is DPoP
    claims: dict | None = None           # guarded; the validated ID Token claims
    userinfo: dict | None = None         # guarded
```

Exactly one of `callback_url` and `form_body` is given. There is no other way to hand in a
callback and no way to hand in a parsed one.

**The order, which is `design.md` 4.2 and is part of the contract.** The step numbers are the
contract's.

| Step | What complete does | On failure |
|---|---|---|
| 1 | Checks its own inputs: one callback input; `client.issuer`, `client_id` and `redirect_uri` equal the flow state's; a DPoP key whose thumbprint is `flow_state.dpop_jkt`; `dpop_nonces` when there is a DPoP key | Raises `InvalidArgumentError`, or `https_required` |
| 2 | Parses the callback by `flow_state.response_mode`. A JARM response JWT is verified here, its `iss` against `flow_state.issuer`, before anything inside it is read. A plain response to a flow that asked for JARM is rejected. A parameter that appears twice is rejected | Raises: `callback_malformed`, `duplicate_parameter`, `jarm_required`, `jarm_invalid`, `response_mode_mismatch` |
| 3 | Compares `state` with `flow_state.state`, in constant time | Raises: `state_missing`, `state_mismatch` |
| 4 | Checks `iss`. Present: it must equal `flow_state.issuer`. Absent: rejected when `flow_state.iss_parameter_supported`, or when `client.require_iss_parameter` | Raises: `issuer_mismatch`, `issuer_missing` |
| 5 | **Only now** reads `error`. Then requires a `code` | An error response is **returned**, `error_kind` `authorization_error`. Neither a code nor an error raises `code_missing` |
| 6 | Exchanges the code with the PKCE verifier, `client_auth`, the binding and the authorization server's DPoP nonce; stores the nonce the server returns. With a DPoP key, a `token_type` other than `DPoP` is rejected or accepted as `client.if_bearer` says | A refusal is **returned**, `token_request_failed`. A rejected `Bearer` answer raises `TokenResponseBindingError` (`token_not_dpop_bound`) |
| 7 | Validates the ID Token with `validate_id_token`: issuer, audience, the stored `nonce` and `max_age`. `at_hash` is checked when the token carries it and is not required (the flow passes `access_token_issued_with_id_token=False`; OIDC Core section 3.1.3.6). Under a FAPI profile the allowed algorithms are the profile's set | Raises `id_token_missing`, or any kind `validate_id_token` raises, unchanged (`nonce_mismatch`, `invalid_signature`, `jwks_unavailable` and the rest) |
| 8 | With `fetch_userinfo`: calls UserInfo with the binding and the resource server's DPoP nonce, and compares `sub` with the ID Token's. A signed response is verified with the keys the same cache already holds | Raises `userinfo_sub_mismatch`, or any kind `get_userinfo` raises, unchanged |

**Why the checks cannot be skipped.** The steps are one function body. `state` and `iss` have no
parameters of their own: both come from `flow_state`, which is a required argument. The two
public functions that made them separate calls are gone (section 4.12).

**Why failure cannot be truthy.** Steps 1 to 4, 7 and 8 return nothing on failure: they raise.
A caller who forgets to check gets an exception, not a value. Steps 5 and 6 can return a
failed result, for a refusal that has already passed steps 3 and 4; on it, `token`,
`dpop_bound`, `claims` and `userinfo` raise `FailedResponseAccessError` when read. No path
yields a value that reads as success.

**How each callback gap is closed:**

| Gap | Closed by |
|---|---|
| 1. An error callback is believed before `state` and `iss` are checked | Step order: `error` is first read in step 5 |
| 2. The parsed error response hides `iss` | `AuthorizeCallbackResponse.issuer` is not guarded (section 4.12), so step 4 can read it on an error response |
| 3. The checks are separate calls that return results | One function. Both checks raise. `StateValidationResult` and the two validators are removed |
| 4. Nothing remembers which server the request went to, or whether it sends `iss` | `AuthorizationFlowState.issuer` and `.iss_parameter_supported`, written by start. Complete takes neither as an argument, so there is no lenient default to forget |
| 5. Duplicated response parameters are accepted | Both parsers refuse a parameter that appears twice (section 4.12), so step 2 raises |
| 6. A callback with neither a code nor an error counts as a success | Step 5 raises `code_missing` |
| 7. The middleware makes the callback's security decisions | Start generates the values, complete orders the checks. The fastapi package calls the two functions (section 8) |
| 8. Asking for JARM does not make JARM required at the callback | Step 2 parses by `flow_state.response_mode`, which start wrote. When the flow asked for JARM, a plain response is not parsed as one: complete raises `jarm_required`. Nothing in the callback chooses the mode |
| 10. No library entry point takes a form-post body | `form_body` on complete, `parse_form_post_response` in protocol. The same holds the other way: a URL callback to a flow that asked for `form_post` raises `response_mode_mismatch` |

The owner put gaps 8 and 10 in 5.0 on 2026-12-24. The gap table had left gap 8's release to a
person, and identity-model#1084 had sorted it later; that issue's scope shrinks to whatever
the profile adds on top. Gaps 9 and 11 are 5.1 and are not closed here.

### 5.5 The FAPI 2.0 profile ([`api/fapi-profile.json`](api/fapi-profile.json))

```python
@dataclass(frozen=True, kw_only=True)
class FAPI2ClientProfile:                                                  # CHANGED, moved to flows
    native_app: bool = False          # allow an http redirect URI to 127.0.0.1, [::1] or localhost
    message_signing: bool = False     # also require a signed request object and a JARM response

def validate_fapi_profile_client(profile: FAPI2ClientProfile, client: ClientConfig, *, allow_http_on_loopback: bool = False) -> None   # NEW
def validate_fapi_profile_server(profile: FAPI2ClientProfile, client: ClientConfig, metadata: DiscoveryDocumentResponse, *, allow_http_on_loopback: bool = False) -> None   # NEW

class FAPIProfileError(ConfigurationException): ...                        # moved to flows; `violations`, `codes` unchanged
```

**The profile check is two operations**, because half of it needs no network and half needs
the metadata. Both make no request, return nothing when the profile is met, and raise
`FAPIProfileError` once with every violation (`profile_violation`). Each takes
`allow_http_on_loopback`, which the flow fills from its HTTP client's configuration (section
3.3); a caller's http issuer raises `https_required`.

- `validate_fapi_profile_client` is what start applies in its step 1. It checks client
  authentication from `client_auth` alone (absent, a client secret and `client_secret_jwt`
  are violations), token binding from `binding` alone (absent is `sender_constraint_missing`,
  whatever `client_auth` is), `client.if_bearer`, read from beside the binding (other than
  `REJECT` is `bearer_token_accepted`), the
  client's own values, `use_par=False` (`pushed_request_disabled`), and with
  `message_signing` a request object key and a JARM response mode.
- `validate_fapi_profile_server` is what start applies in its step 2. It reports everything
  `validate_fapi_discovery` reports, requires the pushed authorization request endpoint, and
  checks that the server supports this client's authentication, read from `client_auth`
  alone, and this client's binding, read from `binding` alone.

Today the profile is a client: it takes the discovery document and `client_auth`, derives the
binding, and has six request-building and checking methods
(`core/fapi.py:1301`, `:1320`, `:1400`, `:1422`, `:1431`, `:1471`). In 5.0 it is a value of two
booleans on `ClientConfig.profile`. It validates the pair and never fills it in. All four
pairings of FAPI 2.0 section 5.3.3.1 items 1 and 2 are valid, and a binding may be both a
DPoP key and a certificate; today's profile refuses mTLS with a DPoP key and
`private_key_jwt` with a certificate-bound token (`core/fapi.py:1087-1091`). A client with
mTLS authentication and no `binding` is a violation, not a certificate-bound client by
implication. The profile builds nothing and derives nothing; the flow builds the requests
for every client. Its methods are removed, including `validate_callback_issuer`, which
returns early on an error response today (callback gap 1, third place).

A met profile fixes three things for the flow, with no option: the request is always pushed;
the allowed signing algorithms are the profile's set, narrowed by `client.algorithms` and
never widened, for every JWT the flow creates or verifies; and with a client certificate, in
either field, each request goes to its mTLS endpoint alias where there is one.

### 5.6 RP-initiated logout ([`api/logout-flow.json`](api/logout-flow.json))

In 5.0, by the owner's conformance rule of 2026-12-24: three of the OpenID Foundation tests
the repository runs exercise it (`oidcc-client-test-rp-init-logout` and its `-other-state`
and `-no-state` variants). `design.md` section 7 still has the row that placed this flow in
5.1; the contract file overrides it (section 11).

```python
@dataclass(frozen=True, kw_only=True)
class LogoutFlowState:                                                     # NEW
    issuer: str                       # the server the logout request went to
    post_logout_redirect_uri: str
    state: str                        # generated by start_logout; repr hidden

    def to_dict(self) -> dict[str, str]: ...
    @classmethod
    def from_dict(cls, data: Mapping[str, object]) -> LogoutFlowState: ...

def start_logout(
    client: ClientConfig,
    post_logout_redirect_uri: str,
    *,
    cache: ValidationCache | None,
    id_token_hint: str | None = None,
    logout_hint: str | None = None,
    ui_locales: str | None = None,
    extra_params: Mapping[str, str] | None = None,
    http_client: HTTPClient | None = None,
) -> LogoutStart                                                           # NEW

@dataclass(frozen=True, kw_only=True)
class LogoutStart:                                                         # NEW
    is_successful: bool
    error: str | None = None
    error_kind: LogoutFlowErrorKind | None = None         # metadata_unavailable, end_session_unsupported
    url: str | None = None                                # guarded
    logout_state: LogoutFlowState | None = None           # guarded

def complete_logout(logout_state: LogoutFlowState, callback_url: str) -> None   # NEW; no network
```

- `start_logout` checks its inputs as `build_end_session_url` does, reads the metadata for
  `client.issuer` (an issuer mismatch raises; a server with no usable `end_session_endpoint`
  is returned as `end_session_unsupported`), generates `state`, and builds the URL. An issuer
  or end-session endpoint that is not https raises `https_required`; it takes no http switch
  of its own and reads the HTTP client's. It always
  sends `client_id`, and `id_token_hint` when the caller has one.
- `complete_logout` has one failure channel: everything raises. It checks the logout state
  (`InvalidArgumentError`); requires `callback_url` to parse (`callback_malformed`) and to be
  the stored `post_logout_redirect_uri` on scheme, host, port and path, the query apart
  (`InvalidArgumentError`: the caller handed over the wrong URL); refuses a parameter that
  appears twice (`duplicate_parameter`); and compares `state` in constant time
  (`state_missing`, `state_mismatch`). `LogoutStateValidationException` gains `kind`.
- The caller stores the logout state and deletes it on first use, as for the authorization
  flow state.

`validate_post_logout_state` is listed in section 7 as moving to `flows` unchanged
(`core/logout_logic.py:260`). The contract does not describe it, and with the flow in 5.0
whether it stays public is an open question (section 9).

### 5.7 Flows that follow in 5.1

Shapes only. Each is a value plus calls, like 5.2 to 5.4.

```python
# Refresh. The state carries what the next refresh must compare against.
class TokenState:   # issuer, client_id, refresh_token, nonce, sub, dpop_jkt; to_dict / from_dict
def refresh(client: ClientConfig, token_state: TokenState, *, cache: ValidationCache | None, http_client: HTTPClient | None = None, dpop_nonces: DPoPNonceStore | None = None, scope: str | None = None) -> RefreshResult

# Device authorization. One poll per call; the caller owns the waiting.
class DeviceFlowState:   # issuer, client_id, device_code, interval, expires_at, dpop_jkt
def start_device_authorization(client: ClientConfig, *, cache: ValidationCache | None, http_client: HTTPClient | None = None) -> DeviceStart
def poll_device_authorization(client: ClientConfig, flow_state: DeviceFlowState, *, cache: ValidationCache | None, http_client: HTTPClient | None = None, dpop_nonces: DPoPNonceStore | None = None) -> DeviceResult
```

**The device flow's state changes on every poll.** RFC 8628 section 3.5 says a `slow_down`
answer increases the interval by 5 seconds "for this and all subsequent requests". So
`DeviceResult` carries the `DeviceFlowState` to store for the next poll, and the caller
replaces the stored one each time. The refresh state changes on every refresh for the same
kind of reason: the refresh token may be rotated.

**Client credentials has no flow in this listing, and none in the contract.** The grant takes
a DPoP key in 5.0 (section 4.3), so RFC 9449 section 8.2 applies to it like any token request.
In 5.0 the caller of the protocol call carries `dpop_nonce` in and out itself. Whether a
flows call that takes `dpop_nonces` is wanted for it is an open question (section 9).

A constraint the 5.1 list has to respect: 5.1 is additive, and 5.0 is the only break. So
anything a 5.1 flow would replace is either gone in 5.0 or stays for good. Nothing in this
section removes a 5.0 name.

## 6. Errors

### 6.1 The rule, per layer

| What happened | `protocol` | `flows` |
|---|---|---|
| The caller passed something wrong | Raises a `ConfigurationException` subclass, before any request | The same. A profile that is not met is one |
| The server or the network said no | An endpoint call returns its response, `is_successful` false, with an `error_kind` | Start and complete return their result, `is_successful` false, with a `FlowErrorKind` |
| A 200 that is not a valid response | Returned, `invalid_response` | Returned as the step's flow kind |
| A security check failed | A validation call raises a `ValidationException` subclass. So does an endpoint call that makes a check on the answer: the DPoP `token_type`, a signed introspection response, the UserInfo `sub`, and the metadata document's issuer, its endpoints' scheme and, when asked, their authority | Start, complete and `complete_logout` raise a `ValidationException` subclass |
| A validation call cannot fetch | Raises `DiscoveryException` or `JwksException` (a retry may help), or `DiscoveryValidationError` or `JwksValidationError` (it will not) | Complete raises them unchanged |
| Cancellation | Propagates | Propagates |

A caller can therefore sort every outcome with three tests: `ConfigurationException` is the
caller's mistake, `ValidationException` is a failed check, and `is_successful` false is the
server or the network. A fourth, `NetworkException`, is a validation call that could not
fetch: it returns claims, so it has no response to return the failure on
(`core/token_validation_logic.py:82`, `:154`). The fastapi package already tells the two apart
this way (`login.py:296-316`).

Three things are **not** failures and are easy to mistake for one:

- An introspection answer with `active: false` is a successful result (RFC 7662 section 2.3).
- A `Bearer` answer to a DPoP request under `if_bearer=ACCEPT` is a successful result with
  `dpop_bound` false.
- An error callback that passed the `state` and `iss` checks is a returned
  `authorization_error`, not a raised one.

**What a raised error carries.** An error raised after the server answered carries the
server's latest `dpop_nonce`. `TokenResponseBindingError` also carries `rejected_response`,
the token response that was refused, which on a refresh may hold a rotated refresh token.
`UserInfoValidationError` with `signed_response_unverifiable` carries the JWT.

### 6.2 Error kinds

Kinds are per capability, as they are today, and the contract file of each capability lists
them on the step that raises or returns them.

| Enum | 5.0 |
|---|---|
| `DiscoveryErrorKind` | CHANGED: six members; `invalid_configuration`, `issuer_mismatch` and `https_required` are only raised, as are the new `authority_mismatch` and `internal_endpoint` |
| `JwksErrorKind` | CHANGED: five members; `invalid_configuration` is only raised |
| `TokenErrorKind` | CHANGED: the four common kinds. `invalid_response` is today's `invalid_token_response`. Loses `dpop_token_type_mismatch` |
| `IntrospectionErrorKind`, `UserInfoErrorKind` | CHANGED: the four common kinds only. Their members of today move to the raised enums below |
| `ParErrorKind`, `RegistrationErrorKind` | NEW, the four common kinds |
| `RevocationErrorKind` | NEW: `network_error`, `unexpected_status`, `oauth_error` |
| `DeviceErrorKind` | NEW: the four common kinds and `authorization_pending`, `slow_down`, `access_denied`, `expired_token` |
| `SignedIntrospectionErrorKind`, `UserInfoValidationErrorKind` | NEW, raised (sections 4.6, 4.8) |
| `AuthorizeCallbackErrorKind` | RENAMED from `AuthorizeCallbackValidationResult`, raised. Loses `success` and `error_response`. The contract's names: `state_missing`, `state_mismatch`, `issuer_missing`, `issuer_mismatch` (today `missing_state` and `missing_issuer`), `callback_malformed`, `duplicate_parameter`, `code_missing`, `jarm_required`, `jarm_invalid`, `jarm_response_missing`, `response_mode_mismatch` |
| `FlowErrorKind` | NEW, in `flows`, returned: `metadata_unavailable`, `pushed_request_failed`, `authorization_error`, `token_request_failed` |
| `LogoutFlowErrorKind` | NEW, in `flows`, returned: `metadata_unavailable`, `end_session_unsupported` |
| `FlowValidationErrorKind` | NEW, in `flows`, raised: `id_token_missing`, `userinfo_sub_mismatch`, `metadata_issuer_mismatch` |
| `TokenResponseBindingErrorKind` | NEW, in `protocol`, raised: `token_not_dpop_bound`, which replaces `TokenErrorKind.dpop_token_type_mismatch` and is the name in every contract file |
| `TokenValidationErrorKind` | CHANGED: gains the kinds listed in section 4.13 |
| `ResourceRequestErrorKind` | NEW, in `protocol`, raised: `missing_credentials`, `unsupported_scheme`, `malformed_credentials`, `multiple_authorization_headers`, `multiple_dpop_proofs`, `proof_required` (section 4.19) |

The common kinds are `network_error`, `unexpected_status`, `oauth_error` (the server answered
with an OAuth error; `error` holds its code) and `invalid_response` (a success status whose
body is not what the specification requires). Every failed response has a kind.

`design.md` section 2 gives the measurement of today: only discovery and JWKS have a kind for
every failure. The token, introspection and UserInfo handlers build their failed response
with no kind for a network or HTTP failure (`core/error_handlers.py:184-313` sets
`error_kind` nowhere; every `error_kind=` in that file is in the discovery and JWKS handlers
at `:58-180`), and PAR, revocation, registration and device have no kind field.

### 6.3 Exception classes

All 55 names from `exceptions.py` and the five exception classes defined in `core/` are
accounted for in section 7. In summary:

| | Classes |
|---|---|
| **Stay, in `protocol`** | `PyIdentityModelException` and the three bases `ValidationException`, `ConfigurationException`, `NetworkException`; every `TokenValidationException` subclass; the `DiscoveryValidationError` family; `JwksValidationError`; `DiscoveryException`, `JwksException`; every `ConfigurationException` subclass but one; `FailedResponseAccessError`, `SuccessfulResponseAccessError`; `ClaimsValidationError`, `DPoPValidationError`, `IntrospectedTokenError`, `ConfigError` |
| **Stay, changed** | `AuthorizeCallbackException` and `JarmValidationException`: gain `kind` |
| **Move to `flows`** | `LogoutStateValidationException` (gains `kind`), `FAPIProfileError` |
| **New, in `protocol`** | `TokenResponseBindingError(ValidationException)`, with `kind`, `rejected_response` and `dpop_nonce`; `SignedIntrospectionError(ValidationException)`, with `kind`; `UserInfoValidationError(ValidationException)`, with `kind`, `dpop_nonce` and, for an unverifiable signed response, the JWT; `ResourceRequestError(ValidationException)`, with `kind` |
| **New, in `flows`** | `FlowValidationError(ValidationException)`, with `kind: FlowValidationErrorKind` |
| **Go** | `TokenRequestException`, `UserInfoException`: no library code constructs either (searched `py/src` and `py/packages`, 2026-12-24). `AzpRequiresClientIdError`: its condition cannot occur once `client_id` is required |

## 7. Where every name goes

The table accounts for all 210 names of section 1: the 207 at the top level and the 3 only in
`aio`. The counts below were recounted on 2026-12-24, after the table was revised to the
contract, by a script that reads the table's second column: `removed`, `private`, a cell that
starts `renamed`, a cell that starts `flows.`, a cell that contains `, changed`, and
otherwise unchanged. The script also checked that the table has 210 rows and that every
revised row names a row that exists.

| Disposition | Names |
|---|---|
| `protocol`, unchanged | 98 |
| `protocol`, same name, changed | 91 |
| Renamed, in `protocol` | 2 |
| Moved to `flows` | 4 |
| Made private | 1 |
| Removed | 14 |
| **Total** | **210** |

Before the contract was written the same table had 138 unchanged, 52 changed and 13 removed.
The 39 more changed names are mostly endpoint calls that gain the `algorithms` input or now
raise for a caller mistake, requests that gain `if_bearer`, and results that gain
`error_description`, `status_code`, `dpop_bound` or `dpop_nonce`. The fourteenth removed name is `AzpRequiresClientIdError`.

New names, not in the table because they do not exist today. In `protocol`, 32: `ClientAuth`,
`ClientSecret`, `ClientSecretJwt`, `ClientCertificate`, `ClientBinding`, `BearerTokenPolicy`,
`TokenResponseBindingError`, `TokenResponseBindingErrorKind`, `SignedIntrospectionError`,
`SignedIntrospectionErrorKind`, `UserInfoValidationError`, `UserInfoValidationErrorKind`,
`WwwAuthenticateChallenge`, `AccessTokenProfile`, `IdTokenValidationConfig`,
`LogoutTokenValidationConfig`, `select_signing_key`, `SelectedKey`, `PkcePair`,
`parse_form_post_response`, `ParErrorKind`, `RevocationErrorKind`, `RegistrationErrorKind`,
`DeviceErrorKind`, `parse_authorization_header`,
`build_www_authenticate_challenge`, `PresentedToken`, `Challenge`, `ChallengeReason`,
`ResourceRequestError`, `ResourceRequestErrorKind` and `AlgorithmPolicy` (identity-brain#191). In `flows`, 20: `ClientConfig`,
`AuthorizationFlowState`, `AuthorizationStart`, `AuthorizationResult`, `start_authorization`,
`complete_authorization`, `LogoutFlowState`, `LogoutStart`, `start_logout`, `complete_logout`,
`validate_fapi_profile_client`, `validate_fapi_profile_server`, `ServerRole`,
`DPoPNonceStore`, `AsyncDPoPNonceStore`, `InMemoryDPoPNonceStore`, `FlowErrorKind`,
`LogoutFlowErrorKind`, `FlowValidationError` and `FlowValidationErrorKind`. (Counted by
listing every name marked NEW in sections 3 to 6.)

"`protocol.aio.X`" in the table means the name is only in the async module. Every other
protocol name is in both. In the "Why" column a bare section number is a section of this
document; a section of `design.md` is named as such.

| Today's name | 5.0 | Why |
|---|---|---|
| `AccessTokenTypeError` | `protocol.AccessTokenTypeError` | typed error or its kind (section 6) |
| `AccessTokenTypeErrorKind` | `protocol.AccessTokenTypeErrorKind` | typed error or its kind (section 6) |
| `AmbiguousKeyException` | `protocol.AmbiguousKeyException` | typed error or its kind (section 6) |
| `AsyncDPoPReplayCache` | `protocol.AsyncDPoPReplayCache` | one proof, everything passed in |
| `AsyncHTTPClient` | `protocol.aio.AsyncHTTPClient` | configuration and transport values |
| `AsyncValidationCache` | `protocol.aio.AsyncValidationCache`, changed | gains `counters` |
| `AuthorizationCodeTokenRequest` | `protocol.AuthorizationCodeTokenRequest`, changed | `client_auth` and `binding` replace six fields (3.1); gains `dpop_nonce`; `require_dpop_token_type` becomes `if_bearer`; loses `scope` (4.3) |
| `AuthorizationCodeTokenResponse` | `protocol.AuthorizationCodeTokenResponse`, changed | gains `error_description`, `dpop_bound` and `dpop_nonce`; common error kinds (4.3) |
| `AuthorizationScheme` | `protocol.AuthorizationScheme` | one presented token, everything passed in |
| `AuthorizeCallbackException` | `protocol.AuthorizeCallbackException`, changed | gains `kind` (6.2) |
| `AuthorizeCallbackResponse` | `protocol.AuthorizeCallbackResponse`, changed | `issuer` and `state` readable on an error response (callback gap 2); gains `error_kind` |
| `AuthorizeCallbackValidationResult` | renamed `protocol.AuthorizeCallbackErrorKind` | an error kind, not a result; loses `success` and `error_response`; takes the contract's kind names (6.2) |
| `AzpRequiresClientIdError` | removed | its condition cannot occur once `client_id` is required on `IdTokenValidationConfig` (4.13) |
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
| `ClientCredentialsTokenRequest` | `protocol.ClientCredentialsTokenRequest`, changed | `client_auth` (required) and `binding` replace four fields; gains `if_bearer` and `dpop_nonce`: DPoP on every grant (4.3) |
| `ClientCredentialsTokenResponse` | `protocol.ClientCredentialsTokenResponse`, changed | gains `error_description`, `dpop_bound`, `dpop_nonce` and `rejected_token`; common error kinds (4.3) |
| `ClientDeleteRequest` | `protocol.ClientDeleteRequest` | one endpoint, one call |
| `ClientDeleteResponse` | `protocol.ClientDeleteResponse`, changed | gains `error_kind`, `error_description`, `status_code` (4.17) |
| `ClientReadRequest` | `protocol.ClientReadRequest` | one endpoint, one call |
| `ClientRegistrationRequest` | `protocol.ClientRegistrationRequest` | one endpoint, one call |
| `ClientRegistrationResponse` | `protocol.ClientRegistrationResponse`, changed | gains `error_kind`, `error_description`, `status_code`; three more guarded fields (4.17) |
| `ClientUpdateRequest` | `protocol.ClientUpdateRequest`, changed | takes the metadata object whole in `metadata` (4.17) |
| `ConfigError` | `protocol.ConfigError` | configuration and transport values |
| `ConfigIssue` | `protocol.ConfigIssue` | configuration and transport values |
| `ConfigurationException` | `protocol.ConfigurationException` | typed error or its kind (section 6) |
| `DEFAULT_ALLOWED_ALGORITHMS` | removed | a fixed list; becomes a policy value (`design.md` 4.5, identity-brain#191) |
| `DPoPAlgorithm` | removed | algorithm names are strings checked against the policy (`design.md` 4.5) |
| `DPoPErrorKind` | `protocol.DPoPErrorKind` | one proof, everything passed in |
| `DPoPKey` | `protocol.DPoPKey`, changed | loses `nonce_for` and `remember_nonce`; a key is a key (`design.md` 4.2) |
| `DPoPKeyError` | `protocol.DPoPKeyError` | typed error or its kind (section 6) |
| `DPoPKeyErrorKind` | `protocol.DPoPKeyErrorKind` | typed error or its kind (section 6) |
| `DPoPProof` | `protocol.DPoPProof` | one proof, everything passed in |
| `DPoPProofRequest` | `protocol.DPoPProofRequest` | one proof, everything passed in |
| `DPoPReplayCache` | `protocol.DPoPReplayCache` | one proof, everything passed in |
| `DPoPReplayCacheError` | `protocol.DPoPReplayCacheError` | typed error or its kind (section 6) |
| `DPoPReplayCheck` | `protocol.DPoPReplayCheck` | one proof, everything passed in |
| `DPoPValidationError` | `protocol.DPoPValidationError` | one proof, everything passed in |
| `DPoPVerificationOptions` | `protocol.DPoPVerificationOptions`, changed † | `max_age` and `max_future` required, no default; loses `algorithms` and `iat_leeway` (4.14) |
| `DeviceAuthorizationRequest` | `protocol.DeviceAuthorizationRequest`, changed | `client_auth` replaces four fields; no binding; `scope` has no default (4.5) |
| `DeviceAuthorizationResponse` | `protocol.DeviceAuthorizationResponse`, changed | gains `error_kind` and `error_description` (4.5) |
| `DeviceTokenRequest` | `protocol.DeviceTokenRequest`, changed | `client_auth` and `binding` replace four fields; gains `if_bearer` and `dpop_nonce` (4.5) |
| `DeviceTokenResponse` | `protocol.DeviceTokenResponse`, changed | gains `error_kind`, `error_description`, `dpop_bound`, `dpop_nonce`; loses `error_code` and `interval` (4.5) |
| `DiscoveryDocumentRequest` | `protocol.DiscoveryDocumentRequest` | one endpoint, one call |
| `DiscoveryDocumentResponse` | `protocol.DiscoveryDocumentResponse`, changed | loses `requested_issuer` and `returned_issuer`; specification defaults for omitted members (4.1) |
| `DiscoveryErrorKind` | `protocol.DiscoveryErrorKind`, changed | six members; `invalid_configuration`, `issuer_mismatch` and `https_required` are only raised (4.1) |
| `DiscoveryException` | `protocol.DiscoveryException` | typed error or its kind (section 6) |
| `DiscoveryHTTPSRequiredError` | `protocol.DiscoveryHTTPSRequiredError` | typed error or its kind (section 6) |
| `DiscoveryIssuerMismatchError` | `protocol.DiscoveryIssuerMismatchError` | typed error or its kind (section 6) |
| `DiscoveryLocation` | `protocol.DiscoveryLocation` | one endpoint, one call |
| `DiscoveryMissingFieldsError` | `protocol.DiscoveryMissingFieldsError` | typed error or its kind (section 6) |
| `DiscoveryParseError` | `protocol.DiscoveryParseError` | typed error or its kind (section 6) |
| `DiscoveryPolicy` | `protocol.DiscoveryPolicy`, changed | loses `require_https`, `allow_http_on_loopback`, `validate_issuer`, `validate_endpoints`; gains `require_same_authority` (4.1) |
| `DiscoveryValidationError` | `protocol.DiscoveryValidationError` | typed error or its kind (section 6) |
| `FAPI2ClientProfile` | `flows.FAPI2ClientProfile`, changed | a value of two booleans on `ClientConfig.profile` that validates; builds nothing, derives nothing (5.5) |
| `FAPI2_ALLOWED_AUTH_METHODS` | `protocol.FAPI2_ALLOWED_AUTH_METHODS` | facts of the profile |
| `FAPI2_ALLOWED_SIGNING_ALGORITHMS` | removed | a fixed list; becomes a policy value (`design.md` 4.5, identity-brain#191) |
| `FAPI2_MAX_NONCE_LENGTH` | `protocol.FAPI2_MAX_NONCE_LENGTH` | facts of the profile |
| `FAPI2_MAX_REQUEST_OBJECT_LIFETIME` | `protocol.FAPI2_MAX_REQUEST_OBJECT_LIFETIME` | facts of the profile |
| `FAPI2_REQUIRED_PKCE_METHOD` | `protocol.FAPI2_REQUIRED_PKCE_METHOD` | facts of the profile |
| `FAPI2_REQUIRED_RESPONSE_TYPE` | `protocol.FAPI2_REQUIRED_RESPONSE_TYPE` | facts of the profile |
| `FAPIProfileError` | `flows.FAPIProfileError` | raised by flow start when the profile is not met |
| `FAPIValidationResult` | `protocol.FAPIValidationResult` | pure; keeps returning all violations (`design.md` 4.4) |
| `FAPIViolation` | `protocol.FAPIViolation` | pure; keeps returning all violations (`design.md` 4.4) |
| `FAPIViolationCode` | `protocol.FAPIViolationCode`, changed | loses `mtls_with_dpop`; gains four codes (4.18) |
| `FailedResponseAccessError` | `protocol.FailedResponseAccessError` | typed error or its kind (section 6) |
| `HTTPClient` | `protocol.HTTPClient` | configuration and transport values |
| `HTTPConfig` | `protocol.HTTPConfig`, changed | gains `allow_http_on_loopback`, the one http switch (3.3) |
| `IdTokenMissingClaimError` | `protocol.IdTokenMissingClaimError` | typed error or its kind (section 6) |
| `IdTokenNonceError` | `protocol.IdTokenNonceError` | typed error or its kind (section 6) |
| `IdTokenRequiredClaim` | `protocol.IdTokenRequiredClaim` | typed error or its kind (section 6) |
| `IdTokenValidationException` | `protocol.IdTokenValidationException` | typed error or its kind (section 6) |
| `InMemoryDPoPReplayCache` | `protocol.InMemoryDPoPReplayCache` | one proof, everything passed in |
| `IntrospectedTokenError` | `protocol.IntrospectedTokenError` | one presented token, everything passed in |
| `IntrospectedTokenErrorKind` | `protocol.IntrospectedTokenErrorKind` | one presented token, everything passed in |
| `IntrospectionErrorKind` | `protocol.IntrospectionErrorKind`, changed | the four common kinds; its five members of today move to the raised `SignedIntrospectionErrorKind` (4.6) |
| `InvalidArgumentError` | `protocol.InvalidArgumentError` | typed error or its kind (section 6) |
| `InvalidArgumentKind` | `protocol.InvalidArgumentKind` | typed error or its kind (section 6) |
| `InvalidAudienceException` | `protocol.InvalidAudienceException` | typed error or its kind (section 6) |
| `InvalidIssuerException` | `protocol.InvalidIssuerException` | typed error or its kind (section 6) |
| `JarmValidationException` | `protocol.JarmValidationException`, changed | gains `kind` (4.12) |
| `JsonWebAlgorithmsKeyTypes` | removed | closed list without `OKP`; the library never reads it (`design.md` 4.5) |
| `JsonWebKey` | `protocol.JsonWebKey` | one endpoint, one call |
| `JsonWebKeyParameterNames` | `protocol.JsonWebKeyParameterNames` | one endpoint, one call |
| `JwksErrorKind` | `protocol.JwksErrorKind`, changed | five members; `invalid_configuration` is only raised (4.2) |
| `JwksException` | `protocol.JwksException` | typed error or its kind (section 6) |
| `JwksRequest` | `protocol.JwksRequest`, changed | `address` only; loses `policy` (4.2) |
| `JwksResponse` | `protocol.JwksResponse` | one endpoint, one call |
| `JwksValidationError` | `protocol.JwksValidationError` | typed error or its kind (section 6) |
| `KeyAlgorithmMismatchException` | `protocol.KeyAlgorithmMismatchException` | typed error or its kind (section 6) |
| `KeyNotFoundException` | `protocol.KeyNotFoundException` | typed error or its kind (section 6) |
| `LogoutStateValidationException` | `flows.LogoutStateValidationException`, changed | raised by `complete_logout`; gains `kind` (5.6) |
| `LogoutTokenValidationException` | `protocol.LogoutTokenValidationException` | typed error or its kind (section 6) |
| `MalformedTokenException` | `protocol.MalformedTokenException` | typed error or its kind (section 6) |
| `MtlsClientAuth` | `protocol.MtlsClientAuth`, changed | holds a `ClientCertificate`, shared with `ClientBinding`; `auth_method` renamed `method` (3.1) |
| `NetworkException` | `protocol.NetworkException` | typed error or its kind (section 6) |
| `NumericDateClaim` | `protocol.NumericDateClaim` | typed error or its kind (section 6) |
| `NumericDateClaimError` | `protocol.NumericDateClaimError` | typed error or its kind (section 6) |
| `PrivateKeyJwt` | `protocol.PrivateKeyJwt`, changed † | gains `audience`; `issuer` now means the assertion's iss and sub; `lifetime` renamed `lifetime_seconds` (3.1) |
| `ProtocolParameterError` | `protocol.ProtocolParameterError` | typed error or its kind (section 6) |
| `ProtocolParameterErrorReason` | `protocol.ProtocolParameterErrorReason` | typed error or its kind (section 6) |
| `PushedAuthorizationRequest` | `protocol.PushedAuthorizationRequest`, changed | `client_auth` and `binding` replace six fields; gains `dpop_nonce` and six typed request parameters (4.9) |
| `PushedAuthorizationResponse` | `protocol.PushedAuthorizationResponse`, changed | gains `dpop_nonce`, `error_kind`, `error_description`, `status_code` (4.9) |
| `PyIdentityModelException` | `protocol.PyIdentityModelException` | typed error or its kind (section 6) |
| `RefreshNonce` | `protocol.RefreshNonce` | passed to `validate_id_token` |
| `RefreshTokenRequest` | `protocol.RefreshTokenRequest`, changed | `client_auth` and `binding` replace six fields (3.1); gains `dpop_nonce`; `require_dpop_token_type` becomes `if_bearer` |
| `RefreshTokenResponse` | `protocol.RefreshTokenResponse`, changed | gains `error_description`, `dpop_bound` and `dpop_nonce`; common error kinds (4.3) |
| `RequestObjectError` | `protocol.RequestObjectError` | typed error or its kind (section 6) |
| `RequestObjectErrorKind` | `protocol.RequestObjectErrorKind` | typed error or its kind (section 6) |
| `RequestObjectKey` | `protocol.RequestObjectKey`, changed † | `lifetime` renamed `lifetime_seconds` (4.10) |
| `SignatureVerificationException` | `protocol.SignatureVerificationException` | typed error or its kind (section 6) |
| `SignedIntrospectionOptions` | `protocol.SignedIntrospectionOptions`, changed † | loses `algorithms`; `leeway` renamed `leeway_seconds` (4.6) |
| `SignedPushedAuthorizationRequest` | `protocol.SignedPushedAuthorizationRequest`, changed | `client_auth` and `binding` replace six fields; gains `dpop_nonce` (4.9) |
| `StateValidationResult` | removed | callback checks raise (`design.md` 4.4, callback gap 3) |
| `SuccessfulResponseAccessError` | `protocol.SuccessfulResponseAccessError` | typed error or its kind (section 6) |
| `TokenBinding` | `protocol.TokenBinding` | one presented token, everything passed in |
| `TokenErrorKind` | `protocol.TokenErrorKind`, changed | the four common kinds; `invalid_token_response` renamed `invalid_response`; loses `dpop_token_type_mismatch`, which is raised (4.3) |
| `TokenExchangeRequest` | `protocol.TokenExchangeRequest`, changed | `client_auth` and `binding` replace four fields; gains `if_bearer` and `dpop_nonce` (4.4) |
| `TokenExchangeResponse` | `protocol.TokenExchangeResponse`, changed | gains `error_description`, `dpop_bound`, `dpop_nonce`; common error kinds (4.4) |
| `TokenExpiredException` | `protocol.TokenExpiredException` | typed error or its kind (section 6) |
| `TokenIntrospectionRequest` | `protocol.TokenIntrospectionRequest`, changed | one `client_auth` replaces five fields; no binding (4.6) |
| `TokenIntrospectionResponse` | `protocol.TokenIntrospectionResponse`, changed | gains `error_description` and `status_code`; `active: false` is a success (4.6) |
| `TokenPresentation` | `protocol.TokenPresentation` | one presented token, everything passed in |
| `TokenRequestException` | removed | never raised by the library |
| `TokenRevocationRequest` | `protocol.TokenRevocationRequest`, changed | one `client_auth` replaces five fields; no binding (4.7) |
| `TokenRevocationResponse` | `protocol.TokenRevocationResponse`, changed | gains `error_kind`, `error_description`, `status_code` (4.7) |
| `TokenValidationConfig` | `protocol.TokenValidationConfig`, changed † | the access token's only; fourteen fields; `audience` and `required_binding` required; `leeway` 0 capped at 300; loses `options` and `require_https` (4.13) |
| `TokenValidationErrorKind` | `protocol.TokenValidationErrorKind`, changed | gains the contract's kind names (4.13) |
| `TokenValidationException` | `protocol.TokenValidationException` | typed error or its kind (section 6) |
| `UntrustedAudienceException` | `protocol.UntrustedAudienceException` | typed error or its kind (section 6) |
| `UserInfoErrorKind` | `protocol.UserInfoErrorKind`, changed | the four common kinds; its three members of today move to the raised `UserInfoValidationErrorKind` (4.8) |
| `UserInfoException` | removed | never raised by the library |
| `UserInfoRequest` | `protocol.UserInfoRequest`, changed | `dpop_key` and `mtls` become one `binding`; gains `dpop_nonce`; `expected_sub` required (4.8) |
| `UserInfoResponse` | `protocol.UserInfoResponse`, changed | gains `dpop_nonce`, `status_code`, `www_authenticate`, `error_description`; loses `raw` and `unverified_jwt` (4.8) |
| `ValidationCache` | `protocol.ValidationCache`, changed | gains `counters` |
| `ValidationException` | `protocol.ValidationException` | typed error or its kind (section 6) |
| `WeakKeyException` | `protocol.WeakKeyException` | typed error or its kind (section 6) |
| `WeakSigningKeyError` | `protocol.WeakSigningKeyError` | typed error or its kind (section 6) |
| `build_authorization_url` | `protocol.build_authorization_url`, changed | `scope` has no default; `plain` refused; `resource` typed; raises `InvalidArgumentError`, not `ValueError`; takes `allow_http_on_loopback` (4.11) |
| `build_dpop_headers` | `protocol.build_dpop_headers` | pure; the nonce is already an argument |
| `build_end_session_url` | `protocol.build_end_session_url`, changed | raises `InvalidArgumentError`, not `ValueError`; new refusals; takes `allow_http_on_loopback` (4.16) |
| `build_jar_authorization_url` | `protocol.build_jar_authorization_url`, changed | applies the URL rules to the request object's claims; two opt-in inputs and `allow_http_on_loopback` (4.10) |
| `build_par_authorization_url` | `protocol.build_par_authorization_url`, changed | raises `InvalidArgumentError`, not `ValueError`; the endpoint must be https; takes `allow_http_on_loopback` (4.9) |
| `certificate_thumbprint_from_file` | `protocol.certificate_thumbprint_from_file`, changed | raises `InvalidArgumentError`, not `ValueError` (`design.md` 4.4) |
| `check_introspection_binding` | `protocol.check_introspection_binding`, changed † | `required_binding` has no default; the proof URL must be https; takes `allow_http_on_loopback` and `algorithms` (4.14) |
| `clear_discovery_cache` | `protocol.clear_discovery_cache`, changed | `cache` is required; no default cache to clear |
| `clear_jwks_cache` | `protocol.clear_jwks_cache`, changed | `cache` is required; no default cache to clear |
| `combine_claims_validators` | `protocol.combine_claims_validators`, changed | raises `InvalidArgumentError`, not `ValueError` (`design.md` 4.4) |
| `compute_ath` | `protocol.compute_ath` | pure; the nonce is already an argument |
| `compute_certificate_thumbprint` | `protocol.compute_certificate_thumbprint`, changed | raises `InvalidArgumentError`, not `ValueError` (`design.md` 4.4) |
| `compute_jwk_thumbprint` | `protocol.compute_jwk_thumbprint` | pure; the nonce is already an argument |
| `create_dpop_proof` | `protocol.create_dpop_proof`, changed † | `uri` must be https; takes `allow_http_on_loopback` and `algorithms` (4.15) |
| `create_request_object` | `protocol.create_request_object`, changed † | `lifetime` renamed `lifetime_seconds`; `plain` refused; raises `InvalidArgumentError`, not `ValueError` (4.10) |
| `delete_client` | `protocol.delete_client`, changed | raises for a caller mistake, `https_required` included (4.17) |
| `exchange_token` | `protocol.exchange_token`, changed † | takes `algorithms`; a caller mistake raises; a rejected `Bearer` answer raises (4.4) |
| `extract_dpop_nonce` | `protocol.extract_dpop_nonce` | pure; the nonce is already an argument |
| `extract_jarm_response_jwt` | private | hands back an unverified JWT; one step of `process_jarm_response` |
| `generate_code_challenge` | `protocol.generate_code_challenge`, changed | loses `method`: always `S256`; raises `InvalidArgumentError`, not `ValueError` (4.11) |
| `generate_code_verifier` | `protocol.generate_code_verifier`, changed | raises `InvalidArgumentError`, not `ValueError` (`design.md` 4.4) |
| `generate_dpop_key` | `protocol.generate_dpop_key`, changed † | `algorithm` is a string; default from the policy (`design.md` 4.5) |
| `generate_pkce_pair` | `protocol.generate_pkce_pair`, changed | loses `method`; returns `PkcePair`; raises `InvalidArgumentError`, not `ValueError` (4.11) |
| `get_cache_counters` | removed | module-global counters; read `ValidationCache.counters` (`design.md` 4.1) |
| `get_default_async_validation_cache` | removed | no module-global cache (`design.md` 4.1) |
| `get_default_validation_cache` | removed | no module-global cache (`design.md` 4.1) |
| `get_discovery_document` | `protocol.get_discovery_document`, changed | an issuer mismatch, a caller mistake and an advertised endpoint that fails a security check raise (4.1) |
| `get_jwks` | `protocol.get_jwks`, changed | a caller mistake raises (4.2) |
| `get_userinfo` | `protocol.get_userinfo`, changed † | verifies a signed response; takes `issuer`, `client_id`, `cache`, `algorithms`; the `sub` checks raise (4.8) |
| `introspect_token` | `protocol.introspect_token`, changed † | `cache` has no default; takes `algorithms`; a signed response that fails verification raises (4.6) |
| `is_jarm_response` | removed | the request fixes the response mode, not the response (callback gap table, functions with no rule) |
| `jwks_from_dict` | renamed `protocol.jwk_from_dict` | it parses one key, not a key set (`core/parsers.py:241`); raises `InvalidArgumentError` |
| `parse_authorize_callback_response` | `protocol.parse_authorize_callback_response`, changed | `response_mode` required, no default; refuses duplicated parameters (callback gap 5) and a response with neither code nor error (4.12) |
| `poll_device_token` | `protocol.poll_device_token`, changed † | takes `algorithms`; sends a DPoP proof; a rejected `Bearer` answer raises (4.5) |
| `process_jarm_response` | `protocol.process_jarm_response`, changed † | takes a callback URL or a form body, and `cache`; loses `response`, `is_jwt` and `require_https` (4.12) |
| `push_authorization_request` | `protocol.push_authorization_request`, changed | a caller mistake raises, `https_required` included (4.9) |
| `read_client` | `protocol.read_client`, changed | raises for a caller mistake, `https_required` included (4.17) |
| `refresh_token` | `protocol.refresh_token`, changed † | takes `algorithms`; a rejected `Bearer` answer raises with the rejected response (4.3) |
| `register_client` | `protocol.register_client`, changed | raises for a caller mistake, `https_required` included (4.17) |
| `request_authorization_code_token` | `protocol.request_authorization_code_token`, changed † | takes `algorithms`; a rejected `Bearer` answer raises (4.3) |
| `request_client_credentials_token` | `protocol.request_client_credentials_token`, changed † | takes `algorithms`; sends a DPoP proof; a rejected `Bearer` answer raises (4.3) |
| `request_device_authorization` | `protocol.request_device_authorization`, changed † | takes `algorithms`; a caller mistake raises (4.5) |
| `require_claim_value` | `protocol.require_claim_value` | pure, one call |
| `require_claims` | `protocol.require_claims`, changed | raises `InvalidArgumentError`, not `ValueError` (`design.md` 4.4) |
| `require_scopes` | `protocol.require_scopes`, changed | raises `InvalidArgumentError`, not `ValueError` (`design.md` 4.4) |
| `resolve_mtls_endpoint` | `protocol.resolve_mtls_endpoint` | pure, one call |
| `revoke_token` | `protocol.revoke_token`, changed | raises for a caller mistake, `https_required` included (4.7) |
| `to_principal` | `protocol.to_principal` | pure |
| `update_client` | `protocol.update_client`, changed | takes the metadata object whole; raises for a caller mistake (4.17) |
| `validate_authorize_callback_issuer` | removed | inside `flows.complete_authorization` (`design.md` 4.2, callback gaps 1, 3) |
| `validate_authorize_callback_state` | removed | inside `flows.complete_authorization` (`design.md` 4.2, callback gaps 1, 3) |
| `validate_certificate_binding` | `protocol.validate_certificate_binding`, changed | an unparseable certificate raises `CertificateBindingError`, not `ValueError` (4.14) |
| `validate_fapi_authorization_request` | `protocol.validate_fapi_authorization_request`, changed † | reads the pair from the request; takes `algorithms` (4.18) |
| `validate_fapi_client_config` | `protocol.validate_fapi_client_config`, changed † | takes `client_auth`, `binding` and `if_bearer`, not three keys; takes `algorithms` (4.18) |
| `validate_fapi_discovery` | `protocol.validate_fapi_discovery`, changed † | takes `algorithms` (4.18) |
| `validate_id_token` | `protocol.validate_id_token`, changed | takes `IdTokenValidationConfig`; `cache` has no default; the two hash flags must be stated (4.13) |
| `validate_logout_token` | `protocol.validate_logout_token`, changed | takes `LogoutTokenValidationConfig`; `cache` has no default (4.13) |
| `validate_post_logout_state` | `flows.validate_post_logout_state` | compares against a value from an earlier step (`design.md` 4.1). Whether it stays public beside `complete_logout` is open (section 9) |
| `validate_token` | `protocol.validate_token`, changed | `profile` required, no default; `cache` has no default (4.13) |
| `verify_dpop_proof` | `protocol.verify_dpop_proof`, changed † | takes `algorithms`; the window is two stated numbers; the URL must be https, with `allow_http_on_loopback` (4.14) |

Module paths that are importable today and in no `__all__`:

| Today | 5.0 |
|---|---|
| `py_identity_model.exceptions`, `.identity` | Private. Their names are exported from `protocol` |
| `py_identity_model.discovery`, `.jwks`, `.token_client`, `.token_validation` | Removed. They are compatibility shims |
| `py_identity_model.client`, `.internal`, `.jwk`, `.messages` | Removed. They are empty |
| `py_identity_model.core`, `.sync`, `.aio` | Private, renamed `_core`, `_sync`, `_aio` (owner, 2026-12-24) |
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
| `build_oidc_router` | CHANGED | `GET /login`: `flows.aio.start_authorization`, then stores `flow_state.to_dict()` in the session. `GET /callback`: removes the stored state, then `flows.aio.complete_authorization(callback_url=...)`. `POST /callback`: the same with `form_body=...`. `POST /logout`: session only, as today. An RP-initiated logout route, if the package gains one, calls `flows.aio.start_logout` and `flows.aio.complete_logout` and decides nothing | Generating `state`, `nonce` and the verifier (`login.py:213-215`); `S256` (`:229`); the order of the callback checks and rejecting an error first (`:399-442`); whether `iss` is required (`:429-435`); the ID Token audience, required claims and `verify_exp` (`:275-281`); skipping UserInfo for a non-Bearer token (`:461`); rebuilding a URL from a form-post body (`:546-566`) |
| `OIDCSettings` | CHANGED | Builds a `flows.ClientConfig` | Which client authentication method a secret means. Today it has `client_secret` only (`config.py:96`) and the library picks HTTP Basic by precedence |
| `TokenValidationMiddleware`, `build_ws_authenticator` | CHANGED | `protocol.parse_authorization_header`, then `protocol.aio.validate_token` with the access token profile the deployment states, and `protocol.build_www_authenticate_challenge` for a refusal | Classifying a token as an ID Token by its claims (`middleware.py:68`, `:495`); parsing the `Authorization` scheme and building the challenge (`parse_authorization`, `AuthChallenge`) |
| `oidc_public_paths` | Unchanged | Nothing in the library | Nothing. Which paths are public is deployment wiring |
| `AuthOptions` | Unchanged as a name | Passed through as `required_binding`, `dpop` and the inputs of the `TokenPresentation`. `required_binding` and the DPoP proof window (`max_age`, `max_future`) have no default in the library, so the deployment states them here | Nothing. Which header carries the client certificate and what the public origin is are deployment wiring |
| `TokenManager`, `TokenManagerError`, `TokenManagerErrorKind` | Unchanged in 5.0 | `protocol.aio.refresh_token` in 5.0; `flows.aio.refresh` in 5.1 | **The named exception of `design.md` 4.7**: until the refresh flow exists it still replaces a rotated refresh token itself |
| `get_current_user`, `get_claims`, `get_token`, `get_claim_value`, `get_claim_values`, `require_claim`, `require_scope`, `CurrentUser`, `Claims` | Unchanged | Nothing in the library beyond `ClaimsPrincipal` | Nothing. They read what the middleware stored |

The changes:

| Name | Change | Why |
|---|---|---|
| `build_oidc_router` | Gains an optional `cache` (an `AsyncValidationCache`); with none given, the router creates one for its lifetime | The library has no default cache (section 3.3). The middleware and the WebSocket authenticator already take `cache` |
| `build_oidc_router` | A missing `redirect_uri` raises the library's configuration error, not `ValueError` | `design.md` 4.4 |
| `OIDCSettings` | `client_secret` is replaced by `client_auth`, `binding` and `if_bearer` (section 3.1); gains `response_mode`; `scope` has no default | The package no longer implies a method, and `client_secret_jwt`, `private_key_jwt`, mTLS and DPoP logins become possible without the package deciding anything. `response_mode` is how a deployment asks for `form_post` or JARM |
| `TokenValidationMiddleware`, `build_ws_authenticator` | Lose `require_access_token_marker` and `access_token_marker_claims`; gain a required `profile` (`AccessTokenProfile`) | The markers are the package's own rule for telling an access token from an ID Token. In 5.0 that is the access token profile, which the caller states and which has no default (section 4.13), so the package passes on what the deployment states |
| `TokenValidationMiddleware`, `build_ws_authenticator` | Stop parsing the `Authorization` scheme and building `WWW-Authenticate` challenges themselves; they call the two functions of section 4.19 | identity-model#1089, in 5.0 by `design.md` section 7. The WebSocket query-parameter token stays the package's own opt-in and is passed on as a Bearer presentation |

What stays in the package: sessions and cookies, routes, redirects, mapping the outcomes of
section 6.1 to HTTP statuses, and deleting the flow state on first use (`login.py:391`
already removes it before any check).

## 9. Questions for the owner

### 9.1 Closed

Every question the first draft of this listing asked has been answered. The decision and its
date are from `design.md` section 7 unless the row says otherwise.

| # | Question | Decision | Date |
|---|---|---|---|
| 1 | Spell async as `protocol.aio` and `flows.aio`, with the same names as the sync modules? | Yes | 2026-12-24 |
| 2 | Remove the default validation cache, and make `cache` a keyword with no default on every call that fetches to validate? | Yes. Every call that fetches to validate is passed a cache; there is no default | 2026-12-24 |
| 3 | Keep the default HTTP client when `http_client` is omitted? | Yes. It is a connection pool, not a memory of any answer | 2026-12-24 |
| 4 | A validation call that cannot fetch its keys keeps raising? | Yes. `design.md` 4.4 has the row and every validation contract file has the four kinds. Section 7 has no row of its own for it | 2026-12-24 |
| 5 | The UserInfo `sub` check and the signed-introspection checks raise from the protocol call, as the DPoP `token_type` check does? | Yes. All raise | 2026-12-24 |
| 6 | Add DPoP to client credentials, device and token exchange in 5.0? | **Yes, in 5.0**: every token-endpoint grant takes the same binding field. (The recommendation was 5.1; the owner decided otherwise) | 2026-12-24 |
| 7 | The flow reads the server's metadata itself from `ClientConfig.issuer`? | Yes. The caller passes no discovery document | 2026-12-24 |
| 8 | Rename the private packages? | Yes: `_core`, `_sync`, `_aio` | 2026-12-24 |
| 9 | A default for `if_bearer`? | None. It must be stated when a DPoP key is set (`design.md` 4.10). The contract then moved the field out of `ClientBinding` to beside it (section 3.1) | 2026-12-24 |
| 10 | `TokenManager` calls the protocol refresh in 5.0 and moves to the refresh flow in 5.1? | Yes. Refresh stays out of 5.0, and the token manager is the one named exception of `design.md` 4.7 | 2026-12-24 |

Decided the same day and not among the ten: `client_secret_jwt` in 5.0; the assertion
audience; the access token profile; the DPoP proof window as two numbers; signed UserInfo
verified; PKCE `plain` refused; the test for which choices are stated; the conformance rule;
plain http. Each is a row of `design.md` section 7 and is applied in sections 3 to 6 above.

Recorded as the owner's decisions of 2026-12-24 in the contract files' notes, with no row in
`design.md` section 7: every failed security check on a metadata document raises
(`api/discovery.json`); `TokenValidationConfig.required_binding` has no default
(`api/token-validation.json`); an ID Token's and a Logout Token's expected issuer is one
string; encrypted responses and encrypted request objects are not supported in 5.0
(`api/userinfo.json`, `api/introspection.json`, `api/request-object.json`); a token result's
`scope` stays null when the server sent none; a duplicated member in a JSON response body and
the response's media type are not checked (`api/token-endpoint.json`). This listing follows
them. Section 7 of `design.md` should gain a row for each, or the notes should lose the
attribution.

### 9.2 Open

Collected on 2026-12-24 from the `UNSURE` notes of the contract files (64 notes that begin `UNSURE`, in 22 of the 26 files, counted by script)
and from writing this listing. Only the ones that need the owner are here; a note that asks
how the contract should be worded, or which file owns a type, is left to the contract. Each
row names the file that carries the note.

| # | Question | Where |
|---|---|---|
| 1 | With `cache=None` and a key that declares no `alg`, there is nowhere to keep the one-algorithm-per-key binding (RFC 8725 section 3.1). Refuse such a key when there is no cache, or accept it limited to the algorithm policy for that one call? The contract describes the second, which is today's behaviour | `jwks.json` |
| 2 | Nine operations that make no request each have an `allow_http_on_loopback` input (section 3.3): the three authorization URL builders, `build_end_session_url`, `create_dpop_proof`, `verify_dpop_proof`, `check_introspection_binding` and the two FAPI profile checks. `design.md` section 7 says no request carries its own switch. Accept the inputs, or pass the HTTP client's configuration to those calls? | `authorization-url.json`, `logout.json`, `dpop-proof.json`, `resource-server-binding.json`, `fapi-profile.json` |
| 3 | An unclassified failure inside an endpoint call: discovery and JWKS keep the returned kind `unexpected_error`; token, introspection, revocation, UserInfo, PAR and registration give it no kind, so it propagates. One rule for all? | `discovery.json` and six others |
| 4 | Does `validate_post_logout_state` stay public in `flows` beside `complete_logout`? It lets a caller pass an already-extracted value and so skip the duplicate-parameter check; the authorization flow removed its two standalone validators for that reason | `logout-flow.json` |
| 5 | The logout flow: `post_logout_redirect_uri` is required, so a logout with no return to the application has no flow; `end_session_unsupported` is returned and could be seen as a configuration mistake. Confirm both | `logout-flow.json` |
| 6 | `build_end_session_url` refuses `post_logout_redirect_uri` with neither `id_token_hint` nor `client_id`. For the client the text only recommends the hint. Refusal, or opt-in? | `logout.json` |
| 7 | The FAPI profile: one `message_signing` boolean, or two (signed requests and signed responses are separate in Message Signing sections 5.3 and 5.4)? Is `use_par=False` under the profile a violation or ignored? Do the four violation codes that only the removed profile methods report stay (`pkce_verifier_missing`, `request_uri_missing`, `refresh_token_missing`, `client_auth_type_invalid`)? | `fapi-profile.json`, `fapi.json` |
| 8 | The caller's `claims_validator` runs before the ID Token and Logout Token rules, as today; `spec/contract/claims-validators.json` says a validator runs only after every standard check passes. Move it after? | `id-token-validation.json`, `logout-token-validation.json` |
| 9 | `typ` `logout+jwt` is only RECOMMENDED for a Logout Token, so it is not required. Offer requiring it as opt-in hardening? | `logout-token-validation.json` |
| 10 | Kind names that mean two things: `not_bound` (DPoP and certificate); the proof kinds (`invalid_signature`, `malformed`, `missing_claim`, `nonce_mismatch`) against the same names for the access token, which is why `validate_token` raises the two summary kinds; `code_missing` for a fragment response that lacks `access_token` and `id_token`. Rename, or keep and tell them apart by error class? | `resource-server-binding.json`, `token-validation.json`, `authorization-response.json` |
| 11 | RFC 9449 section 6.2: an introspection response's `token_type`, if included, MUST be `DPoP` for a DPoP-bound token. Nothing reads it. Add the check? | `introspection.json`, `resource-server-binding.json` |
| 12 | The two signed-introspection modes check in different orders today (discovery mode finds the key before `typ` and `alg`; manual mode checks them first), and the contract keeps both. One order in 5.0? | `introspection.json` |
| 13 | The default of `scope`. `build_authorization_url`, `DeviceAuthorizationRequest` and `ClientConfig` have none. `PushedAuthorizationRequest` and `create_request_object` keep `openid`. One rule? | `pushed-authorization-request.json`, `request-object.json` |
| 14 | The URL builder: an http loopback redirect URI is accepted with no input that says the client is a native application; a private-use scheme must contain a period, which also refuses `myapp:/callback`; a `response_type` with `id_token` and no `openid` scope is built as given. Confirm, or change | `authorization-url.json` |
| 15 | The discovery `location` default (`openid-configuration`) reaches `validate_token` through `TokenValidationConfig.discovery_policy`, where the caller is a resource server and may not be an OpenID party. No default there? | `discovery.json` |
| 16 | `PrivateKeyJwt.algorithm` and `RequestObjectKey.algorithm` are required in the contract; today both default to `PS256`, and `design.md` 4.5 says no default changes in 5.0. Required, or today's default through the policy? And the contract gives `lifetime_seconds` on `PrivateKeyJwt` and `ClientSecretJwt` a minimum and no default (300 today for `PrivateKeyJwt`): what is the default? | `common.json`, `request-object.json` |
| 17 | The token request: `redirect_uri` stays required though RFC 6749 section 4.1.3 requires it only when the authorization request carried one; `error_uri` of an OAuth error has no field; `code_verifier` is not checked for length or characters; an empty `resource`, `audience` or `requested_token_type` on token exchange counts as absent, where an empty `scope` is now a caller mistake. Confirm | `token-endpoint.json`, `token-exchange.json` |
| 18 | `process_jarm_response`: `cache` is required even when `jwks` is passed and nothing is fetched; a caller whose framework already parsed the form cannot hand in the JWT alone. And both parsers accept a `callback_url` with no scheme (a path and a query). Confirm | `authorization-response.json` |
| 19 | `create_dpop_proof`: `htm` is upper-cased though HTTP methods are case-sensitive; an empty `access_token` or `nonce` counts as absent; the call reads the clock itself where `verify_dpop_proof` takes `now`. Keep as today? | `dpop-proof.json` |
| 20 | `check_introspection_binding` returns nothing, so a caller who states `required_binding` `none` cannot see whether the accepted token was bound, and `design.md` 4.10 says a result says what happened. Return what was checked? | `resource-server-binding.json` |
| 21 | Client credentials takes a DPoP key in 5.0 and has no flow. Is a `flows` call that takes `dpop_nonces` wanted for it, or does the caller carry `dpop_nonce` in and out of the protocol call? | section 5.7 |
| 22 | `parse_authorization_header` does not refuse a `Bearer` scheme that comes with a `DPoP` header: RFC 9449 section 7.2 has no rule about that pair, only that a DPoP-bound token sent as a bearer token is rejected, which needs the token's content. Refuse it at the parser anyway? | `resource-request.json` |
| 23 | One challenge per answer is today's behaviour. RFC 9449 section 7.2 shows a resource that accepts both schemes answering with a `Bearer` and a `DPoP` challenge. Should 5.0 send both when `required_binding` is `none`? And the challenge for a resource that accepts DPoP or mTLS (identity-model#1088, planned for 5.1) is not defined | `resource-request.json` |
| 24 | Does the Python `ClientAuthMethod` enum gain a `client_secret_jwt` member? The contract has no such enum; each client authentication type names its own method | section 3.1 |
| 25 | Two rows of `design.md` section 7 need the owner's wording: "How much flow ships in 5.0" still places the logout flow in 5.1, and "Defaults for security choices: None" reads against "Which choices must be stated", which gives defaults to leeway and `azp` | section 11 |

## 10. Suggested story split

Ordered. Each is one reviewable slice and one issue. Until the last slice, today's top-level
names keep working, so the test suite and the fastapi package stay green between slices.
The list says what each story contains and carries no status; status is on the issues.
Every story builds to its capability's file in `spec/api/`, adds the drift test that reads
that file, and adds a shared vector for each gap it closes.

1. **The two modules, their checks, and the contract validator.** Create `protocol`,
   `protocol.aio`, `flows`, `flows.aio`, empty. Add the import-direction check and the test
   that holds a module's `__all__` equal to its `aio` twin's. Add the validator script for
   `spec/api/` under `tools/`, its tests under `tools/tests/`, and a CI job that runs it: it
   checks each file against `api.schema.json`, resolves references between files, validates
   each example against the types, and checks each raised kind against the step it names.
   Moves no library code.
2. **Errors, configuration and transport.** `exceptions.py`, `core/config.py`,
   `sync/managed_client.py`, `aio/managed_client.py`, `sync/http_client.py`,
   `aio/http_client.py`. Removes the two exceptions nothing raises. Adds
   `HTTPConfig.allow_http_on_loopback` and the one https rule that every later story's calls
   use (`https_required`; loopback is `127.0.0.1`, `[::1]` and `localhost`).
3. **Caches.** `sync/validation_cache.py`, `aio/validation_cache.py`,
   `core/cache_metrics.py`, `core/jwks_cache.py`. Removes the default cache and the global
   counters; `cache` loses its default.
4. **Discovery and JWKS.** `core/discovery_logic.py`, `core/discovery_policy.py`,
   `core/jwks_logic.py`, `core/parsers.py`, `sync/discovery.py`, `sync/jwks.py` and their `aio`
   twins. The five-field `DiscoveryPolicy`; an issuer mismatch, caller mistakes and every failed
   security check on the document raise (`https_required`, `authority_mismatch`,
   `internal_endpoint`);
   specification defaults for omitted metadata; private or symmetric keys in a fetched set
   refused; `select_signing_key` public, reading `key_ops` and requiring `alg`.
5. **Token validation, one configuration type per kind of token.**
   `core/token_validation_logic.py`, `core/id_token_logic.py`, `core/claims_validation.py`,
   `identity.py`, `sync/token_validation.py`, `sync/id_token.py`, `sync/logout.py` and twins.
   `TokenValidationConfig` for access tokens, `IdTokenValidationConfig`,
   `LogoutTokenValidationConfig`; the access token profile (`rfc9068` or `generic`) as a
   required argument; `required_binding` stated; the `typ` checks in all three calls; leeway
   0 capped at 300; one expected issuer for an ID Token and a Logout Token; the two hash
   flags stated; `AzpRequiresClientIdError` removed; the fetch failures raised under four kinds; the Logout Token `sub`,
   `sid` and `events` rules. This is the ID Token classification that leaves the middleware.
6. **Binding checks for resource servers, and reading the request.**
   `core/dpop_verify.py`, `core/token_binding.py`, `core/mtls.py`, `aio/token_binding.py`,
   and new code for `parse_authorization_header` and `build_www_authenticate_challenge`
   (identity-model#1089). The proof window as two required numbers; `required_binding` with
   no default on `check_introspection_binding`; the https rule for the URL a proof is checked
   against; the certificate errors typed.
7. **Client authentication and binding as two fields, and `client_secret_jwt`.**
   `core/models.py` (the request models), `core/client_auth.py`,
   `core/client_auth_method.py`, `core/client_assertion.py`. Adds `ClientSecret`,
   `ClientSecretJwt`, `ClientCertificate`, `ClientBinding` and `BearerTokenPolicy`, with
   `if_bearer` as a field beside the binding on the requests that receive a `token_type`; the
   `audience` field on both assertion types, with `PrivateKeyJwt.issuer` taking its new
   meaning. This is identity-model#1083's change.
8. **The token endpoint, the nonce out of the key, and DPoP on every grant.** `core/dpop.py`,
   `core/token_client_logic.py`, `core/token_exchange_logic.py`, `core/device_auth_logic.py`,
   `sync/token_client.py`, `sync/token_exchange.py`, `sync/device_auth.py` and twins. Adds
   `dpop_nonce` in and out and `dpop_bound` on every grant; the binding on client
   credentials, the device poll and token exchange; `TokenResponseBindingError` with the
   rejected response; the token and device error kinds; the address and scope checks; the
   authorization code request without `scope`; `create_dpop_proof`'s https rule.
9. **Introspection, revocation, pushed requests and registration.**
   `core/introspection_logic.py`, `core/introspection_jwt.py`, `core/revocation_logic.py`,
   `core/par_logic.py`, `core/registration_logic.py`, `core/error_handlers.py` and the
   matching `sync` and `aio` modules. Adds the remaining returned error kinds,
   `error_description` and `status_code`; a signed introspection response that fails
   verification raises; `active: false` is a success; an encrypted response is refused by
   name; `update_client` takes the metadata whole; registered redirect URIs are checked.
10. **UserInfo, with signed responses.** `core/userinfo_logic.py`, `sync/userinfo.py`,
    `aio/userinfo.py`. `expected_sub` required; the `sub` checks raise; a signed response
    verified through the cache; an encrypted one refused by name; `www_authenticate` parsed;
    the raised error carries the DPoP nonce. Needs stories 3, 4 and 5.
11. **Building the authorization request.** `core/authorize_url.py`, `core/jar.py`,
    `core/pkce.py`, `core/logout_logic.py`. Replaces `ValueError`; refuses PKCE `plain`
    everywhere; `scope` with no default on the URL builder; the absolute-URI, https and
    query-joining rules, with `allow_http_on_loopback` on the four builders; `build_end_session_url`'s new refusals.
12. **Parsing the authorization response.** `core/authorize_response.py`, `core/jarm.py`,
    `sync/jarm.py`, `aio/jarm.py`. `response_mode` required; duplicates refused; `issuer`
    readable; the form-post parser; `process_jarm_response` taking a callback URL or a form
    body and a cache.
13. **The authorization code flow.** New `flows` code: `ClientConfig`,
    `AuthorizationFlowState`, the DPoP nonce store, start (which reports when a pushed
    request expires), complete, with the UserInfo step.
    One shared vector per callback gap 1 to 8 and 10.
14. **The RP-initiated logout flow.** New `flows` code: `LogoutFlowState`, `start_logout`,
    `complete_logout`. Held against the three OpenID Foundation logout tests the repository
    runs.
15. **FAPI.** `core/fapi.py`: the validators to `protocol`, taking the pair and the
    algorithm policy; the profile to `flows` as a value, with its two operations called from
    start's steps 1 and 2.
16. **The fastapi package on the flows.** `py/packages/fastapi-identity-model/`: `login.py`,
    `middleware.py`, `websocket.py`, `token_manager.py`, `config.py`. Includes the stated
    access token profile, required binding and proof window, and the middleware calling the
    protocol's two resource-request functions instead of parsing the `Authorization` scheme
    and building challenges itself (identity-model#1089). The token manager keeps calling the
    protocol refresh.
17. **Remove the old surface.** Empty the top-level `__all__`; delete
    `core/state_validation.py` and the shim modules; rename the private packages; write the
    upgrade guide from the table in section 7; remove each `spec/contract/` file that its
    `spec/api/` file has replaced.

The algorithm policy (identity-brain#191) is its own work. It touches stories 4 to 9 and 15,
wherever a call gains the `algorithms` input, and is easiest after story 7.

Seventeen stories, where the list before the contract had fifteen: the logout flow and
UserInfo with signed responses are stories of their own, and the contract validator, the
per-kind validation configurations, `client_secret_jwt` and DPoP on every grant are folded
into stories 1, 5, 7 and 8.

## 11. What could not be reconciled

Written 2026-12-24, after `design.md` sections 1 to 6 were revised to its section 7 and to
the contract. The first version of this section listed twelve places where `design.md` could
not be followed as written; `design.md` now says what this listing says on all twelve (two
failure channels on a flow call, a validation call that fetches, checks inside endpoint
calls, which endpoints lack a kind, the count of `ValueError`s, the thumbprint in the flow
state, the nonce store, binding as DPoP or mTLS or both, `aio` as a mirror, the module
globals, the token manager, and what 5.1 may add). What is left:

| Where | What does not agree |
|---|---|
| `design.md` section 7, "How much flow ships in 5.0" | The row says "Refresh, logout and device flows follow in 5.1". `api/logout-flow.json` says the logout flow is "In 5.0 by the owner's conformance rule of 2026-12-24" and that it overrides that row. This listing follows the contract (section 5.6). The row was not edited |
| `design.md` section 7, "Defaults for security choices" | "None. Explicit is always better with security (4.10)". The row "Which choices must be stated" gives defaults where the specification names the safe behaviour (leeway 0, `azp` ignored). This listing and `design.md` 4.10 follow the second row |
| `design.md` section 7, "The overall design" | It says the per-language surface is reviewed "from the contract manifests in `spec/contract/`". The row "The contract before the loop" names `spec/api/`. This listing spells `spec/api/` |
| `design.md` section 7, "Plain http" | "No request or policy carries its own switch". Nine operations in the contract that take no HTTP client have an `allow_http_on_loopback` input (section 9.2, question 2). The TLS note of `api/common.json` repeats the sentence beside them |
| `design.md` section 7 and the contract's notes | Six decisions are attributed to the owner, 2026-12-24, in contract notes and have no row in section 7 (listed in section 9.1). This listing follows the contract |
| `design.md` 4.5, "No default changes in 5.0" | `api/common.json` and `api/request-object.json` make `PrivateKeyJwt.algorithm` and `RequestObjectKey.algorithm` required, where today both default to `PS256` (question 16) |
| `api/authorization-code-flow.json`, complete, step 8 | It lists both `userinfo_sub_mismatch` (the flow's) and `sub_mismatch` (the UserInfo call's, "raised unchanged") for the one comparison. Section 5.4 lists both as the contract does |
| `api/userinfo.json`, `cache` | Required only when `issuer` is given. Python has no such thing as a conditional default, so section 4.8 spells it as a keyword that must be passed, as a value or `None`, whenever `issuer` is, and is checked at the call |
| Field names | The contract has `leeway` on the three validation configurations and `leeway_seconds` on `ClientConfig` and `SignedIntrospectionOptions`; `lifetime_seconds` and `max_age_seconds` elsewhere. This listing follows the contract field by field, except `DPoPVerificationOptions.max_age` and `.max_future`, which keep today's unit-less spelling as the contract's own note says. `if_bearer` is beside the binding everywhere; [`api/README.md`](api/README.md) still says `ClientBinding` is valid with a DPoP key only when `if_bearer` is stated |
| Names with no contract file | The claims model and `to_principal`; `clear_discovery_cache`, `clear_jwks_cache`; `certificate_thumbprint_from_file`, `resolve_mtls_endpoint`; `compute_jwk_thumbprint`, `extract_dpop_nonce`, `DPoPKey.from_pem` and `.from_jwk`; `ClientAuthMethod`; `validate_post_logout_state`; and `HTTPConfig` and `CacheConfig`, whose fields no schema lists (`allow_http_on_loopback` is described in words in `api/common.json`). Their signatures here are today's, changed only as sections 3 and 4 say |
| `ClientAuthMethod` | It has six members and none for `client_secret_jwt`. The contract has no such enum: each client authentication type names its own method. Whether the Python enum gains a seventh member is question 24 |
