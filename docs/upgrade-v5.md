# Upgrading from 4.x to 5.0

py-identity-model 5.0 changes how the library is configured and enforces
several OpenID Connect rules that 4.x left to the caller. This page lists every
breaking change, with what to change in your code. fastapi-identity-model
releases a matching version that requires py-identity-model 5.

Most applications need four edits:

1. Pass the provider's issuer (`https://login.example.com`) wherever you passed
   its discovery document URL: `validate_token`, `validate_id_token`,
   `DiscoveryDocumentRequest(issuer=...)`, and `OIDCSettings.issuer` (env
   `OIDC_ISSUER`) in the FastAPI package. The document's `issuer` must match it
   exactly.
2. Build an `HTTPConfig` and pass it on an `HTTPClient` / `AsyncHTTPClient`
   (and a `CacheConfig` on a `ValidationCache`) instead of setting
   `HTTP_TIMEOUT` and the other environment variables.
3. If you use the FastAPI package, replace `OIDCSettings.from_env()` with
   `oidc_settings_from_env()`.
4. Pass `trusted_audiences=` to `validate_id_token` (or set
   `OIDCSettings.trusted_audiences` for the FastAPI login router) if your
   provider issues ID Tokens with more than one audience.

The other changes reject provider responses and tokens that the OpenID
Connect specifications already forbid. A conforming provider is unaffected.

## Configuration

### Settings are two plain typed values, `HTTPConfig` and `CacheConfig` ([#892](https://github.com/jamescrowley321/identity-model/pull/892), [#1060](https://github.com/jamescrowley321/identity-model/issues/1060))

`Config.from_env`, `Config.build`, `ConfigSource`, `EnvSource`,
`MappingSource` and `Secret` are removed, and so is `Config` itself. The
settings are on two frozen values, each taken only by the object that reads
it:

- `HTTPConfig` (`http_timeout`, `http_retry_max_attempts`,
  `http_retry_base_delay`, `ca_bundle`, `jwks_max_size`, `jwks_max_keys`), for
  `HTTPClient` / `AsyncHTTPClient`.
- `CacheConfig` (`jwks_cache_ttl`, `jwks_kid_miss_cooldown`,
  `jwks_refresh_backoff_base`, `jwks_refresh_max_retries`,
  `discovery_cache_ttl`, `cache_max_entries`), for `ValidationCache` /
  `AsyncValidationCache`.

Build them with keyword arguments; each setting has a default, so
`HTTPConfig()` and `CacheConfig()` are complete. An invalid value raises one
`ConfigError` (a `ConfigurationException`) listing every bad setting. A setting of the
other config (`HTTPConfig(cache_max_entries=8)`), or the other config passed
to a client or cache (`HTTPClient(config=CacheConfig())`), raises `TypeError`.
A single `Config` used to be accepted by both and each silently ignored the
other's settings.

Before:

```python
from py_identity_model import Config

config = Config.build(overrides={"http.timeout": "10"})
```

After:

```python
from py_identity_model import CacheConfig, HTTPConfig

http_config = HTTPConfig(http_timeout=10.0)
cache_config = CacheConfig(cache_max_entries=128)
```

Also changed:

- `jwks_cache_max_entries` and `discovery_cache_max_entries` are replaced by
  one `cache_max_entries` (at least 1), applied to each cache.
- The client settings (`client_id`, `client_secret`, discovery URL, scope,
  audience, redirect URIs, excluded paths) are on neither config. For the
  FastAPI package they live on `OIDCSettings`.
- `ConfigIssue` carries `setting` and `message` instead of `code` and `keys`.

See [Configuration](api/config.md) for every setting and its range.

### The library reads no environment variables ([#895](https://github.com/jamescrowley321/identity-model/pull/895), [#893](https://github.com/jamescrowley321/identity-model/pull/893))

These variables are now ignored: `HTTP_TIMEOUT`, `HTTP_RETRY_MAX_ATTEMPTS`,
`HTTP_RETRY_COUNT`, `HTTP_RETRY_BASE_DELAY`, `MAX_JWKS_SIZE`,
`MAX_JWKS_KEYS`, `JWKS_CACHE_TTL`, `DISCO_CACHE_TTL`,
`KID_MISS_REFRESH_COOLDOWN`, `JWKS_CACHE_MAX_ENTRIES`, `SSL_CERT_FILE`,
`CURL_CA_BUNDLE` and `REQUESTS_CA_BUNDLE`. An `HTTPConfig` takes effect only on
a client you pass as `http_client=`, and a `CacheConfig` only on a
`ValidationCache` you pass as `cache=` (see
[Caches live on a `ValidationCache`](#caches-live-on-a-validationcache-not-on-the-http-client-953)).
Without one, an entry point uses the library default client or cache, built
from `HTTPConfig()` or `CacheConfig()`.

Before:

```python
# HTTP_TIMEOUT=10 and MAX_JWKS_KEYS=20 set in the environment
from py_identity_model import validate_token

claims = validate_token(token, validation_config, DISCO_URL)
```

After, building the `HTTPConfig` in code:

```python
from py_identity_model import HTTPClient, HTTPConfig, validate_token

with HTTPClient(config=HTTPConfig(http_timeout=10.0, jwks_max_keys=20)) as client:
    claims = validate_token(token, validation_config, DISCO_URL, http_client=client)
```

After, keeping the same variables with the optional helper:

```python
from py_identity_model import HTTPClient, ValidationCache
from py_identity_model.config_helpers import (
    cache_config_from_env,
    http_config_from_env,
)

client = HTTPClient(config=http_config_from_env())
cache = ValidationCache(config=cache_config_from_env())
```

`http_config_from_env()` and `cache_config_from_env()` read the variable names
listed above, each for its own settings (`JWKS_CACHE_MAX_ENTRIES` sets
`CacheConfig.cache_max_entries`). `prefix="APP_"` reads `APP_HTTP_TIMEOUT` and
so on, and `http_config_from_mapping()` / `cache_config_from_mapping()` take
any mapping, such as python-dotenv's `dotenv_values()`.

The async client works the same way:

```python
from py_identity_model import HTTPConfig
from py_identity_model.aio import AsyncHTTPClient, validate_token

async with AsyncHTTPClient(config=HTTPConfig(http_timeout=10.0)) as client:
    claims = await validate_token(token, validation_config, DISCO_URL, http_client=client)
```

Also changed:

- `HTTPClient` / `AsyncHTTPClient` no longer take `timeout=` or `verify=`.
  For `verify=False` (in a test) or a proxy, wrap your own httpx client:
  `HTTPClient(httpx.Client(verify=False), config=config)`. The wrapped client
  keeps its own timeout and TLS settings; the `HTTPConfig` still sets
  retries and JWKS limits.
- `get_retry_config`, `get_timeout`, `get_max_jwks_size` and
  `get_max_jwks_keys` in `py_identity_model.core.http_utils` are removed.
  `py_identity_model.ssl_config.get_ssl_verify(config)` takes an
  `HTTPConfig`.
- `get_max_cache_entries` and `get_kid_miss_cooldown` in
  `py_identity_model.core.jwks_cache` are removed; read
  `CacheConfig.cache_max_entries` and `CacheConfig.jwks_kid_miss_cooldown`
  instead.
  `resolve_ttl(cache_control, default_ttl)` and
  `resolve_disco_ttl(cache_control, default_ttl)` take the fallback TTL as a
  required argument.
- `build_mtls_client(mtls, config)` (sync and async) and
  `build_mtls_ssl_context(mtls, config)` take a required `HTTPConfig`.
- `get_default_http_client()` and `get_default_async_http_client()` return the
  client that every call without `http_client=` uses, built from
  `HTTPConfig()`.

httpx still honours `SSL_CERT_FILE`, `SSL_CERT_DIR` and the proxy variables
when it builds a client with its default `trust_env=True`. To turn that off,
wrap an `httpx.Client(trust_env=False)`.

### mTLS requests never go through a caller-owned client ([#895](https://github.com/jamescrowley321/identity-model/pull/895))

In 4.x a request with `mtls=` and an `http_client=` raised `ValueError`. In
5.0 the pair is accepted when `http_client` is built from an `HTTPConfig`: the request goes through a short-lived client that
presents the certificate, built from your `http_client`'s `HTTPConfig`
(`ca_bundle`, `http_timeout`, retries). The request never uses your client's
own httpx connection pool, transport or TLS settings, because a pooled client
cannot be guaranteed to present the certificate (RFC 8705 §2). A closed
`http_client` raises `RuntimeError`.

Before:

```python
# The mTLS request always used the default settings.
response = request_client_credentials_token(request)  # request.mtls is set
```

After:

```python
from py_identity_model import HTTPClient, HTTPConfig

with HTTPClient(config=HTTPConfig(ca_bundle="/etc/ssl/private-ca.pem")) as http_client:
    response = request_client_credentials_token(request, http_client=http_client)
```

This works only with an `HTTPClient` built from an `HTTPConfig`. An `HTTPClient`
that wraps your own `httpx.Client` still raises `ValueError` when combined
with `mtls=`, because that client's TLS settings (a pinned CA, a proxy, a
custom transport) cannot be carried over to the certificate client. Set
`ca_bundle` on the `HTTPConfig` instead. See [Mutual TLS](api/mtls.md).

### Caches live on a `ValidationCache`, not on the HTTP client ([#953](https://github.com/jamescrowley321/identity-model/issues/953))

In 4.x the discovery and JWKS caches were module-level, and passing
`http_client=` to `validate_token` bypassed them (and the kid-miss cooldown)
with a warning. In 5.0 they live on a `ValidationCache` (async:
`AsyncValidationCache`), which the token validators take as `cache=`. HTTP
clients only send requests and hold no cache.

- Without `cache=`, `validate_token`, `validate_id_token` and
  `validate_logout_token` use the process-wide default cache, whichever
  `http_client` you pass. An injected client is therefore cached and
  rate-limited like the default one, and a client built per request still
  shares the kid-miss cooldown.
- Cached documents are kept per transport trust scope: clients built from a
  `HTTPConfig` share them per `HTTPConfig.ca_bundle`, and a client wrapping your own
  httpx client shares them only with other wrappers of that httpx client. A
  JWKS fetched through a `verify=False` or proxied client is never used by a
  client that verifies TLS. The kid-miss cooldown is shared by all of them.
  Wrap your httpx client once, not per request, or every request fetches the
  documents again (see
  [Trust scopes](api/http-client.md#trust-scopes)). The scope is the
  `ca_bundle` path, not its contents: after changing a CA bundle in place,
  call `clear_discovery_cache()` and `clear_jwks_cache()`, or build a fresh
  `ValidationCache`.
- The cache settings (`jwks_cache_ttl`, `discovery_cache_ttl`,
  `cache_max_entries`, `jwks_kid_miss_cooldown`, `jwks_refresh_backoff_base`,
  `jwks_refresh_max_retries`) are on the cache's `CacheConfig`. An `HTTPConfig`
  has no cache settings.
- Forced JWKS downloads are now shared by a burst of failing tokens, and back
  off after a failed or empty answer. `jwks_refresh_backoff_base` and
  `jwks_refresh_max_retries` set the wait. See
  [Forced JWKS refreshes](performance.md#forced-jwks-refreshes).
- A `ValidationCache`'s state is private
  ([#1060](https://github.com/jamescrowley321/identity-model/issues/1060)):
  `disco`, `jwks`, `disco_write_lock`, `jwks_write_lock`,
  `kid_miss_last_attempt` and the fetch-lock methods are no longer public
  attributes. Its only public member is `config`; clear it with
  `clear_discovery_cache(cache=...)` / `clear_jwks_cache(cache=...)`.
- `clear_discovery_cache()` and `clear_jwks_cache()` take an optional `cache`
  and clear the default cache when it is omitted.
- The default cache and the library default HTTP clients are rebuilt in a
  forked child (gunicorn, uWSGI, `multiprocessing`), so workers never share
  the parent's cache or connections. Build your own caches and clients after
  the fork.
- `close_async_http_client()` can be called from any event loop
  ([#944](https://github.com/jamescrowley321/identity-model/issues/944)).

Before:

```python
# JWKS_CACHE_TTL=900 set in the environment
claims = validate_token(token, validation_config, DISCO_URL)
```

After:

```python
from py_identity_model import CacheConfig, validate_token, ValidationCache

cache = ValidationCache(config=CacheConfig(jwks_cache_ttl=900.0))  # once, at startup

claims = validate_token(token, validation_config, DISCO_URL, cache=cache)
```

The async validators take an `AsyncValidationCache`
(`from py_identity_model.aio import AsyncValidationCache`). Build a cache once
and keep it: a cache built per request starts empty and has no cooldown
history. In the FastAPI package, pass it as `cache=` to
`TokenValidationMiddleware` or `build_ws_authenticator`.

### The JWKS cache keeps keys for 1 hour, not 24 ([#953](https://github.com/jamescrowley321/identity-model/issues/953))

When the JWKS response has no `Cache-Control: max-age`, the key set is now
kept for 1 hour (`CacheConfig.jwks_cache_ttl` defaults to `3600`, was `86400`). A
key the provider pulls stops validating within the hour. A provider's
`max-age` still wins, clamped to 60 – 86400 seconds as before. A provider
without `max-age` sees up to one JWKS fetch per hour per process instead of
one per day.

To keep the 4.x lifetime:

```python
from py_identity_model import CacheConfig, ValidationCache

cache = ValidationCache(config=CacheConfig(jwks_cache_ttl=86400.0))
```

### One `ClientAuthMethod` enum, chosen per request ([#934](https://github.com/jamescrowley321/identity-model/issues/934), [#1056](https://github.com/jamescrowley321/identity-model/issues/1056))

`ClientAuthMethod` now lists every client authentication method the library
implements: `NONE`, `CLIENT_SECRET_BASIC`, `CLIENT_SECRET_POST`,
`PRIVATE_KEY_JWT`, `TLS_CLIENT_AUTH` and `SELF_SIGNED_TLS_CLIENT_AUTH`.

- `ClientAuthMethod.requires_secret` is removed. Use `uses_client_secret`,
  which is true only for the two `client_secret_*` methods. A method that
  isn't `NONE` doesn't necessarily use a secret: `private_key_jwt` and mTLS
  don't.
- `oidc_constants.EndpointAuthenticationMethods` is removed. Use
  `ClientAuthMethod`; the string values are the same.
- `MtlsClientAuth.auth_method` takes a `ClientAuthMethod`, not a string. Any
  method other than the two `TLS_*` ones raises `ClientAuthMethodError`.

Before:

```python
from py_identity_model.oidc_constants import EndpointAuthenticationMethods

if method.requires_secret:
    ...
MtlsClientAuth(certificate=cert, private_key=key,
               auth_method="self_signed_tls_client_auth")
```

After:

```python
from py_identity_model import ClientAuthMethod

if method.uses_client_secret:
    ...
MtlsClientAuth(certificate_path=cert, private_key_path=key,
               auth_method=ClientAuthMethod.SELF_SIGNED_TLS_CLIENT_AUTH)
```

Every request that authenticates a client also accepts an optional
`client_auth_method`. Leaving it unset keeps the existing behaviour: the
method is picked from what you set (`private_key_jwt`, then `mtls`, then
`client_secret` as HTTP Basic, else a public client). Setting it sends only
that method. If its credential is missing, nothing is sent: the request
function raises `ClientAuthMethodError`, which names the missing
credential. This is how you send `client_secret_post`:

```python
request_client_credentials_token(
    ClientCredentialsTokenRequest(
        address=token_endpoint,
        client_id="my-client",
        client_secret="...",
        client_auth_method=ClientAuthMethod.CLIENT_SECRET_POST,
    )
)
```

The client credentials grant has no public form: it is for confidential
clients only and the client MUST authenticate (RFC 6749 §4.4, §4.4.2,
[#1163](https://github.com/jamescrowley321/identity-model/issues/1163)). A
`ClientCredentialsTokenRequest` with no `client_secret`, `private_key_jwt` or
`mtls`, an empty `client_secret`, or `client_auth_method=ClientAuthMethod.NONE`
used to be sent with only `client_id` in the body. It now raises
`ClientAuthMethodError` (`ClientAuthMethodErrorReason.MISSING_CREDENTIAL`)
and sends nothing. Set the client's credential. The other grants keep their
public-client form.

### `PrivateKeyJwt` requires `issuer`; the assertion `aud` is the issuer ([#950](https://github.com/jamescrowley321/identity-model/issues/950), [#1120](https://github.com/jamescrowley321/identity-model/issues/1120))

`PrivateKeyJwt.audience` is removed. `PrivateKeyJwt` takes a required,
keyword-only `issuer`: the authorization server's issuer identifier (the
discovery document's `issuer`). Every client assertion the library builds
(PAR, token, introspection, revocation, device authorization and token
exchange) carries it as its only `aud`, a single string.
[RFC 10070 §4](https://www.rfc-editor.org/rfc/rfc10070#section-4) requires
this for client authentication and forbids the token endpoint URL as `aud`;
[FAPI 2.0 Security Profile §5.3.3.1](https://openid.net/specs/fapi-security-profile-2_0-final.html#section-5.3.3.1)
agrees. 4.x used `audience` if set and otherwise the request `address` (the
endpoint URL). There is no fallback any more.

```python
from py_identity_model import PrivateKeyJwt

# Before
private_key_jwt = PrivateKeyJwt(private_key=pem, algorithm="ES256")
private_key_jwt = PrivateKeyJwt(
    private_key=pem, algorithm="ES256", audience=token_endpoint
)

# After
private_key_jwt = PrivateKeyJwt(
    private_key=pem,
    algorithm="ES256",
    issuer=discovery.issuer,
)
```

Leaving out `issuer` raises `TypeError`. A `None` or empty value, one with
leading or trailing whitespace, or one that is not a `str` (for example a
list), raises
`ConfigurationException` when the `PrivateKeyJwt` is built. 4.x signed a
list into the assertion as a JSON array.

### FastAPI: `rp` is now `login`, `ws` is now `websocket` ([#1146](https://github.com/jamescrowley321/identity-model/issues/1146))

Two modules have new names. The old names are gone, with no alias.

| 4.x module | 5.0 module | Holds |
|---|---|---|
| `fastapi_identity_model.rp` | `fastapi_identity_model.login` | `build_oidc_router`, `oidc_public_paths` |
| `fastapi_identity_model.ws` | `fastapi_identity_model.websocket` | `build_ws_authenticator` |

Imports from the package root are unchanged. Change only imports, or patch
targets, that name a module.

Before:

```python
from fastapi_identity_model.rp import build_oidc_router
from fastapi_identity_model.ws import build_ws_authenticator
```

After:

```python
from fastapi_identity_model.login import build_oidc_router
from fastapi_identity_model.websocket import build_ws_authenticator

# or, unchanged:
from fastapi_identity_model import build_oidc_router, build_ws_authenticator
```

### FastAPI: `OIDCSettings.from_env` is a separate helper ([#899](https://github.com/jamescrowley321/identity-model/pull/899))

The FastAPI package reads no environment variables either. Use the helper,
which reads the same variables with the same `prefix` argument, or construct
`OIDCSettings` yourself.

Before:

```python
from fastapi_identity_model import OIDCSettings

settings = OIDCSettings.from_env()
```

After:

```python
from fastapi_identity_model.config_helpers import oidc_settings_from_env

settings = oidc_settings_from_env()        # OIDC_ISSUER, OIDC_CLIENT_ID, ...
settings = oidc_settings_from_env("APP_")  # APP_ISSUER, APP_CLIENT_ID, ...
```

HTTP settings for the FastAPI package come from a py-identity-model
`HTTPConfig` on an `AsyncHTTPClient`, passed as `http_client=` to
`TokenValidationMiddleware`, `build_oidc_router`, `build_ws_authenticator`
and `TokenManager`:

```python
from py_identity_model import HTTPConfig
from py_identity_model.aio import AsyncHTTPClient

http_client = AsyncHTTPClient(config=HTTPConfig(http_timeout=10.0))
app.include_router(build_oidc_router(settings, http_client=http_client), prefix="/auth")
```

fastapi-identity-model now requires `py-identity-model>=5.0.0,<6`.

### FastAPI: bound tokens are checked on every request ([#1021](https://github.com/jamescrowley321/identity-model/issues/1021))

`TokenValidationMiddleware` and `build_ws_authenticator` now check a token's
sender constraint (RFC 9449 §7.1, RFC 8705 §3). Unbound bearer tokens behave as
before.

- A DPoP-bound token (`cnf.jkt`) sent as `Bearer` is refused. Send it as
  `Authorization: DPoP <token>` with a `DPoP` proof for the request.
- A certificate-bound token (`cnf["x5t#S256"]`) is refused unless the
  middleware has a client certificate source: `OIDCSettings.client_certificate_header`
  (`OIDC_CLIENT_CERTIFICATE_HEADER`), or a `client_certificate` callable on
  `AuthOptions`. See the next section.

See [DPoP: FastAPI](api/dpop.md#fastapi) for `required_binding` and the
`DPoP` challenge.

### FastAPI: binding options are one `AuthOptions`, read from `OIDCSettings` ([#1064](https://github.com/jamescrowley321/identity-model/issues/1064))

`TokenValidationMiddleware` and `build_ws_authenticator` no longer take
`required_binding=`, `dpop=` or `client_certificate=`. Pass one frozen
`AuthOptions` as `options=` to both, so HTTP and WebSocket routes enforce the
same binding. New validation options are added to `AuthOptions`, not as
keyword arguments on either entry point.

Both entry points also take `settings=`. With `settings` and no `options`,
they use `AuthOptions.from_settings(settings)`, so `OIDCSettings.required_binding`
and `OIDC_REQUIRED_BINDING` take effect; in 4.x and earlier 5.0 builds the
setting was never read. `settings` also supplies `issuer`, `audience`
and (middleware only) `excluded_paths` when they are not passed.

Before:

```python
app.add_middleware(
    TokenValidationMiddleware,
    discovery_url=settings.discovery_url,
    audience=settings.audience,
    required_binding=settings.required_binding,
    dpop=DPoPVerificationOptions(replay_cache=replay_cache),
    client_certificate=client_certificate,
)
ws_auth = build_ws_authenticator(
    discovery_url=settings.discovery_url,
    audience=settings.audience,
    required_binding=settings.required_binding,
)
```

After:

```python
from fastapi_identity_model import AuthOptions

options = AuthOptions.from_settings(
    settings,
    dpop=DPoPVerificationOptions(replay_cache=replay_cache),
    client_certificate=client_certificate,  # or OIDC_CLIENT_CERTIFICATE_HEADER
)
app.add_middleware(TokenValidationMiddleware, settings=settings, options=options)
ws_auth = build_ws_authenticator(settings=settings, options=options)
```

- `issuer` is optional on both entry points; one of `issuer` or `settings`
  is required.
- Explicit `options` win over `settings`, but an `options` whose
  `required_binding` or `expected_origin` differs from a value `settings` sets
  raises `ValueError`. Build it with `AuthOptions.from_settings(settings, ...)`.
- `AuthOptions(required_binding=TokenBinding.MTLS)` without a
  `client_certificate` raises `ValueError`; before, every token was refused at
  request time.
- An `options` without `client_certificate` while
  `settings.client_certificate_header` is set also raises `ValueError`.
- The middleware attributes `required_binding`, `dpop` and
  `client_certificate` are removed; read `middleware.options` instead.
- `OIDCSettings` now validates at construction: `required_binding` is coerced
  with `TokenBinding(...)` (so `"dpop"` works and `"bearer"` raises), an
  invalid `expected_origin` raises `ValueError` (a default port such as `:443`
  is dropped; an internationalized host must be given in punycode), and so does a `client_certificate_header` that is not a valid
  HTTP header name (RFC 9110 token characters only).
- `client_certificate` receives the `Request` or the `WebSocket`
  (`starlette.requests.HTTPConnection`).
- New settings: `client_certificate_header` (`OIDC_CLIENT_CERTIFICATE_HEADER`)
  names a header holding the client certificate PEM, URL-decoded before use
  (nginx `$ssl_client_escaped_cert`). It must carry the leaf certificate
  only: a request carrying the header more than once, or a value with a comma
  or more than one PEM block (a folded header or a full chain, as some
  terminators send), gets no certificate. Use only a header your TLS
  terminator sets on every request and strips from client requests, and keep
  the app port unreachable except through it. `expected_origin`
  (`OIDC_EXPECTED_ORIGIN`) is described below.
- New, opt-in: `AuthOptions.expected_origin` (`scheme://host[:port]`). When
  set, a DPoP proof's `htu` is checked against that origin plus the request
  path and query, not the `Host` header. Unset, the origin still comes from
  the request, so a client that controls the `Host` header your app sees can
  get a proof minted for another origin past the `htu` check. Set it unless a
  trusted proxy pins `Host`.

### FastAPI: `WWW-Authenticate` challenges carry the RFC 6750 parameters ([#1136](https://github.com/jamescrowley321/identity-model/pull/1136))

RFC 6750 §3 requires every `Bearer` challenge to carry at least one
auth-param; 4.x sent a bare `WWW-Authenticate: Bearer`.

- No credentials, or an unsupported scheme: `401`, `Bearer realm="api"` (no
  `error`, RFC 6750 §3.1), or `DPoP algs="..."` with
  `required_binding=TokenBinding.DPOP`. Set `AuthOptions(realm=...)` to name the realm; it
  is then added to every challenge. A realm that would need escaping (`"`,
  `\`, non-ASCII or control characters) raises `ConfigurationException`.
- A malformed `Authorization` header with the `Bearer` or `DPoP` scheme
  (`Bearer`, `Bearer a b`): `400` with `error="invalid_request"`; it was a
  `401`.
- A rejected token: `401` with `error="invalid_token"`.
- A request sent with the `DPoP` scheme is challenged with `DPoP` (with
  `algs`) for every failure, not only binding failures (RFC 9449 §7.1).
- `require_scope` and `require_claim` answer `403` with
  `error="insufficient_scope"` (and `scope="<scope>"` for `require_scope`).
- `get_current_user`, `get_claims` and `get_token` send the same challenge as
  the middleware.
- `require_scope(scope)` raises `ConfigurationException` when `scope` is not a
  single RFC 6749 §3.3 scope-token (empty, contains a space, `"` or `\`).

### FastAPI: the login callback checks the RFC 9207 `iss` parameter ([#1136](https://github.com/jamescrowley321/identity-model/pull/1136))

`build_oidc_router`'s callback now validates the authorization response `iss`
parameter against the discovery `issuer` (simple string comparison, RFC 9207
§2.4):

- A present `iss` must equal the discovery `issuer` exactly, or the callback
  answers `400` "Authorization response issuer mismatch" and the code is not
  redeemed. A trailing-slash difference is a mismatch.
- When discovery advertises `authorization_response_iss_parameter_supported`,
  a callback without `iss` is rejected the same way.
- When it does not, a callback without `iss` is accepted as before.

### FastAPI: the RP and `TokenManager` check `token_type` ([#1136](https://github.com/jamescrowley321/identity-model/pull/1136))

RFC 6749 §7.1: a client MUST NOT use an access token whose type it does not
understand.

- `build_oidc_router` calls UserInfo only when the token response's
  `token_type` is `Bearer` (any case). Any other type skips UserInfo, and the
  login continues on the ID Token. With `store_tokens=True` the session's
  `tokens` now also holds `token_type`.
- `TokenManager.set_tokens` takes a required keyword `token_type` (`"Bearer"`,
  `"DPoP"`, any case, or an `AuthorizationScheme`). Read it back from
  `TokenManager.token_type` to build the `Authorization` header. A refreshed
  token keeps the type the token endpoint returns.

Before:

```python
tm.set_tokens(access_token=at, refresh_token=rt, expires_in=3600)
```

After:

```python
tm.set_tokens(access_token=at, refresh_token=rt, expires_in=3600, token_type="Bearer")
headers = {"Authorization": f"{tm.token_type.value} {await tm.get_access_token()}"}
```

### FastAPI: `TokenManager` errors are typed; ID Token outages are `502` ([#1136](https://github.com/jamescrowley321/identity-model/pull/1136))

- `TokenManager` raises `TokenManagerError` (a `PyIdentityModelException`)
  with `kind: TokenManagerErrorKind`: `NO_REFRESH_TOKEN`, `DISCOVERY_FAILED`,
  `REFRESH_FAILED` (`details["error"]` holds the token endpoint's error),
  `MISSING_ACCESS_TOKEN`, `UNSUPPORTED_TOKEN_TYPE`. Match on `kind`, not the
  message.
- In the login callback, a transport failure (connection error or timeout)
  fetching discovery or JWKS during ID Token validation answers `502`
  "Identity provider unavailable", and a
  `ConfigurationException` propagates (a `500`). Both were a `401` "ID token
  validation failed".

### DPoP: the replay cache is yours ([#1060](https://github.com/jamescrowley321/identity-model/issues/1060))

`DPoPVerificationOptions` now requires `replay_cache=`, and the process-wide
default replay cache is gone (`get_default_dpop_replay_cache` is removed). A
proof is recorded by the replay cache you pass, which the whole resource
server (or every process behind a load balancer) must share. Build it once:

```python
from py_identity_model import (
    DPoPVerificationOptions,
    InMemoryDPoPReplayCache,
    TokenValidationConfig,
)

dpop = DPoPVerificationOptions(replay_cache=InMemoryDPoPReplayCache())  # at startup
config = TokenValidationConfig(perform_disco=True, audience="api", dpop=dpop)
```

A common mistake: building the options (and so the cache) inside the request
handler. Each request then gets an empty cache, so every replay within the
proof window is accepted, with no error. Build them once at startup.

- A DPoP-bound access token with a proof and no `dpop` options
  (`TokenValidationConfig.dpop=None`, or `check_introspection_binding` without
  `dpop=`) now raises `ConfigurationException`. It used to be checked against
  the hidden process-wide cache. `TokenValidationConfig` with
  `required_binding=TokenBinding.DPOP` and no `dpop` raises it when built.
- A replay cache whose `check_and_store` does not take the four arguments
  below (a 4.x three-argument cache) is refused by `DPoPVerificationOptions`
  with `TypeError`.
- `verify_dpop_proof(proof, request, options)` takes `options` as a required
  argument, and `DPoPVerificationOptions` is keyword-only.
- `DPoPReplayCache.check_and_store(jkt, jti, expires_at, now)` takes the proof
  key's thumbprint, so one client's `jti` can never block another's, and
  returns a `DPoPReplayCheck` (`RECORDED`, `REPLAYED` or `FULL`). It no longer
  returns `bool` or raises `REPLAY_CACHE_FULL`; the verifier raises
  `DPoPValidationError` with `REPLAYED_JTI` or `REPLAY_CACHE_FULL` from the
  answer. A custom cache must be updated.
- For a store reached over the network, implement `AsyncDPoPReplayCache`
  (an `async def check_and_store`) and use the async validators
  (`py_identity_model.aio.validate_token`,
  `py_identity_model.aio.check_introspection_binding`,
  `py_identity_model.aio.verify_dpop_proof`). The sync validators refuse an
  async cache, or any cache that returns an awaitable, with
  `DPoPReplayCacheError` (a `ConfigurationException`).
- A cache answer that is not a `DPoPReplayCheck` raises `DPoPReplayCacheError`.
  The FastAPI middleware answers it with `500` (WebSocket close `1011`).
- `py_identity_model.aio.check_introspection_binding` and
  `py_identity_model.aio.verify_dpop_proof` are coroutines, like every `aio`
  function, and must be awaited. A call without `await` runs no check and
  raises nothing, so an inactive, unbound or replayed token is accepted:

  ```python
  from py_identity_model.aio import check_introspection_binding, verify_dpop_proof

  await check_introspection_binding(response, access_token, presentation, dpop=dpop)
  proof = await verify_dpop_proof(dpop_header, proof_request, dpop)

  # Wrong: returns an unawaited coroutine; nothing is checked.
  check_introspection_binding(response, access_token, presentation, dpop=dpop)
  ```

  Python only logs `RuntimeWarning: coroutine ... was never awaited`. A type
  checker catches a missing `await`: pyright's `reportUnusedCoroutine` and
  pyrefly's `unused-coroutine` are on by default; keep them on.
- The proof is recorded last, after the certificate binding check too, so a
  token refused for its certificate does not use up its proof.
- The FastAPI package keeps one default replay cache per process:
  `AuthOptions.dpop` (and `AuthOptions(dpop=None)`) defaults to options with
  an `InMemoryDPoPReplayCache` shared by every middleware and WebSocket
  authenticator built without explicit `dpop` options. Explicit
  `AuthOptions(dpop=...)` options use the cache you pass.
- `InMemoryDPoPReplayCache` copies (`copy.deepcopy`, `dataclasses.asdict`)
  are the same cache; pickling one raises `TypeError`.

## Models

### Request, options and result types are frozen and keyword-only ([#1128](https://github.com/jamescrowley321/identity-model/pull/1128))

Every request type (`DiscoveryDocumentRequest`, `JwksRequest`, every
`*TokenRequest`, `PushedAuthorizationRequest`, `UserInfoRequest`, the client
registration requests and the others), every response type, and these
configuration and value types are now `@dataclass(frozen=True, kw_only=True)`:

- `TokenValidationConfig`, `DiscoveryPolicy`, `SignedIntrospectionOptions`,
  `PrivateKeyJwt`, `MtlsClientAuth`, `RequestObjectKey`, `JsonWebKey`,
  `TokenPresentation`, `TrustScope`, `DPoPProofRequest`, `FAPI2ClientProfile`;
- the results `AuthorizeCallbackResponse`, `StateValidationResult`,
  `FAPIValidationResult`, `FAPIViolation`, `ConfigIssue` and `DPoPProof`;
- in fastapi-identity-model, `OIDCSettings` and `AuthOptions`.

Pass every field by name. A positional argument raises `TypeError`, so a field
added in a later release can never shift your arguments onto the wrong field.
Assigning a field raises `dataclasses.FrozenInstanceError`. For a request,
configuration or value type, use `dataclasses.replace`, which runs the type's
validation again on the copy; before, assigning a field skipped that
validation. Responses (`*Response` and `AuthorizeCallbackResponse`) are
read-only: `dataclasses.replace` raises on them, because reading a field that
does not apply to the outcome (`error` on a success, data fields on a failure)
raises.

`OIDCSettings.audience` is renamed `audience_override`, and
`OIDCSettings.expected_audience` is the only way to read the audience the
middleware checks: `audience_override`, or `client_id` when it is `None`. It
is worked out on read, so a copy with a new `client_id` follows it.

!!! warning "Security: update every `settings.audience` read"
    There is no `audience` attribute any more, so `settings.audience` raises
    `AttributeError` and `OIDCSettings(audience=...)` raises `TypeError`. This
    is deliberate: an unset audience would otherwise read as `None`, and
    passing `TokenValidationConfig(audience=None)` turns off `aud` enforcement
    for tokens that omit the claim. Replace each read with
    `settings.expected_audience`. An empty or non-string `audience_override`
    raises `ValueError`.

```python
# Before
config = TokenValidationConfig(True, None, "my-api")
config.leeway = 30

settings = OIDCSettings("https://op.example.com/.well-known/openid-configuration", "app")
settings.audience = "my-api"

# After
import dataclasses

config = TokenValidationConfig(perform_disco=True, audience="my-api")
config = dataclasses.replace(config, leeway=30)

settings = OIDCSettings(
    issuer="https://op.example.com",
    client_id="app",
    audience_override="my-api",
)
```

Values a frozen object holds are not copied. `AuthOptions.dpop` still refers to
the same replay cache, so every middleware and WebSocket authenticator built
from one `AuthOptions` shares it. List and dict fields, such as
`DiscoveryPolicy.additional_endpoint_base_addresses` or a response's `token`,
are not frozen themselves; replace the object rather than editing them.

`CacheCounters` stays mutable: it is a live, thread-safe tally that the caches
update.

### `MtlsClientAuth` takes `certificate_path` and `private_key_path` ([#1128](https://github.com/jamescrowley321/identity-model/pull/1128))

`MtlsClientAuth.certificate` and `MtlsClientAuth.private_key` are renamed to
`certificate_path` and `private_key_path`. They are filesystem paths to PEM
files, as before: the TLS layer loads them with
`ssl.SSLContext.load_cert_chain`. `PrivateKeyJwt.private_key` and
`RequestObjectKey.private_key` remain PEM content.

```python
# Before
MtlsClientAuth(certificate="/etc/client.crt", private_key="/etc/client.key")

# After
MtlsClientAuth(certificate_path="/etc/client.crt", private_key_path="/etc/client.key")
```

### `PushedAuthorizationRequest.redirect_uri` is required ([#1128](https://github.com/jamescrowley321/identity-model/pull/1128))

`redirect_uri` has no default. Leaving it out raises `TypeError` when you build
the request, instead of an error when it is sent. An empty `redirect_uri`
still raises `ValueError` when the request is prepared.

```python
PushedAuthorizationRequest(
    address=par_endpoint,
    client_id="my-client",
    redirect_uri="https://client.example.com/callback",
)
```

## Discovery

### Discovery takes the issuer, not the discovery URL ([#1128](https://github.com/jamescrowley321/identity-model/pull/1128), [#1154](https://github.com/jamescrowley321/identity-model/issues/1154))

Every discovery entry point takes the provider's issuer identifier, and the
library builds the discovery URL from it:

- `DiscoveryDocumentRequest(issuer=...)` replaces `address=`.
- `validate_token`, `validate_id_token` and `validate_logout_token` (sync and
  async) take `issuer` in place of `disco_doc_address`, in the same position.
- `process_jarm_response` takes a required `issuer`; `disco_doc_address` is
  removed. Without `jwks` it fetches the discovery document for `issuer`.
- `SignedIntrospectionOptions` takes a required `issuer`; `discovery_address`
  is removed. Without `jwks` it fetches the discovery document for `issuer`.
- FastAPI: `OIDCSettings.issuer` replaces `discovery_url`,
  `oidc_settings_from_env` reads `{prefix}ISSUER` instead of
  `{prefix}DISCOVERY_URL`, and `TokenValidationMiddleware`,
  `build_ws_authenticator` and `TokenManager` take `issuer=` instead of
  `discovery_url=`.

The URL follows OpenID Connect Discovery 1.0 §4.1 by default: a terminating
`/` is removed and `/.well-known/openid-configuration` is appended. For an
authorization server that publishes RFC 8414 metadata, set
`DiscoveryPolicy(location=DiscoveryLocation.OAUTH_AUTHORIZATION_SERVER)`:
`/.well-known/oauth-authorization-server` is inserted between the host and
the issuer's path (RFC 8414 §3.1).

An issuer that ends with a well-known path, has a query or fragment, has no
host or is not an HTTP(S) URL is a `ConfigurationException`, raised before
any request (`get_discovery_document` returns it as
`DiscoveryErrorKind.INVALID_CONFIGURATION`). Passing the old discovery URL
therefore fails at once.

`discovery_document_url` is no longer exported, and `parse_discovery_url` and
`DiscoveryEndpoint` are removed.

```python
# Before
claims = validate_token(
    token, config, "https://login.example.com/.well-known/openid-configuration"
)
disco = get_discovery_document(
    DiscoveryDocumentRequest(
        address="https://login.example.com/.well-known/openid-configuration"
    )
)

# After
claims = validate_token(token, config, "https://login.example.com")
disco = get_discovery_document(
    DiscoveryDocumentRequest(issuer="https://login.example.com")
)
```

For AWS Cognito, the issuer is the user pool's
`https://cognito-idp.<region>.amazonaws.com/<userPoolId>`.

### Every Discovery §3 REQUIRED field must be present ([#891](https://github.com/jamescrowley321/identity-model/pull/891))

A discovery document missing any of `issuer`, `authorization_endpoint`,
`token_endpoint`, `jwks_uri`, `response_types_supported`,
`subject_types_supported` or `id_token_signing_alg_values_supported` fails
with `DiscoveryErrorKind.MISSING_FIELDS`, and `missing_fields` lists every
missing name in spec order. A field counts as missing when it is absent or
falsy: `null`, `""`, `[]`, `false`, `0` or `{}`. A body that is valid JSON but
not an object (for example a top-level array) fails with
`DiscoveryErrorKind.INVALID_JSON`.

`DiscoveryPolicy.require_key_set` is removed; `jwks_uri` is always required.

Before:

```python
from py_identity_model import DiscoveryPolicy

policy = DiscoveryPolicy(require_key_set=False)
```

After:

```python
from py_identity_model import (
    DiscoveryDocumentRequest,
    DiscoveryErrorKind,
    DiscoveryPolicy,
    get_discovery_document,
)

disco = get_discovery_document(
    DiscoveryDocumentRequest(issuer=AUTHORITY, policy=DiscoveryPolicy())
)
if not disco.is_successful and disco.error_kind is DiscoveryErrorKind.MISSING_FIELDS:
    print(disco.missing_fields)  # e.g. ("jwks_uri",)
```

A missing `jwks_uri` now reports `Missing required parameters: jwks_uri`.

`DiscoveryPolicy` is keyword-only (see
[Request, options and result types are frozen and keyword-only](#request-options-and-result-types-are-frozen-and-keyword-only-1128)).
A call that passed `require_key_set` positionally raises `TypeError`: drop it
and pass the other fields by name.

```python
# Before
DiscoveryPolicy(True, True, True, True, True, ["https://login.example.com"])

# After
DiscoveryPolicy(additional_endpoint_base_addresses=["https://login.example.com"])
```

### FAPI 2.0: `response_types_supported` is required ([#877](https://github.com/jamescrowley321/identity-model/pull/877))

`validate_fapi_discovery` reports a violation when the document has no
`response_types_supported`. In 4.x it assumed `["code"]`. A missing
`id_token_signing_alg_values_supported` is still a violation, and the
message no longer mentions an `RS256` default. Both fields are REQUIRED
provider metadata (Discovery §3), so a document missing them also fails
`get_discovery_document` with `DiscoveryErrorKind.MISSING_FIELDS`.

### FAPI 2.0: absent capability metadata is a violation ([#949](https://github.com/jamescrowley321/identity-model/issues/949))

In 4.x, `validate_fapi_discovery` passed a document that did not mention a
capability FAPI 2.0 requires. In 5.0 each of these is a violation:

| Metadata | Violation when | Requirement |
|---|---|---|
| `code_challenge_methods_supported` | absent (RFC 8414 §2: no PKCE) or without `S256` | [FAPI 2.0 Security Profile §5.3.2.2](https://openid.net/specs/fapi-security-profile-2_0-final.html#section-5.3.2.2) |
| `pushed_authorization_request_endpoint` | absent, empty, or not a string (`true` used to pass, [#1068](https://github.com/jamescrowley321/identity-model/issues/1068)) | §5.3.2.2, RFC 9126 |
| `authorization_response_iss_parameter_supported` | absent or `false` | §5.3.2.2, RFC 9207 §3 |
| `dpop_signing_alg_values_supported`, `tls_client_certificate_bound_access_tokens` | neither a DPoP list with a FAPI algorithm (§5.4.1) nor `true` for MTLS | [§5.3.2.1](https://openid.net/specs/fapi-security-profile-2_0-final.html#section-5.3.2.1) |
| `token_endpoint_auth_signing_alg_values_supported` | `private_key_jwt` is offered and the list is absent or has no FAPI algorithm | [§5.4.1](https://openid.net/specs/fapi-security-profile-2_0-final.html#section-5.4.1) |

`FAPI2_ALLOWED_SIGNING_ALGORITHMS` now includes `EdDSA` (§5.4.1), for both
`validate_fapi_discovery` and `validate_fapi_authorization_request`.
`DiscoveryDocumentResponse` gains `dpop_signing_alg_values_supported`
(RFC 9449 §5.1). Only `grant_types_supported` and
`token_endpoint_auth_methods_supported` still take their RFC 8414 §2 default
when absent. A server that passed in 4.x without advertising these fields now
reports violations until its metadata advertises them. A metadata value
that is not an array of strings counts as advertising nothing.

### FAPI 2.0: a fail-closed client profile; validators take request objects ([#951](https://github.com/jamescrowley321/identity-model/issues/951))

`FAPI2ClientProfile` builds an immutable FAPI 2.0 client from
the authorization server's discovery document. It raises `FAPIProfileError`
(a `ConfigurationException` with a `violations` list) when the document fails
`validate_fapi_discovery`, when the client does not authenticate with
`private_key_jwt` or mTLS, or when the redirect URI is not `https` (an `http`
loopback URI is allowed with `native_app=True`). It refuses a
`PrivateKeyJwt` whose `issuer` is not the discovery issuer. Its request builders fix PAR, `response_type=code` and PKCE
`S256`, require a DPoP key for a DPoP-bound client whose algorithm the
server lists in `dpop_signing_alg_values_supported`, cap `nonce` at 64
characters, and raise on anything that would weaken the flow. The issuer and
every endpoint must be an `https` URL with a host.
`validate_callback_issuer` requires the RFC 9207 `iss` parameter, and
`signing_algorithms` is the list to pass when validating ID Tokens and JARM
responses.

```python
profile = FAPI2ClientProfile(
    discovery=discovery,
    client_id="fapi-client",
    redirect_uri="https://client.example.com/callback",
    client_auth=PrivateKeyJwt(
        private_key=pem, algorithm="ES256", issuer=discovery.issuer
    ),
)
dpop_key = generate_dpop_key("ES256")
par = push_authorization_request(
    profile.pushed_authorization_request(
        state=state, nonce=nonce, code_challenge=challenge, dpop_key=dpop_key
    )
)
redirect_to(profile.authorization_url(par.request_uri))
```

By default a `private_key_jwt` client's tokens are bound with DPoP and an mTLS
client's to its certificate. `sender_constraint` chooses the binding separately
([#1083](https://github.com/jamescrowley321/identity-model/issues/1083)):
`MtlsSenderConstraint(certificate_path=..., private_key_path=...)` gives a
`private_key_jwt` client certificate-bound tokens, and `DPoPSenderConstraint()`
gives an mTLS client DPoP-bound ones.

`validate_fapi_authorization_request` and `validate_fapi_client_config` now
check real objects instead of booleans:

```python
# Before
validate_fapi_authorization_request(
    response_type="code", code_challenge=challenge,
    code_challenge_method="S256", redirect_uri=uri, use_par=True,
    algorithm="ES256",
)
validate_fapi_client_config(auth_method="private_key_jwt", use_dpop=True)

# After
validate_fapi_authorization_request(par_request)  # a PushedAuthorizationRequest
validate_fapi_client_config(
    issuer=discovery.issuer,
    private_key_jwt=private_key_jwt,
    dpop_key=dpop_key,
)
```

The request validator now also checks the request's client authentication,
its DPoP key algorithm and its `nonce` length. The client validator reports
a `private_key_jwt` whose assertion `aud` would not be the issuer.

### FAPI 2.0: violations are typed ([#1059](https://github.com/jamescrowley321/identity-model/issues/1059))

`FAPIValidationResult.violations` and `FAPIProfileError.violations` were
`list[str]`. They are now `list[FAPIViolation]`: each has a `code` (a
`FAPIViolationCode`) and a `message`. Match on the code; the message is for
people and may change. Both also have `codes`, the codes in order.
`str(violation)` is the message, and `str(FAPIProfileError)` is unchanged.

```python
# Before
except FAPIProfileError as exc:
    if any(v.startswith("PKCE") for v in exc.violations):
        ...

# After
except FAPIProfileError as exc:
    if FAPIViolationCode.PKCE_METHOD_NOT_S256 in exc.codes:
        ...
```

### FAPI 2.0: frozen client-auth types and a separate signed PAR type ([#1061](https://github.com/jamescrowley321/identity-model/issues/1061))

`PrivateKeyJwt`, `MtlsClientAuth` and `RequestObjectKey` are frozen
dataclasses. Assigning a field raises `dataclasses.FrozenInstanceError`; use
`dataclasses.replace` to derive a changed copy. `FAPI2ClientProfile` now keeps
the objects you pass instead of copying them, and checks client
authentication and the request object key once, at construction.

A pushed authorization request sent as a signed request object is now a
`SignedPushedAuthorizationRequest`. `PushedAuthorizationRequest` no longer has
a `request` field, and the signed type has no fields for the authorization
parameters, because RFC 9126 §3 puts them inside the request object. A blank
`request` raises `ConfigurationException` instead of falling back to a plain
request. `push_authorization_request` takes either type, and
`FAPI2ClientProfile.pushed_authorization_request` returns the signed type when
the profile has a `request_object_key`.

```python
# Before
PushedAuthorizationRequest(
    address=par_endpoint, client_id=client_id, request=request_object,
    private_key_jwt=private_key_jwt,
)

# After
SignedPushedAuthorizationRequest(
    address=par_endpoint, client_id=client_id, request=request_object,
    private_key_jwt=private_key_jwt,
)
```

`validate_fapi_authorization_request` accepts a
`SignedPushedAuthorizationRequest` and checks the request object's claims
(`response_type`, PKCE, `nonce`, `redirect_uri`), its header `alg` (FAPI 2.0
Security Profile §5.4.1), that `exp - nbf` is at most 3600 seconds (FAPI
2.0 Message Signing §5.3.2), and that its `client_id` and `iss` match the
request's `client_id` (RFC 9101). An encrypted request object is reported as
a violation, because its claims cannot be read. These carry the codes
`REQUEST_OBJECT_INVALID`, `REQUEST_OBJECT_ENCRYPTED`,
`REQUEST_OBJECT_CLIENT_ID_MISMATCH`, `REQUEST_OBJECT_ISSUER_MISMATCH`,
`REQUEST_OBJECT_LIFETIME_INVALID` and `NONCE_INVALID`. Before, it read only the plain fields and
reported violations for compliant signed requests
([#1016](https://github.com/jamescrowley321/identity-model/issues/1016)). It
does not verify the request object's signature or `aud`.

### FAPI 2.0: signing keys are checked, not just algorithms ([#1124](https://github.com/jamescrowley321/identity-model/pull/1124))

`validate_fapi_client_config`, `validate_fapi_authorization_request` and
`FAPI2ClientProfile` now check the `PrivateKeyJwt` key, and
`FAPI2ClientProfile` the `RequestObjectKey` key, against
[FAPI 2.0 Security Profile §5.4.1](https://openid.net/specs/fapi-security-profile-2_0-final.html#section-5.4.1):
PS256, ES256 or EdDSA "using the Ed25519 variant", and RSA keys of at least
2048 bits. An Ed448 key with `EdDSA` or an RSA key under 2048 bits is a
`FAPIViolationCode.KEY_NOT_ALLOWED` violation, so a profile built with one
raises `FAPIProfileError`. 4.x reported such clients as compliant.

### The issuer must match the configured issuer exactly ([#842](https://github.com/jamescrowley321/identity-model/pull/842), [#1154](https://github.com/jamescrowley321/identity-model/issues/1154))

The document's `issuer` must be identical to the issuer you configured (OIDC
Discovery 1.0 §4.3, RFC 8414 §3.3), compared character for character with no
normalization. Otherwise discovery fails with
`DiscoveryErrorKind.ISSUER_MISMATCH` (`DiscoveryIssuerMismatchError`, with
`requested` and `returned`). Host case, an explicit port, the path and a
trailing slash all count: `https://login.example.com` and
`https://login.example.com/` are different issuers. Both are fetched from
`https://login.example.com/.well-known/openid-configuration`, and only the one
the document names is accepted. No `DiscoveryPolicy` setting turns this off.
The same issuer is the one an ID Token's `iss` must equal.

Before (accepted in 4.x):

```python
# The provider's document says "issuer": "https://login.example.com/"
disco = get_discovery_document(
    DiscoveryDocumentRequest(address="https://LOGIN.example.com:443")
)
```

After:

```python
disco = get_discovery_document(
    DiscoveryDocumentRequest(issuer="https://login.example.com/")
)
```

Use the issuer exactly as your provider publishes it in its discovery
document. If you call `process_discovery_response`
(`py_identity_model.core.discovery_logic`) or
`validate_and_parse_discovery_response`
(`py_identity_model.core.response_processors`) directly, both take a required
keyword-only `requested_issuer`:

```python
from py_identity_model.core.discovery_logic import process_discovery_response

disco = process_discovery_response(
    response, policy, requested_issuer="https://login.example.com"
)
```

The endpoint-authority check allows the issuer's scheme and host,
`DiscoveryPolicy.authority` when set, and
`DiscoveryPolicy.additional_endpoint_base_addresses`.

## OAuth requests

### Authorization code and refresh token requests are sent once

`request_authorization_code_token` and `refresh_token` (sync and async) no
longer retry on `429`, `5xx` or transport errors. The authorization code is
single-use (RFC 6749 §4.1.2: "The client MUST NOT use the authorization code
more than once"), and a rotating refresh token is too: if a request reached
the server and only its response was lost, a retry presents a used credential,
the server refuses it and may revoke the tokens it already issued. A failure
now comes back as an unsuccessful response on the first attempt; start a new
login, or retry the refresh yourself only when you know the request was not
processed.

The single `use_dpop_nonce` retry (RFC 9449 §8) is kept: the server refused the
first request before using the credential. Client credentials, token
exchange, PAR and the other calls still retry with backoff.

### Device token polling is one request per call

`poll_device_token` (sync and async) sends one request and never retries it.
In 4.x it retried after 1 s and 2 s, faster than the polling interval RFC 8628
§3.5 requires. Your polling loop sets the rate:

```python
interval = auth_response.interval or 5  # RFC 8628 §3.5 default
while True:
    time.sleep(interval)
    poll = poll_device_token(token_request)
    if poll.is_successful:
        break
    if poll.error_code == "authorization_pending":
        continue
    if poll.error_code == "slow_down":
        interval += 5  # for this and every later poll
        continue
    raise RuntimeError(poll.error)  # any other error: stop polling
```

### A token response must carry `access_token` and `token_type`

RFC 6749 §5.1 makes both REQUIRED, and §7.1 says the client "MUST NOT use an
access token if it does not understand the token type". The client
credentials, authorization code and refresh token calls now fail a `2xx`
response that is not a JSON object with non-empty string `access_token` and
`token_type` members, with `error_kind` `TokenErrorKind.INVALID_TOKEN_RESPONSE`.
In 4.x `{}` was a successful response. `ClientCredentialsTokenResponse` gains
the `error_kind` field. On the authorization code and refresh token responses
a JSON object body is kept on `rejected_token`, so a rotated refresh token is
not lost. The value of `token_type` is not checked here; compare
it with the types you support before using the token.

### A token exchange response must carry `issued_token_type` ([#1232](https://github.com/jamescrowley321/identity-model/issues/1232))

RFC 8693 §2.2.1 makes `issued_token_type` REQUIRED in a successful token
exchange response. `exchange_token` (sync and async) now fails a `2xx`
response whose `issued_token_type` is missing, `null`, empty or not a string,
alongside the `access_token` and `token_type` checks it already made. The
failed `TokenExchangeResponse` lists the missing members in `error` and has
`error_kind` `TokenErrorKind.INVALID_TOKEN_RESPONSE`, as does a `2xx` body
that is not a JSON object. In 4.x such a response was successful with
`issued_token_type` `None`. `TokenExchangeResponse` gains the `error_kind`
field (`None` on an OAuth error response). A successful response's
`issued_token_type` is always a non-empty string.

### Public clients must send a `code_verifier`

RFC 9700 §2.1.1: "Public clients MUST use PKCE". An authorization code
redemption whose client authenticates with `ClientAuthMethod.NONE` (no secret,
no `private_key_jwt`, no mTLS, or `client_auth_method=ClientAuthMethod.NONE`)
and has no non-empty `code_verifier` is refused before anything is sent:
`request_authorization_code_token` raises `ProtocolParameterError` ("a public
client must send a code_verifier (PKCE)") with reason `PKCE_REQUIRED`. An empty `client_secret` counts as no
secret. Confidential clients are unchanged.

```python
verifier, challenge = generate_pkce_pair()
# send code_challenge=challenge, code_challenge_method="S256" when authorizing
response = request_authorization_code_token(
    AuthorizationCodeTokenRequest(
        address=token_endpoint,
        client_id="public-app",
        code=code,
        redirect_uri=REDIRECT_URI,
        code_verifier=verifier,
    )
)
```

### An empty `code`, `token` or `client_id` is refused before the request ([#1229](https://github.com/jamescrowley321/identity-model/issues/1229))

RFC 6749 §3.2: "Parameters sent without a value MUST be treated as if they
were omitted from the request." An empty value of a REQUIRED parameter is a
missing one, so it raises `InvalidArgumentError` (`InvalidArgumentKind.MISSING`,
a `ConfigurationException`) and nothing is sent:

- `AuthorizationCodeTokenRequest(code="")` (RFC 6749 §4.1.3),
  `TokenIntrospectionRequest(token="")` (RFC 7662 §2.1) and
  `TokenRevocationRequest(token="")` (RFC 7009 §2.1) raise when the request is
  built.
- An empty `client_id` (RFC 6749 §2.3.1) raises from every client-authenticating
  call, sync and async: client credentials, authorization code, refresh, token
  exchange, device authorization and polling, PAR, introspection and
  revocation.

In 4.x `code=""` and `token=""` were sent as `code=` and `token=`, and an empty
`client_id` was sent as an HTTP Basic user name or a `client_id=` body
parameter. Token exchange already refused an empty `client_id`, but as an
unsuccessful response carrying a `ValueError` message; it now raises the same
typed error.

### `redirect_uri` and `resource` must be absolute URIs without a fragment

RFC 6749 §3.1.2 and RFC 8707 §2 require both to be absolute URIs (RFC 3986
§4.3) with no fragment component. `build_authorization_url` raises
`ProtocolParameterError` (reason `NOT_ABSOLUTE_URI` or `URI_HAS_FRAGMENT`) for
its `redirect_uri` and for a `resource` passed as an extra parameter. PAR
(`redirect_uri`) and token exchange (`resource`) raise the same error before
anything is sent. In 4.x `redirect_uri="cb#frag"` was
sent as is. A query component is still allowed.

### The authorization endpoint's query may not repeat a request parameter ([#1004](https://github.com/jamescrowley321/identity-model/issues/1004))

[RFC 6749 §3.1](https://www.rfc-editor.org/rfc/rfc6749#section-3.1): "Request
and response parameters MUST NOT be included more than once."
`build_authorization_url` raises `ValueError` when the query of
`authorization_endpoint` already names a parameter the request sets: any of
`client_id`, `redirect_uri`, `scope`, `response_type`, `state`, `nonce`,
`code_challenge`, `code_challenge_method` (even one you don't pass), or the
name of an extra parameter. Names are compared after percent-decoding. In 4.x
`build_authorization_url("https://op/authorize?state=old", ..., state="new")`
sent `state` twice. Other endpoint query parameters (`?tenant=a`) are kept.

### `response_mode=query` is rejected for front-channel tokens

OAuth 2.0 Multiple Response Type Encoding Practices §3 and §5: for response
types that return a `token` or `id_token` from the authorization endpoint,
"the query encoding MUST NOT be used". `build_authorization_url` raises
`ProtocolParameterError` (reason `QUERY_RESPONSE_MODE_FORBIDDEN`, parameter
`response_mode`) when `response_mode="query"` is passed with a `response_type`
containing `token` or `id_token`. In 4.x the URL was built. Use
`response_mode="fragment"` (the default for these types) or `"form_post"`.

### A client update leaves out server-issued fields and keeps its `client_id`

RFC 7592 §2.2: the update request "MUST NOT include the
`registration_access_token`, `registration_client_uri`,
`client_secret_expires_at`, or `client_id_issued_at` fields", and its
`client_id` "MUST be the same as its currently issued client identifier".
`update_client` now drops those four fields from `extra_metadata`, so the
metadata of a read response can be passed back as is. When `extra_metadata`
has a `client_id` key with any other value (including `None`), it sends
nothing and raises `ProtocolParameterError` with reason
`CLIENT_ID_MISMATCH`. In 4.x both reached the server.

## DPoP client

### A refused Bearer answer keeps its tokens; the opt-in needs a key ([#1063](https://github.com/jamescrowley321/identity-model/issues/1063))

`require_dpop_token_type` stays opt-in and off by default. RFC 9449 §5 leaves
the choice to the application: when the response carries a `token_type` other
than `DPoP`, the client "MUST discard the response in this case if this
protection is deemed important for the security of the application;
otherwise, the client may continue as in a regular OAuth interaction."
`FAPI2ClientProfile` sets it on every DPoP-bound token request, because FAPI
2.0 requires sender-constrained access tokens (Security Profile §5.3.2.1).

Two things change:

- A response refused with `TokenErrorKind.DPOP_TOKEN_TYPE_MISMATCH` keeps the
  tokens the server issued on the new `rejected_token` field, so a rotated
  refresh token is not lost and the Bearer tokens can still be revoked.
  `token` stays guarded on a failed response, and `repr` redacts
  `rejected_token`.
- `require_dpop_token_type=True` without a `dpop_key` raises `InvalidArgumentError`
  when the request is built. In 4.x it failed every response.

```python
response = refresh_token(
    RefreshTokenRequest(..., dpop_key=key, require_dpop_token_type=True)
)
if response.error_kind is TokenErrorKind.DPOP_TOKEN_TYPE_MISMATCH:
    revoke_or_store(response.rejected_token)
```

### Load a stored DPoP key; algorithms are a `DPoPAlgorithm` ([#1063](https://github.com/jamescrowley321/identity-model/issues/1063))

`DPoPKey.from_pem(pem, algorithm)` and `DPoPKey.from_jwk(jwk, algorithm=None)`
load an existing private key, so tokens bound to it stay usable across
restarts. Both refuse a key the algorithm cannot sign with.

`DPoPKey.algorithm` now returns a `DPoPAlgorithm`. It is a `StrEnum`, so it
still compares equal to `"ES256"` and the other strings, and
`generate_dpop_key("ES256")` keeps working.

### Each retry attempt mints a fresh DPoP proof ([#1019](https://github.com/jamescrowley321/identity-model/issues/1019))

The client credentials and PAR calls now build the request, including the
DPoP proof and any `private_key_jwt` assertion, on every `429`/`5xx` backoff
attempt. A server that remembers `jti` values (RFC 9449 §11.1) no longer
rejects the retry as a replay. No API change. (The authorization code and
refresh token calls are not retried; see
[OAuth requests](#authorization-code-and-refresh-token-requests-are-sent-once).)

### The server's `DPoP-Nonce` is used in the next proof

RFC 9449 §8.2: "The client MUST use the new nonce value supplied for the next
token request and for all subsequent token requests until the authorization
server supplies a new nonce." In 4.x a nonce sent on a `200` response was
dropped, and a nonce from a `use_dpop_nonce` challenge was used only for that
call's retry. Now a `DPoPKey` remembers the latest `DPoP-Nonce` each server
(scheme, host and port) and role sent, on any response, and the token, PAR
and UserInfo calls put it in their next proof to that server. A resource
server's nonce is never sent to the authorization server, even on a shared
origin (§9). `DPoPKey.nonce_for(uri, resource_server=...)` returns the nonce
for a server. No code change is needed.

## Access token validation

### A bound access token without a presentation is rejected ([#1062](https://github.com/jamescrowley321/identity-model/issues/1062))

In 4.x, `validate_token` without `presentation=` skipped the sender-constraint
check, so a DPoP-bound or certificate-bound access token was accepted as a
plain bearer token. 5.0 rejects it, whatever `required_binding` is: a resource server "MUST
reject a DPoP-bound access token received as a bearer token" (RFC 9449 §7.2),
and a certificate-bound token is valid only with the certificate it is bound
to (RFC 8705 §3).

- A token with `cnf.jkt` raises `DPoPValidationError` with kind
  `PROOF_REQUIRED`.
- A token with `cnf["x5t#S256"]` raises `CertificateBindingError`.
- An unbound token is accepted as before, unless `required_binding` is `DPOP`
  or `MTLS` (still a `ConfigurationException` without `presentation=`).

To accept a bound token, pass how it arrived, with the scheme from the
request's `Authorization` header:

```python
scheme, _, access_token = request.headers["Authorization"].partition(" ")
claims = validate_token(
    access_token,
    config,
    issuer,
    presentation=TokenPresentation(
        scheme=(
            AuthorizationScheme.DPOP
            if scheme.lower() == "dpop"
            else AuthorizationScheme.BEARER
        ),
        method=request.method,
        url="https://api.example.com/orders",
        dpop_proof=request.headers.get("DPoP"),  # for cnf.jkt
        client_certificate=client_certificate,  # for cnf["x5t#S256"], from mTLS
    ),
)
```

The check applies to access tokens only: `validate_token`, and the FastAPI
middleware and WebSocket authenticator, which already pass a presentation (see
[DPoP](api/dpop.md)). `validate_id_token` and `validate_logout_token` do not run
it, so an ID Token or Logout Token carrying `cnf` still validates: neither
arrives with a presentation (OIDC Core §3.1.3.7, Back-Channel Logout §2.6).
Validate those tokens with their own functions, not `validate_token`.

The FastAPI `build_oidc_router` callback now validates the ID Token with
`validate_id_token` instead of `validate_token`, so it also applies the ID
Token profile (required `sub`, no untrusted additional audience, OIDC Core
§3.1.3.7). An ID Token whose `aud` lists anything besides `client_id` now
fails the login with a 401. If your provider issues multi-audience ID Tokens,
list the extra audiences in `OIDCSettings.trusted_audiences`
(`OIDC_TRUSTED_AUDIENCES`, comma-separated)
([#1099](https://github.com/jamescrowley321/identity-model/issues/1099)).
Whenever you set `OIDC_TRUSTED_AUDIENCES`, also set `OIDC_VALIDATE_AZP=true`
(`validate_azp=True`), so the token must name your client in `azp`; without
it, an ID Token issued to another client that also lists yours in `aud` logs
in. The `azp` check stays off by default because §3.1.3.7 makes it a SHOULD:

```python
settings = OIDCSettings(
    issuer=ISSUER,
    client_id="my-client",
    redirect_uri=REDIRECT_URI,
    trusted_audiences=["https://api.example.com"],
    validate_azp=True,
)
```

### A JWT whose `typ` names another kind is not an access token ([#1156](https://github.com/jamescrowley321/identity-model/issues/1156))

In 4.x, `validate_token` ignored the `typ` header, so a signed introspection
response or a Logout Token that the issuer signed for your audience was
accepted as an access token. 5.0 rejects a `typ` of `token-introspection+jwt`,
`logout+jwt`, `secevent+jwt`, `dpop+jwt`, `oauth-authz-req+jwt` or
`client-authentication+jwt` (case-insensitive, with or without the
`application/` prefix) with `AccessTokenTypeError`, a
`TokenValidationException` whose `kind` names the type: resource servers "MUST
therefore check the typ JWT header value of received JWT-encoded access
tokens" (RFC 9701 §8.1). Access tokens with `typ` `at+jwt` or `JWT`, or with
no `typ`, are accepted as before. The FastAPI middleware answers these
tokens with `401`.

### Validators refuse a token whose `typ` or `events` names another kind ([#1371](https://github.com/jamescrowley321/identity-model/issues/1371))

One issuer signs ID Tokens, Logout Tokens and access tokens with the same keys,
and RFC 8725 §3.12 says their validation rules "MUST be written such that they
are mutually exclusive". In 4.x they were not. In 5.0, sync and async:

| Function | Now also refuses | Exception |
|---|---|---|
| `validate_id_token` | A `typ` of `at+jwt`, `logout+jwt` or another kind in the section above, and any Logout Token (recognised by its `events` claim) | `IdTokenValidationException` |
| `validate_logout_token` | The same `typ` values, except `logout+jwt` | `LogoutTokenValidationException` |
| `validate_token` | A Logout Token whose `typ` does not say it is one | `TokenValidationException` |

Each has the `validation_kind` `TokenValidationErrorKind.TOKEN_TYPE`, and
`AccessTokenTypeError` now has it too. ID Tokens and Logout Tokens with `typ`
`JWT`, an unknown `typ` or none are accepted as before.

These checks see only what the token says about itself. An ID Token and an
access token that both have `typ` `JWT` look alike to them, so keep a separate
audience for your API. An access token with `typ` `JWT` whose `aud` is your
`client_id` passes `validate_id_token` when you expect no nonce.

No code change is needed when each function gets its own kind of token. If you
passed an access token to `validate_id_token`, call `validate_token`. If your
provider sends a wrong `typ`, turn the checks off for that provider:

```python
config = TokenValidationConfig(
    perform_disco=True,
    audience=CLIENT_ID,
    issuer=ISSUER,
    check_token_kind=False,  # a token of another kind is then accepted
)
```

`check_token_kind` must be a `bool`; `None` raises `ConfigurationException`.
The `fastapi-identity-model` package does not expose it: its middleware and
login always run the checks.

### Access tokens require `exp` and `iat` ([#1127](https://github.com/jamescrowley321/identity-model/issues/1127))

`validate_token` validates JWT access tokens, and RFC 9068 §2.2 makes `exp`
and `iat` REQUIRED in them. 5.0 rejects an access token missing either with a
`TokenValidationException` whose `validation_kind` is
`TokenValidationErrorKind.EXPIRATION` (`exp`) or `ISSUED_AT` (`iat`). This
happens in discovery and manual mode, and no `options` value removes it: a
`require` list can only add claims. In 4.x both were checked only when present,
so a validly signed token without them was accepted. The FastAPI middleware
answers such tokens with `401`.

```python
from py_identity_model import TokenValidationErrorKind, TokenValidationException

try:
    claims = validate_token(access_token, validation_config, ISSUER)
except TokenValidationException as exc:
    if exc.validation_kind in (
        TokenValidationErrorKind.EXPIRATION,
        TokenValidationErrorKind.ISSUED_AT,
    ):
        ...  # missing or expired exp, missing iat
    raise
```

Go `jwt.Validate` and Rust `validate_token*` already required both, and Rust's
`ValidationOptionsBuilder::require_exp` is removed, so no option drops `exp`.
Generic JWT decoding outside the access-token profile keeps `exp` and `iat`
optional: `decode_and_validate_jwt` (`py_identity_model.core`), which JARM and
signed introspection use and which verifies a signed UserInfo response (see
[UserInfo](#userinfo)).

### Check the introspected `cnf` of an opaque token ([#1094](https://github.com/jamescrowley321/identity-model/issues/1094))

A resource server that authorizes opaque tokens through `introspect_token`
learns the token's binding from the response's `cnf` (RFC 9449 §6.2, RFC 8705
§3.2). 4.x never checked it, so a DPoP-bound or certificate-bound opaque token
was accepted as a bearer token. Call `check_introspection_binding` after
introspecting. It has the rules and errors of `validate_token`: a token with
`cnf.jkt` and no presentation raises `DPoPValidationError` (`PROOF_REQUIRED`), a
token with `cnf["x5t#S256"]` raises `CertificateBindingError` unless the bound
certificate is presented, and an unbound token passes. It fails closed: a
failed introspection, or a token that "is not active" (RFC 7662 §2.2), raises
`IntrospectedTokenError` (kind `INTROSPECTION_FAILED` / `INACTIVE`), so a
normal return means the token is active and correctly bound.

```python
response = introspect_token(request)
check_introspection_binding(  # raises unless active and correctly bound
    response,
    access_token,
    presentation,  # a TokenPresentation, see Token Introspection
)
```

`introspect_token` does not run the check; see
[Token Introspection](api/introspection.md#sender-constrained-opaque-tokens).

### Certificate binding errors have a kind; a bad presentation is a `ConfigurationException` ([#1059](https://github.com/jamescrowley321/identity-model/issues/1059))

`CertificateBindingError` now takes a `CertificateBindingErrorKind` and has a
`kind`: `NOT_BOUND`, `INVALID_THUMBPRINT`, `MISMATCH`, `CERTIFICATE_REQUIRED`
or `INVALID_CERTIFICATE`. The message is fixed per kind, so match on `kind`,
not on the text. `CertificateBindingError(message)` no longer works; raise it
with a kind.

`check_token_binding`, `check_introspection_binding` and `validate_token`
raised a bare `ValueError` when a DPoP proof had to be checked but
`presentation.method` or `presentation.url` was missing, or the URL was not an
absolute http(s) URI. They now raise `ConfigurationException`, as they already
did for `required_binding` without a presentation. Treat it as a server fault
in your own handler, not as a bad token: it is a `PyIdentityModelException`, so
a broad `except PyIdentityModelException` that answers 401 would hide it. The
FastAPI middleware and WebSocket authenticator build the presentation from the
request's absolute URL and method, so they never hit this.

### Signed introspection gets its keys from discovery ([#1067](https://github.com/jamescrowley321/identity-model/issues/1067))

Signed introspection responses (RFC 9701) are new in 5.0.
`SignedIntrospectionOptions` takes a required `issuer` and an optional
`jwks`; an empty `issuer`, or `discovery_policy` with `jwks`, raises
`InvalidArgumentError`.

- **Discovery mode** (no `jwks`, recommended): the keys and algorithms come
  from the discovery document for `issuer`. The keys go through the
  validation cache, and an unknown `kid` refreshes them once, so the
  authorization server can rotate keys. `introspect_token` takes
  `cache=` (keyword-only) for an injected `ValidationCache` /
  `AsyncValidationCache`. A discovery document or JWK Set that can't be
  fetched fails the call with `error_kind=None`.
- **Manual mode** (`jwks=`): the keys are fixed and never refreshed.
- **Algorithms.** With `algorithms=None`, discovery mode allows the
  `introspection_signing_alg_values_supported` algorithms that are in
  `DEFAULT_ALLOWED_ALGORITHMS` (all of them if nothing is advertised; none if
  the value is not a list). An explicit `algorithms` replaces that.
- **`leeway=`** (seconds, keyword-only) tolerates clock skew in `iat`. The
  default is none.
- **`TokenIntrospectionResponse.jwt_claims`** holds the verified claims of the
  response JWT (`iss`, `aud`, `iat`, ...) without `token_introspection`. It is
  `None` for a plain JSON response.

```python
from py_identity_model import SignedIntrospectionOptions

signed = SignedIntrospectionOptions(issuer=ISSUER)
```

## ID Token validation

### Untrusted additional audiences are rejected ([#881](https://github.com/jamescrowley321/identity-model/pull/881))

`validate_id_token` and `validate_id_token_claims` reject an ID Token whose
`aud` contains any value other than your `client_id`, unless you list it in
the new `trusted_audiences=` argument (OIDC Core §3.1.3.7 step 3). The error is
`UntrustedAudienceException`, a subclass of `IdTokenValidationException`,
with the rejected values in `details["untrusted_audiences"]`. The list only
adds trusted audiences; it cannot turn the check off. Without a `client_id`
and without the list, every audience is untrusted.

Before:

```python
claims = validate_id_token(
    id_token,
    TokenValidationConfig(perform_disco=True, audience=CLIENT_ID, issuer=ISSUER),
    disco_doc_address=DISCOVERY_URL,
    nonce=expected_nonce,
)
```

After, for a token with `"aud": [CLIENT_ID, "https://api.example.com"]`:

```python
claims = validate_id_token(
    id_token,
    TokenValidationConfig(perform_disco=True, audience=CLIENT_ID, issuer=ISSUER),
    issuer=ISSUER,
    nonce=expected_nonce,
    trusted_audiences=["https://api.example.com"],
)
```

`trusted_audiences` must be an iterable of strings. A bare string raises
`ConfigurationException` instead of being read as a set of characters:

```python
validate_id_token(..., trusted_audiences="https://api.example.com")    # ConfigurationException
validate_id_token(..., trusted_audiences=["https://api.example.com"])  # OK
```

### An ID Token without `aud` is rejected ([#881](https://github.com/jamescrowley321/identity-model/pull/881))

`aud` is REQUIRED in an ID Token (OIDC Core §2). A token whose `aud` is
absent, `null`, an empty array or only empty strings now raises
`IdTokenValidationException` ("ID token missing required 'aud' claim"),
whether or not a `client_id` is set. In 4.x, `validate_id_token_claims`
called without a `client_id` accepted such a token.

```python
from py_identity_model import IdTokenValidationException
from py_identity_model.core.id_token_logic import validate_id_token_claims

claims = {"iss": ISSUER, "sub": "248289761001", "iat": 1699999900, "exp": 1700003600}

try:
    validate_id_token_claims(claims, "RS256", nonce=None)  # accepted in 4.x
except IdTokenValidationException:
    ...  # 5.0: no aud
```

### `azp` rules are opt-in ([#885](https://github.com/jamescrowley321/identity-model/pull/885))

`validate_id_token` and `validate_id_token_claims` no longer check `azp` by
default. OIDC Core 1.0 errata set 2 makes neither rule a MUST, and §2 tells
relying parties that use no extensions to ignore `azp`. Pass
`validate_azp=True` to keep rejecting multi-audience tokens without `azp` and
tokens whose `azp` is not your `client_id`.

Before:

```python
claims = validate_id_token(
    id_token, validation_config, disco_doc_address=DISCOVERY_URL, nonce=expected_nonce
)
```

After, keeping the 4.x behaviour:

```python
claims = validate_id_token(
    id_token,
    validation_config,
    issuer=ISSUER,
    nonce=expected_nonce,
    validate_azp=True,
)
```

### `validate_azp=True` requires a `client_id` ([#930](https://github.com/jamescrowley321/identity-model/issues/930))

`validate_azp=True` without a `client_id` used to compare `azp` against
nothing: a multi-audience token still needed an `azp`, but any `azp` value was
accepted. It now raises `AzpRequiresClientIdError`, a `ConfigurationException`,
before any discovery or JWKS request and whatever the token carries. Set
`token_validation_config.audience` to your `client_id` (or pass `client_id=`
to `validate_id_token_claims`).

Before:

```python
config = TokenValidationConfig(perform_disco=True, issuer=ISSUER)
claims = validate_id_token(
    id_token,
    config,
    disco_doc_address=DISCOVERY_URL,
    nonce=expected_nonce,
    validate_azp=True,
)
```

After:

```python
config = TokenValidationConfig(perform_disco=True, issuer=ISSUER, audience=CLIENT_ID)
claims = validate_id_token(
    id_token,
    config,
    issuer=ISSUER,
    nonce=expected_nonce,
    validate_azp=True,
)
```

### An empty `client_id` means no `client_id` ([#1065](https://github.com/jamescrowley321/identity-model/issues/1065))

`client_id=""` (or `TokenValidationConfig(audience="")` with
`validate_id_token`) is now the same as passing no `client_id`, as in the Go
library. In 4.x it counted as configured:

- `validate_azp=True` with `client_id=""` now raises
  `AzpRequiresClientIdError`.
- `""` is no longer a configured audience, so `validate_id_token` rejects any
  token with an `aud` claim with `InvalidAudienceException`, exactly as with
  no `client_id`. In 4.x a token whose `aud` listed `""` was accepted.
- In `validate_id_token_claims`, `client_id=""` no longer makes `""` a trusted
  audience: a token whose `aud` lists `""` is rejected with
  `UntrustedAudienceException` unless `""` is listed in `trusted_audiences`.

This applies to `validate_id_token` only. `validate_token` still treats
`audience=""` as a configured audience, so a token with no `aud` is rejected;
unsetting it there would turn the `aud` check off.

Pass your real `client_id`.

### `nonce` is a required argument ([#1132](https://github.com/jamescrowley321/identity-model/pull/1132))

`validate_id_token` (sync and async) and `validate_id_token_claims` take a
required keyword `nonce: str | RefreshNonce | None`. In 4.x leaving it out
skipped the check, so a token carrying a `nonce` was accepted unchecked.

- A string, the `nonce` you sent on the authorization request: the token's
  `nonce` MUST be present and equal it (OIDC Core §3.1.3.7 step 11, §3.2.2.11
  step 2).
- `None`, when you sent none: a token that carries a `nonce` raises
  `IdTokenNonceError` (an `IdTokenValidationException`), because §2 requires a
  present `nonce` to equal the value sent, and none was.
- `nonce=""` raises `ConfigurationException`, as does `RefreshNonce("")`: an
  empty string is not a nonce that was sent. Pass `None` instead.
- `RefreshNonce(original)`, for an ID Token returned by a token refresh: the
  `nonce` may be absent, and if present MUST equal `original`, the nonce of the
  ID Token from the original authentication (§12.2). Passing the original
  nonce as a plain string would reject a refreshed token that omits it, as
  §12.2 recommends.

Before:

```python
claims = validate_id_token(id_token, validation_config, disco_doc_address=DISCOVERY_URL)
```

After:

```python
claims = validate_id_token(
    id_token, validation_config, issuer=ISSUER, nonce=expected_nonce
)
```

For an ID Token from a refresh:

```python
from py_identity_model import RefreshNonce

# original_claims: the ID Token claims from the original authentication.
original_nonce = original_claims.get("nonce")
refreshed = validate_id_token(
    refresh_response.id_token,
    validation_config,
    issuer=ISSUER,
    # No nonce at the original login: None, so a nonce on refresh is rejected.
    nonce=RefreshNonce(original_nonce) if original_nonce else None,
    # §12.2: the refreshed token keeps the original iss, sub, aud and auth_time.
    original_claims=original_claims,
)
```

### ID Tokens require `exp` and `iat` ([#1132](https://github.com/jamescrowley321/identity-model/pull/1132))

`exp` and `iat` are REQUIRED in an ID Token (OIDC Core §2). `validate_id_token`
and `validate_id_token_claims` raise the new `IdTokenMissingClaimError` (an
`IdTokenValidationException`) when either is absent. Its `claim` is an
`IdTokenRequiredClaim` (`EXP` or `IAT`). In 4.x the values were checked only
when present, so a validly signed ID Token without them was accepted.

```python
from py_identity_model import IdTokenMissingClaimError, IdTokenRequiredClaim

try:
    claims = validate_id_token(id_token, validation_config, ISSUER, nonce=nonce)
except IdTokenMissingClaimError as exc:
    assert exc.claim in (IdTokenRequiredClaim.EXP, IdTokenRequiredClaim.IAT)
```

`validate_token` requires them too, for access tokens (see
[Access tokens require `exp` and `iat`](#access-tokens-require-exp-and-iat-1127)).

### `exp`, `nbf` and `iat` must be JSON numbers ([#1160](https://github.com/jamescrowley321/identity-model/issues/1160))

A present `exp`, `nbf` or `iat` must be a JSON number (RFC 7519 §4.1.4–4.1.6,
OIDC Core §2). `validate_token`, `validate_id_token`, `validate_logout_token`
and JARM responses raise the new `NumericDateClaimError` (a
`TokenValidationException`) for a string, boolean or `null` value. Its `claim`
is a `NumericDateClaim` (`EXP`, `NBF` or `IAT`). In 4.x a numeric string such
as `"1700000000"` was accepted and `true` was read as `1`.

```python
from py_identity_model import NumericDateClaimError

try:
    claims = validate_id_token(id_token, validation_config, ISSUER, nonce=nonce)
except NumericDateClaimError as exc:
    print(exc.claim.value)  # "exp", "nbf" or "iat"
```

### Without discovery, an issuer is required ([#1132](https://github.com/jamescrowley321/identity-model/pull/1132))

With `perform_disco=False`, `validate_id_token` and `validate_logout_token`
(sync and async) raise `ConfigurationException` when
`TokenValidationConfig.issuer` is `None`, empty, whitespace or an empty list.
The OP issuer MUST match the token's `iss` (OIDC Core §3.1.3.7 step 2;
Back-Channel Logout 1.0 §2.6 step 4), and in 4.x such a config skipped the
`iss` check. Discovery mode is unchanged: it always checks the discovered
issuer.

In every mode, and for `validate_token` too, an issuer list with an empty,
whitespace or non-string entry raises `ConfigurationException`, since that
entry names no issuer.

```python
config = TokenValidationConfig(
    perform_disco=False, key=op_public_jwk, audience=CLIENT_ID, issuer=ISSUER
)
claims = validate_id_token(id_token, config, nonce=expected_nonce)
```

### A missing `at_hash` / `c_hash` is reported as missing ([#887](https://github.com/jamescrowley321/identity-model/pull/887))

When you pass `access_token=` or `code=`, the matching hash claim is still
required by default, but an absent claim now raises
`IdTokenValidationException` with "ID token missing required 'at_hash'
claim ..." instead of a hash-mismatch message.

An ID Token from the token endpoint may omit `at_hash` (OIDC Core §3.1.3.6).
Pass `access_token_issued_with_id_token=False` (or
`code_issued_with_id_token=False`) when the value did not come back with the
ID Token: an absent claim is then accepted, and a present one must still
match.

```python
claims = validate_id_token(
    id_token,
    validation_config,
    issuer=ISSUER,
    nonce=expected_nonce,
    access_token=token_response.access_token,
    access_token_issued_with_id_token=False,  # code flow: from the token endpoint
)
```

See [ID Token validation](api/id-token.md).

## Signing key selection

### Typed exceptions for key-selection failures ([#889](https://github.com/jamescrowley321/identity-model/pull/889))

Two failures that raised a plain `TokenValidationException` in 4.x now raise
subclasses of it, with the same message and `details`:

- `AmbiguousKeyException`: a token with no `kid` matches more than one key in
  the JWK Set. `details["available_kids"]` and `details["key_count"]`
  describe the candidates.
- `KeyAlgorithmMismatchException`: the selected key declares an `alg` that
  differs from the token's header `alg` (RFC 7517 §4.4).

An existing `except TokenValidationException` still catches both. Catch the
subclass to handle the case on its own:

```python
from py_identity_model import AmbiguousKeyException, validate_token

try:
    claims = validate_token(token, validation_config, ISSUER)
except AmbiguousKeyException as exc:
    print(exc.details["available_kids"])
```

### `use: "enc"` keys never verify signatures ([#888](https://github.com/jamescrowley321/identity-model/issues/888))

A JWK marked `use: "enc"` is for encryption only
([RFC 7517 §4.2](https://www.rfc-editor.org/rfc/rfc7517#section-4.2)), so 5.0
never uses one to verify a signature. Only keys whose `use` is `sig` or absent
are considered. In 4.x a `kid` naming an `enc` key selected it, and a token
with no `kid` fell back to the `enc` keys when the set held no signing key.

- A `kid` that names only an `enc` key is treated like an unknown `kid`: one
  JWK Set refresh, then `KeyNotFoundException`.
- A token with no `kid` against a set with no signing key raises
  `KeyNotFoundException`, not `AmbiguousKeyException`.

`KeyNotFoundException` is new. It subclasses `TokenValidationException`, and
an unknown `kid` raises it too, with the same message as in 4.x. A provider
that labels its signing keys `use: "enc"` must fix the label. Its tokens fail
validation until it does.

```python
from py_identity_model import KeyNotFoundException, validate_token

try:
    claims = validate_token(token, validation_config, ISSUER)
except KeyNotFoundException as exc:
    print(exc.details["kid"], exc.details["available_kids"])
```

### Keys of different types may share a `kid`

[RFC 7517 §4.5](https://www.rfc-editor.org/rfc/rfc7517#section-4.5) allows keys
with different `kty` values to share a `kid`. When several signing keys carry the
token's `kid`, 5.0 uses the first one whose `kty` fits the header `alg`, whose
`alg` is absent (or empty) or equal to it, and, for ECDSA, whose `crv` is the
algorithm's curve (`ES256` → `P-256`, `ES384` → `P-384`, `ES512` →
`P-521`, `ES256K` → `secp256k1`). In 4.x the first key with that `kid` was used, so
an ES256 token whose `kid` was also on an Ed25519 (`OKP`) key failed with
`Key type 'OKP' is incompatible with algorithm 'ES256'` if the `OKP` key was
listed first. When no same-`kid` key fits, the first one is checked as in 4.x,
so the error depends on that key: a `kty` mismatch raises
`TokenValidationException`, a declared `alg` mismatch raises
`KeyAlgorithmMismatchException`, and a key on another curve fails signature
verification.

Go's `jwks.JSONWebKeySet.ResolveSigningKey` (used by `jwt` and `idtoken`) and
Rust's `JsonWebKeySet::resolve_signing_key` / `JwksClient::resolve_signing_key`
choose among same-`kid` signing keys by the same rule, which for the fully
specified EdDSA algorithms also checks the curve (`Ed25519`, `Ed448`; plain
`EdDSA` names none). The choice is made in the cached set and in the set a
kid-miss refresh fetches. When no same-`kid` key fits, the first one is
resolved, so a declared `alg` mismatch is `*jwks.KeyAlgorithmMismatchError` in
Go and `IdentityError::KeyAlgorithmMismatch` in Rust (JWKS-012). Before this,
Go used the first signing key with that `kid` whatever its `kty`, `alg` or
`crv`.

### An empty `kid` or `use` means absent; `key_ops` is accepted ([#1065](https://github.com/jamescrowley321/identity-model/issues/1065))

5.0 reads JWKs the way the Go and Rust libraries do:

- `"kid": ""` in a token header means the token has no `kid`: the key is
  chosen as for a token without one (the single signing key, or
  `AmbiguousKeyException`). In 4.x it was looked up as the key ID `""`. A JWK
  with `"kid": ""` is parsed with `kid=None`.
- `"use": ""` on a JWK means `use` is absent, so the key is a signing key. In
  4.x the key was dropped.
- A JWK with both `use` and `key_ops`, with `key_ops` values outside the RFC
  7517 §4.3 registry, or with a `use` other than `sig`, `enc` or an `https://`
  URI is now accepted. In 4.x it was dropped. A key whose `use` is anything
  other than `sig` or absent still never verifies a signature.

`key_ops` does not affect whether a key verifies. When a JWK Set is parsed, a
`key_ops` that is not a list of strings, or a `use` that is not a string,
still makes the key unusable.

### `algorithms=None` allows only asymmetric algorithms ([#952](https://github.com/jamescrowley321/identity-model/issues/952))

In 4.x, a discovery-mode `TokenValidationConfig` with `algorithms=None` (the
default) accepted any algorithm that matched the resolved key, including
`HS256` with an `oct` key from the JWK Set. In 5.0, `None` means
`DEFAULT_ALLOWED_ALGORITHMS`: RS256/384/512, PS256/384/512, ES256/384/512 and
EdDSA. Go has the same default; Rust's omits ES512
([#1011](https://github.com/jamescrowley321/identity-model/issues/1011)). A token signed with any
other algorithm raises `TokenValidationException`
(`"Algorithm 'HS256' is not in the allowed algorithms"`).

An explicit `algorithms` list works as before. Manual mode is covered in the
next section. To keep accepting an HMAC-signed token, list its algorithm:

```python
config = TokenValidationConfig(
    perform_disco=True,
    audience="my-api",
    algorithms=["HS256"],
)
```

### One algorithm allowlist per purpose ([#1058](https://github.com/jamescrowley321/identity-model/issues/1058))

5.0 has one allowlist per purpose, and `algorithms=None` means the verify set
everywhere (see
[Algorithm allowlists](api/token-validation.md#algorithm-allowlists)):

| Purpose | Set | Contents |
|---|---|---|
| Verify (every inbound JWS) | `DEFAULT_ALLOWED_ALGORITHMS` | RS256/384/512, PS256/384/512, ES256/384/512, EdDSA |
| Sign (client assertions, request objects) | `SUPPORTED_SIGNING_ALGORITHMS` | RS256/384/512, PS256/384/512, ES256/384/512, EdDSA |
| FAPI 2.0 (only when passed) | `FAPI2_ALLOWED_SIGNING_ALGORITHMS` | PS256, ES256, EdDSA |

`DEFAULT_ALLOWED_ALGORITHMS` is no longer the same object as
`SUPPORTED_SIGNING_ALGORITHMS`, so a future signing algorithm will not widen
verification. The defaults are:

- **Manual mode.** `TokenValidationConfig(perform_disco=False, key=...)` with
  `algorithms=None` no longer raises `ConfigurationException`. The token's
  header `alg` must be in `DEFAULT_ALLOWED_ALGORITHMS`, as in discovery mode;
  an HMAC token is refused (`"Algorithm 'HS256' is not in the allowed
  algorithms"`). The error for a missing key is now
  `"TokenValidationConfig.key is required if perform_disco is False"`.
  `algorithms=[]` raises `ConfigurationException`. A key that declares `alg`
  verifies only tokens with that header `alg`; any other raises
  `KeyAlgorithmMismatchException`, as in discovery mode.
- **Key errors are typed.** A key that is malformed or does not fit the
  token's algorithm raises `TokenValidationException("Key cannot verify the
  token", token_part="header")`, with PyJWT's `InvalidKeyError` or
  `PyJWKError` chained as `__cause__`. In 4.x the raw PyJWT exception
  escaped, so an `except jwt.InvalidKeyError` handler no longer matches.
- **DPoP proofs and signed introspection (new in 5.0).**
  `DPoPVerificationOptions(algorithms=None)` and
  `SignedIntrospectionOptions(algorithms=None)` accept the verify set (for
  signed introspection in discovery mode, the part of it the server
  advertises; see [#1067](#signed-introspection-gets-its-keys-from-discovery-1067)),
  so a plain RS256 authorization server works for signed introspection, and
  `DPoPVerificationOptions(replay_cache=...).accepted_algorithms` (the `algs` of a
  `WWW-Authenticate: DPoP` challenge) lists all ten. Neither defaults to the
  FAPI 2.0 set: a FAPI 2.0 deployment passes
  `algorithms=FAPI2_ALLOWED_SIGNING_ALGORITHMS`.
- **JARM.** With no `algorithms`, a response must use an algorithm the
  authorization server advertises in `authorization_signing_alg_values_supported`
  that is also in `DEFAULT_ALLOWED_ALGORITHMS`. If the server advertises none,
  `DEFAULT_ALLOWED_ALGORITHMS` applies instead of raising
  `JarmValidationException`.

```python
from py_identity_model import (
    DPoPVerificationOptions,
    FAPI2_ALLOWED_SIGNING_ALGORITHMS,
    InMemoryDPoPReplayCache,
    SignedIntrospectionOptions,
)

dpop = DPoPVerificationOptions(
    algorithms=FAPI2_ALLOWED_SIGNING_ALGORITHMS,
    replay_cache=InMemoryDPoPReplayCache(),
)
signed = SignedIntrospectionOptions(
    issuer=issuer, jwks=jwks, algorithms=FAPI2_ALLOWED_SIGNING_ALGORITHMS
)
```

### Weak RSA and EC verification keys are rejected ([#952](https://github.com/jamescrowley321/identity-model/issues/952))

5.0 refuses to verify a token with an RSA key under 2048 bits
([RFC 7518 §3.3](https://www.rfc-editor.org/rfc/rfc7518#section-3.3)) or an EC
key under 224 bits
([FAPI 2.0 Security Profile §5.4.1](https://openid.net/specs/fapi-security-profile-2_0-final.html#section-5.4.1)).
This applies in discovery and manual mode and to JARM responses, whatever the
`algorithms` setting. The new `WeakKeyException` (a `TokenValidationException`)
is raised when the key chosen for the token is too weak. Other keys in the
JWK Set are unaffected, and the JWK Set is not refreshed. OKP (Ed25519) keys
have no floor. A provider still signing with a 1024-bit RSA key must rotate
it. Its tokens fail validation until it does.

```python
from py_identity_model import validate_token, WeakKeyException

try:
    claims = validate_token(token, validation_config, ISSUER)
except WeakKeyException as exc:
    print(exc.details["kid"], exc.details["bits"], exc.details["min_bits"])
```

### `options` cannot disable a configured audience or issuer check ([#1132](https://github.com/jamescrowley321/identity-model/pull/1132))

`TokenValidationConfig.options` is passed to PyJWT. In 4.x,
`options={"verify_aud": False}` or `{"verify_iss": False}` silently turned off
the check for a configured `audience` or `issuer`. Now `verify_aud=False`
raises `ConfigurationException` when an `audience` is set, and
`verify_iss=False` raises it when an issuer is set or comes from discovery.
`require` must be a list of claim names. With no audience configured,
`verify_aud=False` is still accepted.

In discovery mode the issuer always comes from discovery, so
`verify_iss=False` always raises there. If you used it to accept a provider
whose tokens carry an issuer other than the discovery issuer, see
[Discovery mode: `token_issuers` for a provider with several issuer values](#discovery-mode-token_issuers-for-a-provider-with-several-issuer-values-1183).

Before:

```python
TokenValidationConfig(perform_disco=True, audience="api", options={"verify_aud": False})
```

After, either check the audience:

```python
TokenValidationConfig(perform_disco=True, audience="api")
```

or configure none:

```python
TokenValidationConfig(perform_disco=True, options={"verify_aud": False})
```

### Discovery mode: `token_issuers` for a provider with several issuer values ([#1183](https://github.com/jamescrowley321/identity-model/issues/1183))

In discovery mode `validate_token` accepts a token only when its `iss` equals
the discovery document's `issuer`. In 4.x, a caller whose provider signs
tokens with several issuer values from one key set (for example a discovery
issuer plus a session-token issuer that is not a URL) set
`options={"verify_iss": False}` and checked `iss` itself. That option now
raises `ConfigurationException`. List the accepted values in the new
`TokenValidationConfig.token_issuers` instead; the discovery document still
supplies the keys.

Before:

```python
config = TokenValidationConfig(
    perform_disco=True, audience="my-api", options={"verify_iss": False}
)
claims = validate_token(token, config, disco_doc_address=DISCOVERY_URL)
if claims["iss"] not in (DISCOVERY_ISSUER, SESSION_ISSUER):
    raise PermissionError("unexpected issuer")
```

After:

```python
config = TokenValidationConfig(
    perform_disco=True,
    audience="my-api",
    token_issuers=[DISCOVERY_ISSUER, SESSION_ISSUER],
)
claims = validate_token(token, config, issuer=ISSUER)
```

- `token_issuers=None`, the default, changes nothing: `iss` must equal the
  discovery issuer.
- The list replaces the discovery issuer: a token whose `iss` is not listed
  raises `InvalidIssuerException`, so list the discovery issuer too if you
  accept it.
- The list is for one provider. Every listed value is accepted from the keys
  of the discovery document you point at. If you validate several providers,
  build one `TokenValidationConfig` per provider and never list another
  provider's issuer.
- The discovery document's own `issuer` must be in the list, or be the single
  entry of `allowed_issuers`; otherwise validation raises
  `InvalidIssuerException`.
- `ConfigurationException`, before any request, for: an empty list, a blank
  or non-string entry, `token_issuers` with `perform_disco=False` (use
  `issuer` there), and `token_issuers` with an `allowed_issuers` that does
  not have exactly one entry.
- `TokenValidationConfig.issuer` is unchanged: in discovery mode it is not
  used.
- `validate_id_token` and `validate_logout_token` ignore `token_issuers`:
  `iss` must equal the discovery issuer (OIDC Core §3.1.3.7 step 2,
  Back-Channel Logout 1.0 §2.6).

### Every algorithm in an explicit list is usable ([#1132](https://github.com/jamescrowley321/identity-model/pull/1132))

RFC 8725 §3.1 lets the caller specify a set of algorithms. In 4.x a manual key
without `alg` was bound to the first entry of `algorithms`, so with
`algorithms=["RS256", "PS256"]` a valid PS256 token was rejected. The key is
now bound to the token's header `alg` when that is in the list, and the key
type must fit it.

A key that declares `alg` is used only with that algorithm (RFC 7517 §4.4,
RFC 8725 §3.1). In 4.x an explicit `algorithms` list overrode it; now a token
signed with another listed algorithm raises `KeyAlgorithmMismatchException`.

### A key with no `alg` is used with one algorithm ([#1159](https://github.com/jamescrowley321/identity-model/issues/1159))

RFC 8725 §3.1: "each key MUST be used with exactly one algorithm". In
discovery mode (`validate_token`, `validate_id_token`,
`validate_logout_token`, sync and async), a JWK Set key that declares no
`alg` is now bound to the algorithm of the first token it validates. A later
token signed with another algorithm and the same key raises
`KeyAlgorithmMismatchException`; its `details` carry the `kid`, the bound
algorithm as `key_alg`, and the token's `jwt_alg`. In 4.x the key verified a
token under any algorithm in `algorithms`.

- Only a token that passes every check binds a key (signature, claims, your
  `claims_validator`, the sender constraint, the ID Token or Logout Token
  profile), so a token any check refuses cannot.
- A key is identified by its material (`kty`, `crv`, `n`, `e`, `x`, `y`,
  `k`), not its `kid` or certificate metadata.
- The binding lives on the cached JWK Set (`ValidationCache`). It resets when
  the set is refetched (key rotation, TTL expiry, a refresh after a
  signature failure) or when you call `clear_jwks_cache()`.
- A key that declares `alg` is unchanged: it is used only with that `alg`.
- Manual mode (`perform_disco=False`) holds no key set and binds nothing.
  Declare `alg` on the key, or pass one algorithm, to pin it.

A provider that signs with one alg-less key under two algorithms (RS256 and
PS256, say) now has its second algorithm refused until the set is refetched.
If you see `KeyAlgorithmMismatchException` with an alg-less key, ask the
provider to publish `alg` on each key, or to use one key per algorithm.

### Short HMAC keys are rejected ([#1132](https://github.com/jamescrowley321/identity-model/pull/1132))

RFC 7518 §3.2 requires an HMAC key at least as long as the hash output. When
you allow an HS* algorithm, a verification key (`kty: "oct"`) under 256, 384
or 512 bits for HS256, HS384 or HS512 raises `WeakKeyException`. In 4.x PyJWT
only warned. A missing or empty `k` counts as 0 bits. Use a longer secret.

## Request objects and client assertions

### `request` and `request_uri` can't go inside a request object ([#1124](https://github.com/jamescrowley321/identity-model/pull/1124))

`create_request_object` raises `RequestObjectError` with kind
`RequestObjectErrorKind.FORBIDDEN_CLAIM` when `request` or `request_uri` is
passed as an extra claim. [RFC 9101 §4](https://www.rfc-editor.org/rfc/rfc9101#section-4)
says these "MUST NOT be included in Request Objects". 4.x signed them in.
Send a request object by value (`request`) or by reference (`request_uri`) as
an authorization request parameter, never as a claim.

### `authorization_details` in a request object must be a list ([#220](https://github.com/jamescrowley321/identity-model/issues/220))

`create_request_object` now has an `authorization_details` parameter
([RFC 9396 §2](https://www.rfc-editor.org/rfc/rfc9396#section-2)) and checks it.
In 4.x it was an extra claim, signed as given. A JSON string, an empty list or
an entry without a string `type` now raises `InvalidArgumentError`. Pass the
list of objects itself.

### The authorization URL `client_id` must match the request object ([#1124](https://github.com/jamescrowley321/identity-model/pull/1124))

`build_jar_authorization_url` reads the request object's `client_id` claim
(without verifying the signature) and raises `RequestObjectError` when it
doesn't match the `client_id` argument
([RFC 9101 §5](https://www.rfc-editor.org/rfc/rfc9101#section-5)). The kinds are
`CLIENT_ID_MISMATCH` (absent or different), `NOT_A_JWT` and `ENCRYPTED` (a
compact JWE, whose claims can't be read). Pass the request object that
`create_request_object` returned for the same `client_id`. An encrypted request
object can't be passed to this helper; build its authorization URL yourself.

```python
from py_identity_model import (
    RequestObjectError,
    RequestObjectErrorKind,
    build_jar_authorization_url,
)

try:
    url = build_jar_authorization_url(endpoint, client_id, request_object)
except RequestObjectError as exc:
    if exc.kind is RequestObjectErrorKind.CLIENT_ID_MISMATCH:
        ...
```

### RSA signing keys under 2048 bits are refused ([#1124](https://github.com/jamescrowley321/identity-model/pull/1124))

`create_request_object` and `build_client_assertion` raise `WeakSigningKeyError`
before signing with an RSA key under 2048 bits
([RFC 7518 §3.3](https://www.rfc-editor.org/rfc/rfc7518#section-3.3),
[§3.5](https://www.rfc-editor.org/rfc/rfc7518#section-3.5)). It is a
`ConfigurationException` with `kty`, `bits` and `min_bits`. This is the floor
verification keys meet. A token, PAR, introspection, revocation or device
request whose `PrivateKeyJwt` has such a key raises it before anything is sent.
Replace the key with one of 2048 bits or more, or use an EC or Ed25519 key.

## UserInfo

### `expected_sub` is required

OIDC Core §5.3.2: "The sub Claim in the UserInfo Response MUST be verified to
exactly match the sub Claim in the ID Token; if they do not match, the
UserInfo Response values MUST NOT be used." `UserInfoRequest` now requires the
keyword argument `expected_sub`, the `sub` of the validated ID token of the
login the access token belongs to. There is no default. In 4.x the check ran
only when you passed it.

An empty `expected_sub` or an empty `token` raises `InvalidArgumentError`
(`InvalidArgumentKind.MISSING`, a `ConfigurationException`) when the
`UserInfoRequest` is built, so no request is sent. In 4.x an empty token was
sent as `Authorization: Bearer `, and an empty `expected_sub` failed every
response with `SUB_MISMATCH`.

```python
# Before
response = get_userinfo(UserInfoRequest(address=USERINFO_URL, token=access_token))

# After
response = get_userinfo(
    UserInfoRequest(
        address=USERINFO_URL, token=access_token, expected_sub=id_token_claims["sub"]
    )
)
```

A failed check sets `error_kind`:

| `error_kind` | Meaning |
|---|---|
| `UserInfoErrorKind.MISSING_SUB` | The JSON body has no non-empty string `sub` ([#884](https://github.com/jamescrowley321/identity-model/pull/884)) |
| `UserInfoErrorKind.SUB_MISMATCH` | The `sub` differs from `expected_sub` |
| `UserInfoErrorKind.UNVERIFIABLE_SUB` | The response is a signed or encrypted JWT (`application/jwt`) ([#882](https://github.com/jamescrowley321/identity-model/pull/882)) |

The library has no keys to verify a signed UserInfo response, and comparing
the `sub` of an unverified JWT would prove nothing (OIDC Core §5.3.4). Such a
response fails with `UNVERIFIABLE_SUB` and keeps the JWT on
`unverified_jwt`; verify it, then compare its `sub`:

```python
response = get_userinfo(
    UserInfoRequest(address=USERINFO_URL, token=access_token, expected_sub=id_token_sub)
)
if response.error_kind is UserInfoErrorKind.UNVERIFIABLE_SUB:
    signed = response.unverified_jwt
    kid, jwt_alg = extract_jwt_header_fields(signed)
    key, alg = find_key_by_kid(kid, get_jwks(JwksRequest(address=JWKS_URI)).keys, jwt_alg=jwt_alg)
    claims = decode_and_validate_jwt(
        signed, key, [alg], audience=CLIENT_ID, issuer=ISSUER,
        options={"require": ["iss", "aud", "sub"]}, subject=id_token_sub,
    )
elif response.is_successful:
    claims = response.claims  # sub already matched
else:
    raise ValueError(response.error)
```

Do not use `validate_token` here. It applies the access-token rules and
requires `exp` and `iat` (RFC 9068 §2.2), which a signed UserInfo response need
not carry (OIDC Core §5.3.2). `decode_and_validate_jwt`
(`py_identity_model.core`) checks the signature, `iss`, `aud` and `sub`, and
checks `exp`/`iat` only when they are present. A UserInfo-specific verifier is
tracked in [#1246](https://github.com/jamescrowley321/identity-model/issues/1246).

The FastAPI relying-party router passes the ID token `sub` and fails the login
with `401` on `MISSING_SUB` ("UserInfo response has no subject") or on
`SUB_MISMATCH` and `UNVERIFIABLE_SUB` ("UserInfo subject does not match ID
token subject"): it cannot verify a signed UserInfo response. Other UserInfo
failures are still logged and the login continues on the ID Token.

## Back-Channel Logout

### Logout Tokens require `exp` ([#875](https://github.com/jamescrowley321/identity-model/pull/875))

Back-Channel Logout 1.0 (errata set 1, §2.4) makes `exp` REQUIRED.
`validate_logout_token` (sync and async) raises
`LogoutTokenValidationException` for a Logout Token without `exp`. In 4.x a
validly signed token without `exp` was accepted. No code change is needed
unless your provider omits `exp`.

```python
from py_identity_model import LogoutTokenValidationException, validate_logout_token

try:
    claims = validate_logout_token(logout_token, validation_config, ISSUER)
except LogoutTokenValidationException:
    ...  # 5.0: also raised when exp is missing
```

### Logout Tokens with an untrusted audience are rejected ([#1132](https://github.com/jamescrowley321/identity-model/pull/1132))

Back-Channel Logout 1.0 §2.6 step 4 validates `aud` as for ID Tokens, so
`validate_logout_token` (sync and async) now rejects a Logout Token whose
`aud` holds any value other than your `client_id` (OIDC Core §3.1.3.7 step 3).
The error is `LogoutTokenValidationException` with the rejected values in
`details["untrusted_audiences"]`. List other audiences you trust in the new
`trusted_audiences=` argument. `validate_logout_token_claims` takes a required
keyword `client_id` and an optional `trusted_audiences`.

```python
claims = validate_logout_token(
    logout_token,
    validation_config,
    ISSUER,
    trusted_audiences=["https://partner.example.com"],
)
```

`validate_logout_token` requires `TokenValidationConfig.audience` (your
`client_id`) and raises `ConfigurationException` before any request when it is
`None` or `""`. Without it every Logout Token would fail the audience check.

With `perform_disco=False`, `validate_logout_token` also requires an issuer;
see [Without discovery, an issuer is required](#without-discovery-an-issuer-is-required).

## Errors

### Discovery and JWKS failures raise typed exceptions

In 4.x `validate_token` turned every failed discovery or JWKS fetch into a
`TokenValidationException` carrying the error string, so a provider outage
could not be told apart from a bad token. `validate_token`, the JARM
validators and signed introspection in discovery mode now raise the type that
says what went wrong:

| Failure | Raises | Base |
|---|---|---|
| Discovery: transport failure, non-success status, blocked redirect | `DiscoveryException` (`status_code` set for a status) | `NetworkException` |
| Discovery: body is not a JSON object | `DiscoveryParseError` | `ValidationException` |
| Discovery: a required field is missing, including `jwks_uri` | `DiscoveryMissingFieldsError` (`fields`) | `ValidationException` |
| Discovery: issuer differs from the requested one | `DiscoveryIssuerMismatchError` (`requested`, `returned`) | `ValidationException` |
| Discovery: any other invalid document (content type, endpoint authority, values) | `DiscoveryValidationError` | `ValidationException` |
| Discovery: a URL fails the HTTPS policy | `DiscoveryHTTPSRequiredError` | `ConfigurationException` |
| Discovery: a URL fails another check | `ConfigurationException` | `PyIdentityModelException` |
| JWKS: transport failure, non-success status, blocked redirect | `JwksException` (`status_code` set for a status) | `NetworkException` |
| JWKS: too large, wrong content type, not JSON, no usable or no keys | `JwksValidationError` | `ValidationException` |
| JWKS: the URL fails a URL or policy check | `ConfigurationException` | `PyIdentityModelException` |

`DiscoveryParseError`, `DiscoveryMissingFieldsError` and
`DiscoveryIssuerMismatchError` now derive from the new
`DiscoveryValidationError`, not from `DiscoveryException`: a document that
fails validation is never a `NetworkException`, so a retry or circuit-breaker
policy keyed on `NetworkException` does not retry an issuer mix-up.

```python
from py_identity_model import (
    NetworkException,
    PyIdentityModelException,
    validate_token,
)

try:
    claims = validate_token(token, config, issuer=ISSUER)
except NetworkException:
    ...  # provider unavailable: retry later, answer 503
except PyIdentityModelException:
    ...  # token or provider document invalid: answer 401
```

An `except TokenValidationException` handler no longer catches discovery or
JWKS failures; catch `PyIdentityModelException` (or the types above) as well.

`introspect_token` with a `SignedIntrospectionOptions` without `jwks`
fetches the discovery document and keys after its own request, and raises
these same exceptions when that fetch fails. A failed introspection request
itself is still returned as a failed response.

A 2xx discovery document whose members have the wrong JSON type (for example
`"subject_types_supported": 5`) is `DiscoveryErrorKind.INVALID_DOCUMENT` and
raises `DiscoveryValidationError`, not an unexpected error.

`JwksResponse` gains `error_kind` (a `JwksErrorKind`) and `status_code`.
`DiscoveryDocumentResponse` gains `requested_issuer` and `returned_issuer`,
set with `DiscoveryErrorKind.ISSUER_MISMATCH`. A failed discovery response's
`error` is the exception's message: the `Invalid issuer: `,
`Invalid endpoint URL: `, `Missing required parameters: ` and
`Invalid parameter values: ` prefixes are gone. Match on `error_kind`, not on
the text.

### Request functions raise configuration errors

A request the caller misconfigured now raises its `ConfigurationException`
before anything is sent, instead of returning `is_successful=False` with
`error="Unexpected error during ..."` and no `error_kind`. This covers the
token, authorization-code, refresh, token-exchange, device, PAR,
introspection, revocation, registration and UserInfo functions. Examples:

- `client_auth_method` without its credential: `ClientAuthMethodError`.
- `PrivateKeyJwt` with an unsupported `algorithm` or an empty `kid`:
  `InvalidArgumentError`.
- A public client redeeming a code without PKCE, or a `redirect_uri` or
  `resource` that is not an absolute URI without a fragment:
  `ProtocolParameterError`.
- An RSA signing key under 2048 bits: `WeakSigningKeyError`.
- An empty `code`, introspection or revocation `token`, or `client_id`:
  `InvalidArgumentError` (`InvalidArgumentKind.MISSING`).

Transport failures and error responses from the server are still returned as
failed responses. So are the argument checks that still raise `ValueError`
in the token-exchange, PAR and request-object (JAR) builders, apart from the
signing-algorithm check.

### Argument errors are typed, not `ValueError`

Argument checks raise `InvalidArgumentError` (with `argument`, the parameter
name, and `kind`, an `InvalidArgumentKind`) or, for DPoP keys,
`DPoPKeyError` (with `kind`, a `DPoPKeyErrorKind`). Both are
`ConfigurationException`s. In 4.x these were bare `ValueError`s:

- `DPoPKey`, `DPoPKey.from_pem`, `DPoPKey.from_jwk`, `generate_dpop_key`
  and `compute_jwk_thumbprint`: `DPoPKeyError`.
- `compute_ath`, `create_dpop_proof`, `build_dpop_headers`,
  `DPoPProofRequest`, `DPoPVerificationOptions`, `InMemoryDPoPReplayCache`,
  `SignedIntrospectionOptions`, `require_dpop_token_type` without a
  `dpop_key`, `build_client_assertion` and request-object signing with an
  unsupported algorithm: `InvalidArgumentError`.

`ConfigError` and `FAPIProfileError` are `ConfigurationException`s and no
longer `ValueError`s. Replace `except ValueError` around these calls with the
new types or with `except ConfigurationException`.

`MtlsClientAuth(auth_method="tls_client_auth")` (a string, the 4.x form)
raises `ClientAuthMethodError` with reason `NOT_A_CLIENT_AUTH_METHOD` and a
message naming the value passed. Pass `ClientAuthMethod.TLS_CLIENT_AUTH`.

### FastAPI: provider outages are 503, by type

The middleware and the WebSocket authenticator classify a validation failure
by its type. A `NetworkException` (the discovery document or JWK Set could not
be fetched) is HTTP 503 or WebSocket close 1013. Before, only a transport
error whose message started with `Network error during` was; a provider
returning 503 was answered 401. A `DPoPReplayCacheError` or a non-library
error is 500 or close 1011. Every other library error, including an invalid
discovery document, is 401 or close 1008. A `ConfigurationException` answered
401 is logged at warning level with its traceback, since it may be this
server's own setup; other rejections stay at info level.

## Go and Rust

The Go module and the Rust crate are versioned separately and get the same ID
Token rules in their own major releases:

| Change | Go (`idtoken`) | Rust (`IdTokenValidationOptions::builder()`) |
|---|---|---|
| Trust additional audiences | `WithTrustedAudiences("https://api.example.com")` | `.trusted_audiences(["https://api.example.com"])` |
| Keep the `azp` rules | `WithAZPValidation()` | `.validate_azp(true)` |
| Token without `aud` | rejected (`missing_aud`) | rejected (`IdentityError::IdTokenValidation`) |
| `azp` rules without a client id | `ErrAZPRequiresClientID` | `IdentityError::IdTokenAzpRequiresClientId` |
| No OP issuer (unset, empty or blank) | `ErrIssuerRequired`, before the token is parsed | `IdentityError::IdTokenIssuerRequired` (base `ValidationOptions::issuer`), before the JWKS fetch |
| No client id (unset or empty) | `ErrClientIDRequired`, from `ValidateIDToken` and `ValidateClaims`, before any claim is read | `IdentityError::IdTokenClientIdRequired`, from `validate_id_token` (no profile `client_id` and no base audience) and `validate_id_token_claims` (no `client_id`), before any claim is read |
| `aud` lists only trusted audiences, not the client id | rejected (`client_id_not_in_aud`), by `ValidateClaims` too | rejected (`IdentityError::AudienceMismatch`) |

The OP issuer is required (OIDC Core §3.1.3.7 step 2, [#1218](https://github.com/jamescrowley321/identity-model/issues/1218)):
an ID Token's `iss` must exactly match it, so validation without one is refused
instead of accepting any `iss`. Pass `idtoken.WithIssuer(issuer)` in Go and
`ValidationOptions::builder().issuer(issuer)` as the `base` options in Rust.

The client id is required too (OIDC Core §3.1.3.7 step 3, [#1210](https://github.com/jamescrowley321/identity-model/issues/1210)):
an ID Token's `aud` must list the client, and trusted audiences never stand in
for it. Go `idtoken.ValidateClaims` and Rust `validate_id_token_claims` used to
accept a claim set whose every `aud` value was trusted when no client id was
set; they now refuse the call with `idtoken.ErrClientIDRequired` /
`IdentityError::IdTokenClientIdRequired` before reading any claim. Go
`ValidateIDToken` returns the same error up front instead of failing at the
base `aud` check, and Go `ValidateClaims` now also rejects an `aud` that does
not list the client id (`*idtoken.ProfileError` with reason
`idtoken.ReasonClientIDNotInAud`, [#1166](https://github.com/jamescrowley321/identity-model/issues/1166)).
Pass `idtoken.WithClientID(clientID)` in Go and
`IdTokenValidationOptions::builder().client_id(client_id)` in Rust.

```go
claims, err := idtoken.ValidateIDToken(ctx, rawToken, keySet,
    idtoken.WithIssuer(issuer),
    idtoken.WithClientID(clientID),
    idtoken.WithTrustedAudiences("https://api.example.com"),
    idtoken.WithAZPValidation(),
)
```

```rust
let base = ValidationOptions::builder().issuer(issuer).build();
let options = IdTokenValidationOptions::builder()
    .client_id(client_id)
    .trusted_audiences(["https://api.example.com"])
    .validate_azp(true)
    .build();
let claims = validate_id_token(raw_token, &jwks, jwks_uri, &base, &options).await?;
```

Signature key resolution also skips `use: "enc"` keys
([#888](https://github.com/jamescrowley321/identity-model/issues/888)), as in
Python. In Go, `jwks.JSONWebKeySet.ResolveSigningKey` (used by `jwt` and
`idtoken`) treats a `kid` that names only an `enc` key as a miss: one refresh,
then `*jwks.KeyNotFoundError`. A token with no `kid` against a set with no
signing key returns `*jwks.KeyNotFoundError` with an empty `Kid`.
`ResolveKey` and `ResolveKeyWithRefresh` are unchanged and still return any
key by `kid`.
In Rust, `JsonWebKeySet::resolve_signing_key` and
`JwksClient::resolve_signing_key` (used by `validate_token_with_jwks`) behave
the same and return `IdentityError::KeyNotFound`, with an empty `kid` for a
kid-less token. `find`, `resolve_key` and `JwksClient::resolve_key` are
unchanged.

Both also reject a present `exp`, `nbf` or `iat` that is not a JSON number
([#1160](https://github.com/jamescrowley321/identity-model/issues/1160)). Go
now returns `*jwt.ClaimValidationError` naming the claim
(`errors.Is(err, jwt.ErrClaimValidation)`) where it returned
`*jwt.MalformedTokenError`, and rejects a `null` `nbf` it used to treat as
absent. Rust already returned `IdentityError::Validation` naming the claim.

Both also refuse weak verification keys
([#952](https://github.com/jamescrowley321/identity-model/issues/952)), as in
Python: an RSA key under 2048 bits or an EC key under 224 bits fails
validation without a JWK Set refresh. Go returns `*jwt.WeakKeyError`
(`errors.Is(err, jwt.ErrWeakKey)`), with the floors in `jwt.MinRSAKeyBits` and
`jwt.MinECKeyBits`. Rust returns `IdentityError::WeakKey { kid, kty, bits,
min_bits }`, with the floors in `MIN_RSA_KEY_BITS` and `MIN_EC_KEY_BITS`.
Their default algorithm allowlists now include `EdDSA`, and Ed25519 (`OKP`)
keys verify: in Go with `jwt.Validate` and `idtoken`, in Rust with
`validate_token` and `validate_token_with_jwks`. A caller that passes its own
allowlist is unaffected.

Base JWT validation now rejects a token that names an audience when the caller
configured none ([#1162](https://github.com/jamescrowley321/identity-model/issues/1162)),
as Python does (RFC 7519 §4.1.3, RFC 8725 §3.9). Previously Go `jwt.Validate`
without `jwt.WithExpectedAudience`, and Rust `validate_token` /
`validate_token_with_jwks` without `ValidationOptionsBuilder::audience`, skipped
the `aud` check. Now a non-empty `aud` string or array (`[""]` included) fails with
`*jwt.ClaimValidationError{Claim: "aud"}` in Go and
`IdentityError::AudienceMismatch { expected: None, .. }` in Rust. An absent,
`null`, `""` or `[]` `aud` still passes. Name the audience your resource server
expects:

```go
claims, err := jwt.Validate(ctx, rawToken, keySet,
    jwt.WithExpectedIssuer(issuer),
    jwt.WithExpectedAudience("https://api.example.com"),
)
```

```rust
let options = ValidationOptions::builder()
    .issuer(issuer)
    .audience("https://api.example.com")
    .build();
```

In Rust, `IdentityError::AudienceMismatch.expected` is now an `Option<String>`,
and `validate_id_token` uses the profile `client_id` as the base audience when
the base options name none. In Go, `idtoken.ValidateIDToken` without
`WithClientID` is refused with `idtoken.ErrClientIDRequired`, whatever
`WithTrustedAudiences` lists.

Go and Rust access-token validation now checks the `typ` header
([#1193](https://github.com/jamescrowley321/identity-model/issues/1193)), as
Python does (RFC 9701 §8.1). Go `jwt.Validate` and Rust `validate_token` /
`validate_token_with_jwks` reject a `typ` of `token-introspection+jwt`,
`logout+jwt`, `secevent+jwt`, `dpop+jwt`, `oauth-authz-req+jwt` or
`client-authentication+jwt` (case-insensitive, with or without the
`application/` prefix) before resolving a key, with
`*jwt.AccessTokenTypeError` (its `Kind` a `jwt.AccessTokenTypeKind`, matched by
`errors.Is(err, jwt.ErrAccessTokenType)`) in Go and
`IdentityError::AccessTokenType(AccessTokenTypeKind)` in Rust. `at+jwt`, `JWT`
and no `typ` pass as before, and no option turns the check off. Go
`idtoken.ValidateIDToken` and Rust `validate_id_token` do not apply it. A caller
that ran a signed introspection response, a Logout Token or another non-access
JWT through these functions must validate it with the API for that kind
instead.

A key with no `alg` is bound to the algorithm of the first token it
validates, as in Python
([#1159](https://github.com/jamescrowley321/identity-model/issues/1159)). In
Go, `jwt.Validate` and `idtoken` return `*jwks.KeyAlgorithmMismatchError`
with `Bound` set (`errors.Is(err, jwks.ErrKeyAlgorithmMismatch)`) for a token
with another algorithm; the binding is shared by every `JSONWebKeySet` handle
on one cached set and resets on `ForceRefresh`, TTL expiry or `ClearCache`.
`JSONWebKeySet.BindAlgorithm` applies the rule when you verify by other
means, and `jwt.WithDeferredAlgorithmBinding` leaves the binding for you to
commit after checks of your own (as `idtoken` does after its profile checks). In Rust, `validate_token_with_jwks` and `validate_id_token` return
`IdentityError::KeyAlgorithmMismatch { bound: true, .. }`; the binding lives
on the `JwksClient` cache entry and resets on `force_refresh` or TTL expiry.
`IdentityError::KeyAlgorithmMismatch` gains the `bound` field, so a pattern
that names every field needs `bound` or `..`. `validate_token` with a key
you pass directly binds nothing.
