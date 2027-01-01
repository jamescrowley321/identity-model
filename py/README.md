# py-identity-model
![Build](https://github.com/jamescrowley321/identity-model/workflows/Build/badge.svg)
![License](https://img.shields.io/pypi/l/py-identity-model)

OpenID Connect and OAuth 2.0 client library for Python, with sync and async APIs. Part of the [identity-model](https://github.com/jamescrowley321/identity-model) family for Python, Go and Rust. Inspired by [Duende.IdentityModel](https://github.com/DuendeSoftware/foss/tree/main/identity-model).

## OpenID Certified

<a href="https://openid.net/certification/certified-openid-relying-parties-profiles/">
  <img src="https://raw.githubusercontent.com/jamescrowley321/identity-model/main/docs/assets/openid-certified.png" alt="OpenID Certified" width="220">
</a>

py-identity-model is [OpenID Certified<sup>®</sup>](https://openid.net/certification/certified-openid-relying-parties-profiles/) by the OpenID Foundation as a Relying Party (RP) for the **Basic RP**, **Config RP**, and **Form Post Basic RP** conformance profiles (certified 2 July 2026, `py-identity-model 3.1.0`). See [the certification docs](https://jamescrowley321.github.io/identity-model/certification/) for the conformance harness and submission process.

> OpenID Certified is a certification mark of the OpenID Foundation.

## Installation

```bash
pip install py-identity-model
```

Or with uv:

```bash
uv add py-identity-model
```

**Requirements:** Python 3.12+

> **5.0 is in development.** Alpha releases are on PyPI, and the API may change
> between them. 4.x is the stable line. To try the alpha:
> `pip install "py-identity-model>=5.0.0a1"`. Please
> [open an issue](https://github.com/jamescrowley321/identity-model/issues) with feedback.

## Features

| Area | Supported |
|------|-----------|
| Discovery and keys | OpenID Connect Discovery 1.0, JWKS (RFC 7517), caching with key-rotation handling |
| Token validation | JWT access tokens (RFC 7519), ID tokens, custom claims validators |
| Getting tokens | Client credentials, authorization code + PKCE (RFC 7636), refresh, device authorization (RFC 8628), token exchange (RFC 8693) |
| Managing tokens | Introspection (RFC 7662), revocation (RFC 7009) |
| Users | UserInfo, RP-initiated and back-channel logout |
| Client authentication | Client secret (Basic), `private_key_jwt` (RFC 7523), mutual TLS (RFC 8705) |
| Sender-constrained tokens | DPoP (RFC 9449), certificate-bound tokens (RFC 8705) |
| Hardened authorization | PAR (RFC 9126), JAR (RFC 9101), signed JARM, issuer identification (RFC 9207), FAPI 2.0 checks |
| Client registration | Dynamic Client Registration (RFC 7591, RFC 7592) |

Known gaps are listed in the
[capability matrix](https://github.com/jamescrowley321/identity-model/blob/main/spec/capabilities.md).

### Architecture

- **Dual API**: Synchronous (`py_identity_model`) and asynchronous (`py_identity_model.aio`)
- **Thread-safe**: Sync uses thread-local HTTP clients; async uses one client per running event loop, created under a lock
- **Modular**: Shared business logic in `core/`, thin sync/async HTTP wrappers
- **Connection pooling**: httpx-based with configurable timeouts and retry logic

## Quick Start

### Discovery

```python
from py_identity_model import DiscoveryDocumentRequest, get_discovery_document

response = get_discovery_document(DiscoveryDocumentRequest(address="https://issuer.example.com/.well-known/openid-configuration"))
if response.is_successful:
    print(f"Token Endpoint: {response.token_endpoint}")
```

### Token Validation

```python
from py_identity_model import TokenValidationConfig, validate_token

config = TokenValidationConfig(perform_disco=True, audience="my-api")
claims = validate_token(jwt=token, token_validation_config=config, disco_doc_address="https://issuer.example.com/.well-known/openid-configuration")
```

### Async API

```python
from py_identity_model.aio import get_discovery_document, validate_token
from py_identity_model import DiscoveryDocumentRequest

response = await get_discovery_document(DiscoveryDocumentRequest(address=url))
```

### Client Credentials

```python
from py_identity_model import ClientCredentialsTokenRequest, request_client_credentials_token

token = request_client_credentials_token(ClientCredentialsTokenRequest(
    client_id="my-client", client_secret="secret",
    address=token_endpoint, scope="api"
))
```

## Examples

Each protocol feature has a standalone example in [`examples/`](https://github.com/jamescrowley321/identity-model/tree/main/py/examples/):

| Example | Feature |
|---------|---------|
| [sync_examples.py](https://github.com/jamescrowley321/identity-model/blob/main/py/examples/sync_examples.py) | Discovery, JWKS, token validation, client credentials |
| [async_examples.py](https://github.com/jamescrowley321/identity-model/blob/main/py/examples/async_examples.py) | Async versions of all core operations |
| [auth_code_pkce_example.py](https://github.com/jamescrowley321/identity-model/blob/main/py/examples/auth_code_pkce_example.py) | Authorization Code + PKCE flow |
| [introspection_example.py](https://github.com/jamescrowley321/identity-model/blob/main/py/examples/introspection_example.py) | Token introspection (RFC 7662) |
| [revocation_example.py](https://github.com/jamescrowley321/identity-model/blob/main/py/examples/revocation_example.py) | Token revocation (RFC 7009) |
| [dpop_example.py](https://github.com/jamescrowley321/identity-model/blob/main/py/examples/dpop_example.py) | DPoP proof creation (RFC 9449) |
| [par_example.py](https://github.com/jamescrowley321/identity-model/blob/main/py/examples/par_example.py) | Pushed Authorization Requests (RFC 9126) |
| [jar_example.py](https://github.com/jamescrowley321/identity-model/blob/main/py/examples/jar_example.py) | JWT Secured Authorization Request (RFC 9101) |
| [jarm_example.py](https://github.com/jamescrowley321/identity-model/blob/main/py/examples/jarm_example.py) | JWT Secured Authorization Response Mode (JARM) |
| [private_key_jwt_example.py](https://github.com/jamescrowley321/identity-model/blob/main/py/examples/private_key_jwt_example.py) | private_key_jwt client authentication (RFC 7523) |
| [mtls_example.py](https://github.com/jamescrowley321/identity-model/blob/main/py/examples/mtls_example.py) | mTLS client auth + certificate-bound tokens (RFC 8705) |
| [fapi_example.py](https://github.com/jamescrowley321/identity-model/blob/main/py/examples/fapi_example.py) | FAPI 2.0 Security Profile |
| [device_auth_example.py](https://github.com/jamescrowley321/identity-model/blob/main/py/examples/device_auth_example.py) | Device Authorization Grant (RFC 8628) |
| [token_exchange_example.py](https://github.com/jamescrowley321/identity-model/blob/main/py/examples/token_exchange_example.py) | Token Exchange (RFC 8693) |

## Framework Integration

The library works with any framework: call `validate_token` from your
authentication layer.

For FastAPI, install
[`fastapi-identity-model`](https://pypi.org/project/fastapi-identity-model/). It
provides bearer-token middleware, scope and claim checks, token refresh, and a
login router.

```bash
pip install fastapi-identity-model
```

```python
from fastapi import Depends, FastAPI
from fastapi_identity_model import (
    CurrentUser,
    TokenValidationMiddleware,
    require_scope,
)

app = FastAPI()

app.add_middleware(
    TokenValidationMiddleware,
    discovery_url="https://issuer.example.com/.well-known/openid-configuration",
    audience="my-api",
    excluded_paths=["/health", "/docs", "/openapi.json"],
)


@app.get("/me")
async def me(user: CurrentUser) -> dict:
    return {"sub": user.identity.name}


@app.get("/admin", dependencies=[Depends(require_scope("api.admin"))])
async def admin() -> dict:
    return {"status": "ok"}
```

Complete applications: [FastAPI](https://github.com/jamescrowley321/identity-model/tree/main/py/examples/fastapi)
and [Descope with FastAPI](https://github.com/jamescrowley321/identity-model/tree/main/py/examples/descope).

## Configuration

### Environment Variables

| Variable | Default | Description |
|----------|---------|-------------|
| `HTTP_TIMEOUT` | 30.0 | Request timeout (seconds) |
| `HTTP_RETRY_COUNT` | 3 | Retries after a 429 or 5xx response |
| `HTTP_RETRY_BASE_DELAY` | 1.0 | Base delay for exponential backoff |
| `SSL_CERT_FILE` | — | CA bundle path (recommended) |
| `REQUESTS_CA_BUNDLE` | — | CA bundle path (legacy compat) |

## Documentation

Full docs: **[jamescrowley321.github.io/identity-model](https://jamescrowley321.github.io/identity-model/)**

- [Getting Started](https://jamescrowley321.github.io/identity-model/getting-started/)
- [Migration Guide](https://jamescrowley321.github.io/identity-model/migration-guide/)
- [Performance Guide](https://jamescrowley321.github.io/identity-model/performance/)
- [Integration Tests](https://jamescrowley321.github.io/identity-model/integration-tests/)
- [API Reference](https://jamescrowley321.github.io/identity-model/api/)

## License

Apache License 2.0
