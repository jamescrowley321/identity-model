# Python

`py-identity-model` is a typed OpenID Connect and OAuth 2.0 client library for
Python 3.12+. It was inspired by
[Duende.IdentityModel](https://github.com/DuendeSoftware/foss/tree/main/identity-model).

```bash
pip install py-identity-model
```

New to the library? Start with [Getting Started](getting-started.md).

## Sync and async

Every network operation has a sync and an async version with the same name. Request
and response models are shared.

```python
from py_identity_model import DiscoveryDocumentRequest, get_discovery_document

response = get_discovery_document(
    DiscoveryDocumentRequest(
        address="https://issuer.example.com/.well-known/openid-configuration"
    )
)
```

```python
from py_identity_model import DiscoveryDocumentRequest
from py_identity_model.aio import get_discovery_document

response = await get_discovery_document(
    DiscoveryDocumentRequest(
        address="https://issuer.example.com/.well-known/openid-configuration"
    )
)
```

The sync API keeps one HTTP client per thread. The async API keeps one per event
loop. [Sync to Async](migration-guide.md) covers moving between them.

## What it supports

| To do this | Use | Specification |
|------------|-----|---------------|
| Find a provider's endpoints | [Discovery](api/discovery.md) | OpenID Connect Discovery 1.0 |
| Fetch signing keys | [JWKS](api/jwks.md) | RFC 7517 |
| Validate an access token (JWT) | [Token Validation](api/token-validation.md) | RFC 7519 |
| Validate an ID token | [ID Token Validation](api/id-token.md) | OpenID Connect Core 1.0 |
| Apply your own claim rules | [Claims Validation](api/claims-validation.md) | |
| Get a token for a service | [Token Client](api/token-client.md) | RFC 6749 |
| Sign a user in | [Authorization Code + PKCE](api/auth-code-pkce.md) and [Authorize Callback](api/authorize-callback.md) | RFC 6749, RFC 7636, RFC 9207 |
| Refresh a token | [Refresh Token](api/refresh-token.md) | RFC 6749 |
| Sign in on a device without a browser | [Device Authorization](api/device-auth.md) | RFC 8628 |
| Exchange one token for another | [Token Exchange](api/token-exchange.md) | RFC 8693 |
| Check an opaque token | [Token Introspection](api/introspection.md) | RFC 7662 |
| Revoke a token | [Token Revocation](api/revocation.md) | RFC 7009 |
| Read the user's profile | [UserInfo](api/userinfo.md) | OpenID Connect Core 1.0 |
| Sign a user out | [Logout](api/logout.md) | RP-Initiated and Back-Channel Logout |
| Register a client | [Dynamic Client Registration](api/dcr.md) | RFC 7591, RFC 7592 |
| Bind tokens to a key | [DPoP](api/dpop.md) | RFC 9449 |
| Bind tokens to a certificate | [Mutual TLS](api/mtls.md) | RFC 8705 |
| Protect the authorization request | [PAR](api/par.md) and [JAR](api/jar.md) | RFC 9126, RFC 9101 |
| Verify a signed authorization response | [JARM](api/jarm.md) | JARM |
| Check a client against FAPI 2.0 | [FAPI 2.0](api/fapi.md) | FAPI 2.0 Security Profile |

Known gaps are listed in the
[capability matrix](https://github.com/jamescrowley321/identity-model/blob/main/spec/capabilities.md).

## FastAPI

[`fastapi-identity-model`](https://github.com/jamescrowley321/identity-model/tree/main/py/packages/fastapi-identity-model)
adds bearer-token middleware, scope and claim checks, and a login router.

```bash
pip install fastapi-identity-model
```

## Examples

The [examples directory](https://github.com/jamescrowley321/identity-model/tree/main/py/examples)
has a runnable script for most of the features above.
