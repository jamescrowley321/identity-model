# Mutual TLS (mTLS)

OAuth 2.0 Mutual-TLS Client Authentication and Certificate-Bound Access Tokens
(RFC 8705): authenticate the client with an X.509 certificate at the TLS layer
instead of a shared secret, and verify that an access token is bound to the
certificate that requested it.

## Client authentication

Attach an [`MtlsClientAuth`](#py_identity_model.core.models.MtlsClientAuth) to
any client-authenticating request (`ClientCredentialsTokenRequest`,
`AuthorizationCodeTokenRequest`, `RefreshTokenRequest`, introspection,
revocation, PAR, device, token-exchange, and UserInfo requests) via its `mtls`
field. The certificate is presented during the TLS handshake, `client_id` goes
in the request body, and no `Authorization` header is sent (RFC 8705 §2).
When both are present, `private_key_jwt` takes precedence over `mtls`, which
takes precedence over `client_secret`.

```python
from py_identity_model import (
    ClientAuthMethod,
    ClientCredentialsTokenRequest,
    DiscoveryDocumentRequest,
    get_discovery_document,
    MtlsClientAuth,
    request_client_credentials_token,
    resolve_mtls_endpoint,
)

disco = get_discovery_document(DiscoveryDocumentRequest(issuer=ISSUER))

# Prefer the mTLS alias of the endpoint when the AS advertises one (§5).
token_endpoint = resolve_mtls_endpoint(disco, "token_endpoint")

response = request_client_credentials_token(
    ClientCredentialsTokenRequest(
        address=token_endpoint,
        client_id="my-mtls-client",
        scope="api",
        mtls=MtlsClientAuth(
            certificate_path="/path/to/client-cert.pem",
            private_key_path="/path/to/client-key.pem",
            auth_method=ClientAuthMethod.SELF_SIGNED_TLS_CLIENT_AUTH,
        ),
    )
)
```

Requests take the endpoint `address` you give them, so resolve the alias as
above when you build one yourself. `FAPI2ClientProfile` does it for you: with
an `MtlsClientAuth` client, the PAR, token and refresh requests it builds use
the advertised `mtls_endpoint_aliases` (FAPI 2.0 Security Profile §5.2.2.1,
§5.3.3.1). A `private_key_jwt` client whose tokens are bound to a certificate
(`sender_constraint=MtlsSenderConstraint(...)`) uses the alias for token and
refresh requests only; see [FAPI 2.0](fapi.md#choosing-the-token-binding).

The certificate is presented by a short-lived client built for the request.
To apply your own settings to it (`ca_bundle` for a private CA, `http_timeout`,
retries), pass an `http_client` alongside `mtls`: its `HTTPConfig` configures the
certificate client, while the request itself never goes through that
client's own connection pool, which cannot be guaranteed to present the
certificate. Without `http_client`, the library default client's
`HTTPConfig()` is used.
The `http_client` must be one the library built (`HTTPClient(config=...)`).
One that wraps your own `httpx.Client` is refused with `ValueError`, because
that client's TLS settings (a pinned CA, a proxy) can't carry over to the
certificate client.

```python
from py_identity_model import HTTPClient, HTTPConfig

with HTTPClient(config=HTTPConfig(ca_bundle="/etc/ssl/private-ca.pem")) as http_client:
    response = request_client_credentials_token(request, http_client=http_client)
```

## Certificate-bound access tokens

A resource server verifying a certificate-bound token compares the token's
`cnf["x5t#S256"]` confirmation claim against the thumbprint of the certificate
the client presented at the TLS layer. `validate_certificate_binding` performs
that comparison in constant time — call it **after** normal signature and
time validation:

```python
from py_identity_model import (
    CertificateBindingError,
    TokenValidationConfig,
    validate_certificate_binding,
    validate_token,
)

claims = validate_token(token, TokenValidationConfig(perform_disco=True, audience="api"), ISSUER)

try:
    validate_certificate_binding(claims, presented_cert_pem)
except CertificateBindingError as exc:
    ...  # reject the request; exc.kind says why (e.g. MISMATCH, NOT_BOUND)
```

[`CertificateBindingError`](../api/exceptions.md) subclasses
`TokenValidationException`, so existing `except TokenValidationException`
handlers fail closed on a binding mismatch. Its `kind` is a
`CertificateBindingErrorKind`.

## API

### Client authentication

::: py_identity_model.core.models.MtlsClientAuth

::: py_identity_model.core.mtls.resolve_mtls_endpoint

### Certificate binding

::: py_identity_model.core.mtls.validate_certificate_binding

::: py_identity_model.core.mtls.compute_certificate_thumbprint

::: py_identity_model.core.mtls.certificate_thumbprint_from_file

### Exceptions

::: py_identity_model.exceptions.CertificateBindingError

::: py_identity_model.exceptions.CertificateBindingErrorKind
