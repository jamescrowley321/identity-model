# FAPI 2.0 Security Profile

A fail-closed FAPI 2.0 client profile, and compliance validation helpers for
the FAPI 2.0 Security Profile.

## Client Profile

::: py_identity_model.core.fapi.FAPI2ClientProfile

::: py_identity_model.core.fapi.DPoPSenderConstraint

::: py_identity_model.core.fapi.MtlsSenderConstraint

::: py_identity_model.core.fapi.FAPIProfileError

### Choosing the token binding

How the client authenticates and how its tokens are bound are separate choices
(FAPI 2.0 Security Profile §5.3.3.1). `client_auth` sets the first and
`sender_constraint` the second:

| `client_auth` | `sender_constraint` | Tokens bound with | Certificate presented to |
|---|---|---|---|
| `PrivateKeyJwt` | not set, or `DPoPSenderConstraint()` | the flow's DPoP key | nothing |
| `PrivateKeyJwt` | `MtlsSenderConstraint(...)` | that certificate | token endpoint |
| `MtlsClientAuth` | not set, or `MtlsSenderConstraint` with the same files | the client's certificate | PAR and token endpoints |
| `MtlsClientAuth` | `DPoPSenderConstraint()` | the flow's DPoP key | PAR and token endpoints |

```python
profile = FAPI2ClientProfile(
    discovery=discovery,
    client_id="fapi-client",
    redirect_uri="https://client.example.com/callback",
    client_auth=PrivateKeyJwt(
        private_key=pem, algorithm="ES256", issuer=discovery.issuer
    ),
    sender_constraint=MtlsSenderConstraint(
        certificate_path="/path/to/client-cert.pem",
        private_key_path="/path/to/client-key.pem",
    ),
)
```

A DPoP-bound client passes `dpop_key` to every request builder. A
certificate-bound one passes none, and presents `profile.binding_certificate`
wherever it uses the access token, for example as `UserInfoRequest.mtls`. A
server that does not advertise the chosen binding is refused.

### Fine-grained access

Pass `authorization_details` (RFC 9396) to `pushed_authorization_request` with
the details of that one request. It goes out as a form field, or as a claim of
the request object when the profile has a `request_object_key`. See
[PAR](par.md#rich-authorization-requests) for the format.

## Constants

::: py_identity_model.core.fapi.FAPI2_ALLOWED_SIGNING_ALGORITHMS

::: py_identity_model.core.fapi.FAPI2_MAX_NONCE_LENGTH

::: py_identity_model.core.fapi.FAPI2_MAX_REQUEST_OBJECT_LIFETIME

::: py_identity_model.core.fapi.FAPI2_REQUIRED_PKCE_METHOD

::: py_identity_model.core.fapi.FAPI2_REQUIRED_RESPONSE_TYPE

## Validation Result

::: py_identity_model.core.fapi.FAPIValidationResult

::: py_identity_model.core.fapi.FAPIViolation

::: py_identity_model.core.fapi.FAPIViolationCode

## Validation Functions

The validation functions check one object against the FAPI 2.0 specification.
The client profile also checks the discovery document, the endpoints, the
redirect URI and that the server supports the client's authentication and
token binding. Use the profile when you want every check.

`validate_fapi_authorization_request` sees only the request. The pushed
authorization request of a `private_key_jwt` client with certificate-bound
tokens carries no sender constraint, so it reports `SENDER_CONSTRAINT_MISSING`
for that request; the profile checks the binding itself.

::: py_identity_model.core.fapi.validate_fapi_authorization_request

::: py_identity_model.core.fapi.validate_fapi_client_config

::: py_identity_model.core.fapi.validate_fapi_discovery
