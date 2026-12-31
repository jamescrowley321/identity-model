# Pushed Authorization Requests (PAR)

OAuth 2.0 Pushed Authorization Requests (RFC 9126) for enhanced authorization security.

## Request Model

::: py_identity_model.core.models.PushedAuthorizationRequest

To send the parameters as a signed request object (RFC 9101, RFC 9126 §3),
use `SignedPushedAuthorizationRequest`; see [JAR](jar.md).

::: py_identity_model.core.models.SignedPushedAuthorizationRequest

## Rich Authorization Requests

`authorization_details` (RFC 9396) asks for finer access than a scope can
describe. Pass a list of objects. Each needs a string `type`; the API behind that
type defines the other members, and they are sent unchanged.

```python
request = PushedAuthorizationRequest(
    address=discovery.pushed_authorization_request_endpoint,
    client_id="client",
    redirect_uri="https://client.example.com/callback",
    authorization_details=[
        {
            "type": "payment_initiation",
            "actions": ["initiate"],
            "instructedAmount": {"currency": "EUR", "amount": "123.50"},
        }
    ],
)
```

Pass the list, not a JSON string; the library serializes it. An empty list, an
entry without a `type` or a value JSON cannot carry (a `Decimal`, for example)
raises `InvalidArgumentError` before anything is sent. The list is copied, so
changing yours later does not change the request.

`FAPI2ClientProfile.pushed_authorization_request` and `create_request_object`
take the same argument. In a signed request object it is a claim holding a JSON
array.

Only the authorization request has this parameter. The token request does not
send `authorization_details`. If the server returns the details it granted, they
are in the raw token response: `response.token["authorization_details"]`.

## Response Model

::: py_identity_model.core.models.PushedAuthorizationResponse

## Functions

::: py_identity_model.sync.par.push_authorization_request

## Authorization URL

::: py_identity_model.core.authorize_url.build_par_authorization_url
