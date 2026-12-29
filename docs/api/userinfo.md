# UserInfo

OpenID Connect UserInfo endpoint (OIDC Core 1.0 Section 5.3).

## Request / Response Models

::: py_identity_model.core.models.UserInfoRequest

::: py_identity_model.core.models.UserInfoTokenPlacement

::: py_identity_model.core.models.UserInfoResponse

::: py_identity_model.core.models.UserInfoErrorKind

## Access token in the form body

The access token goes in the `Authorization` header by default, as OIDC Core 1.0
Section 5.3.1 recommends. When a provider or proxy cannot take that header, send
the token as a form-encoded body parameter instead (RFC 6750 Section 2.2):

```python
from py_identity_model import (
    UserInfoRequest,
    UserInfoTokenPlacement,
    get_userinfo,
)

response = get_userinfo(
    UserInfoRequest(
        address=userinfo_endpoint,
        token=access_token,
        expected_sub=id_token_sub,
        token_placement=UserInfoTokenPlacement.FORM_BODY,
    )
)
```

The request is then a `POST` without an `Authorization` header. A DPoP-bound
token cannot use the form body (RFC 9449 Section 7.1): with a `dpop_key`,
building the request raises `InvalidArgumentError`.

## Sync API

::: py_identity_model.sync.userinfo.get_userinfo

## Async API

::: py_identity_model.aio.userinfo.get_userinfo
