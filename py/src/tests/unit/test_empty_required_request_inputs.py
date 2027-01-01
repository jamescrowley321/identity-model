"""Token-endpoint-family requests refuse an empty required input before any request.

RFC 6749 §3.2: a parameter sent without a value is treated as omitted. So an
empty ``code`` (RFC 6749 §4.1.3), introspection ``token`` (RFC 7662 §2.1),
revocation ``token`` (RFC 7009 §2.1) or ``client_id`` (RFC 6749 §2.3.1) is an
omitted REQUIRED parameter: a typed configuration error
(:class:`InvalidArgumentError`, :attr:`InvalidArgumentKind.MISSING`), never a
request. Contract vectors CFG-002, CFG-005, CFG-011 and CFG-012.
"""

from collections.abc import Callable
from typing import Any

import httpx
import pytest
import respx

import py_identity_model as pim
from py_identity_model import aio
from py_identity_model.exceptions import (
    ConfigurationException,
    InvalidArgumentError,
    InvalidArgumentKind,
)


_OP = "https://op.example.com"
_SECRET_CLIENT: dict[str, Any] = {"client_id": "client-1", "client_secret": "s3cret"}


def _auth_code(**overrides: Any) -> pim.AuthorizationCodeTokenRequest:
    kwargs: dict[str, Any] = {
        "address": f"{_OP}/token",
        "code": "the-code",
        "redirect_uri": "https://rp.example.com/cb",
        "code_verifier": "v" * 43,
    }
    return pim.AuthorizationCodeTokenRequest(**(kwargs | _SECRET_CLIENT | overrides))


def _introspection(**overrides: Any) -> pim.TokenIntrospectionRequest:
    kwargs: dict[str, Any] = {"address": f"{_OP}/introspect", "token": "t"}
    return pim.TokenIntrospectionRequest(**(kwargs | _SECRET_CLIENT | overrides))


def _revocation(**overrides: Any) -> pim.TokenRevocationRequest:
    kwargs: dict[str, Any] = {"address": f"{_OP}/revoke", "token": "t"}
    return pim.TokenRevocationRequest(**(kwargs | _SECRET_CLIENT | overrides))


# Each client-authenticating request, built with client_id="" (and, for the
# public variant, no secret). (id, request factory, sync call, aio call)
_CLIENT_AUTHENTICATING: list[tuple[str, Callable[..., Any], Any, Any]] = [
    (
        "client_credentials",
        lambda **kw: pim.ClientCredentialsTokenRequest(
            **({"address": f"{_OP}/token"} | kw)
        ),
        pim.request_client_credentials_token,
        aio.request_client_credentials_token,
    ),
    (
        "authorization_code",
        _auth_code,
        pim.request_authorization_code_token,
        aio.request_authorization_code_token,
    ),
    (
        "refresh",
        lambda **kw: pim.RefreshTokenRequest(
            **({"address": f"{_OP}/token", "refresh_token": "rt"} | kw)
        ),
        pim.refresh_token,
        aio.refresh_token,
    ),
    (
        "token_exchange",
        lambda **kw: pim.TokenExchangeRequest(
            **(
                {
                    "address": f"{_OP}/token",
                    "subject_token": "subject",
                    "subject_token_type": "urn:ietf:params:oauth:token-type:access_token",
                }
                | kw
            )
        ),
        pim.exchange_token,
        aio.exchange_token,
    ),
    (
        "device_authorization",
        lambda **kw: pim.DeviceAuthorizationRequest(
            **({"address": f"{_OP}/device"} | kw)
        ),
        pim.request_device_authorization,
        aio.request_device_authorization,
    ),
    (
        "device_token",
        lambda **kw: pim.DeviceTokenRequest(
            **({"address": f"{_OP}/token", "device_code": "dc"} | kw)
        ),
        pim.poll_device_token,
        aio.poll_device_token,
    ),
    (
        "par",
        lambda **kw: pim.PushedAuthorizationRequest(
            **(
                {"address": f"{_OP}/par", "redirect_uri": "https://rp.example.com/cb"}
                | kw
            )
        ),
        pim.push_authorization_request,
        aio.push_authorization_request,
    ),
    ("introspection", _introspection, pim.introspect_token, aio.introspect_token),
    ("revocation", _revocation, pim.revoke_token, aio.revoke_token),
]

_CREDENTIALS = {
    "secret": {"client_id": "", "client_secret": "s3cret"},
    "public": {"client_id": ""},
}


def _assert_missing(exc: pytest.ExceptionInfo[InvalidArgumentError], name: str) -> None:
    assert isinstance(exc.value, ConfigurationException)
    assert exc.value.argument == name
    assert exc.value.kind is InvalidArgumentKind.MISSING


@pytest.mark.parametrize(
    ("name", "build"),
    [
        ("code", lambda: _auth_code(code="")),
        ("token", lambda: _introspection(token="")),
        ("token", lambda: _revocation(token="")),
    ],
    ids=["authorization_code.code", "introspection.token", "revocation.token"],
)
def test_empty_request_input_refused_when_built(
    name: str, build: Callable[[], object]
) -> None:
    """The request cannot be built, so neither sync nor aio can send it."""
    with pytest.raises(InvalidArgumentError) as exc:
        build()
    _assert_missing(exc, name)


@pytest.mark.parametrize(
    ("name", "build"),
    [
        ("code", lambda: _auth_code(code="the-code")),
        ("token", lambda: _introspection(token="t")),
        ("token", lambda: _revocation(token="t")),
    ],
    ids=["authorization_code.code", "introspection.token", "revocation.token"],
)
def test_non_empty_request_input_still_builds(
    name: str, build: Callable[[], object]
) -> None:
    assert getattr(build(), name) != ""


@pytest.mark.parametrize("credentials", list(_CREDENTIALS), ids=list(_CREDENTIALS))
@pytest.mark.parametrize(
    ("build", "sync_call"),
    [(row[1], row[2]) for row in _CLIENT_AUTHENTICATING],
    ids=[row[0] for row in _CLIENT_AUTHENTICATING],
)
def test_empty_client_id_refused_before_request_sync(
    build: Callable[..., Any], sync_call: Any, credentials: str
) -> None:
    request = build(**_CREDENTIALS[credentials])
    with respx.mock(assert_all_called=False) as router:
        route = router.route().respond(200, json={})
        with pytest.raises(InvalidArgumentError) as exc:
            sync_call(request)
    _assert_missing(exc, "client_id")
    assert route.call_count == 0


@pytest.mark.asyncio
@pytest.mark.parametrize("credentials", list(_CREDENTIALS), ids=list(_CREDENTIALS))
@pytest.mark.parametrize(
    ("build", "aio_call"),
    [(row[1], row[3]) for row in _CLIENT_AUTHENTICATING],
    ids=[row[0] for row in _CLIENT_AUTHENTICATING],
)
async def test_empty_client_id_refused_before_request_aio(
    build: Callable[..., Any], aio_call: Any, credentials: str
) -> None:
    request = build(**_CREDENTIALS[credentials])
    with respx.mock(assert_all_called=False) as router:
        route = router.route().respond(200, json={})
        with pytest.raises(InvalidArgumentError) as exc:
            await aio_call(request)
    _assert_missing(exc, "client_id")
    assert route.call_count == 0


@respx.mock
def test_non_empty_client_id_is_sent() -> None:
    """The check refuses only the empty value: a real client_id still reaches
    the token endpoint as the Basic user name."""
    route = respx.post(f"{_OP}/token").mock(
        return_value=httpx.Response(
            200, json={"access_token": "at", "token_type": "Bearer"}
        )
    )
    response = pim.request_client_credentials_token(
        pim.ClientCredentialsTokenRequest(address=f"{_OP}/token", **_SECRET_CLIENT)
    )
    assert response.is_successful is True
    assert route.call_count == 1
