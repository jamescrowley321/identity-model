"""The client credentials grant refuses a request with no client credential.

RFC 6749 §4.4: the grant MUST only be used by confidential clients, and
§4.4.2: the client MUST authenticate with the authorization server (§3.2.1).
A request that resolves to no credential (no ``client_secret``,
``private_key_jwt`` or ``mtls``, an empty ``client_secret``, or an explicit
``ClientAuthMethod.NONE``) raises :class:`ClientAuthMethodError`
(:attr:`ClientAuthMethodErrorReason.MISSING_CREDENTIAL`) before any request,
never an unauthenticated request. Contract vector CFG-006.

The other grants keep their public-client path (an authorization code
exchange by a public client is legal, RFC 6749 §4.1.3).
"""

from typing import Any

import httpx
import pytest
import respx

import py_identity_model as pim
from py_identity_model import ClientAuthMethod, aio
from py_identity_model.exceptions import (
    ClientAuthMethodError,
    ClientAuthMethodErrorReason,
    ConfigurationException,
)


_ADDRESS = "https://op.example.com/token"
_CLIENT_ID = "client-1"
_ANY_CREDENTIAL = "client_secret, private_key_jwt or mtls"

# id -> (request overrides, expected method, expected credential)
_NO_CREDENTIAL: dict[str, tuple[dict[str, Any], ClientAuthMethod, str]] = {
    "omitted": ({}, ClientAuthMethod.NONE, _ANY_CREDENTIAL),
    "empty_secret": (
        {"client_secret": ""},
        ClientAuthMethod.CLIENT_SECRET_BASIC,
        "client_secret",
    ),
    "explicit_none": (
        {"client_secret": "s3cret", "client_auth_method": ClientAuthMethod.NONE},
        ClientAuthMethod.NONE,
        _ANY_CREDENTIAL,
    ),
    "explicit_basic_empty_secret": (
        {
            "client_secret": "",
            "client_auth_method": ClientAuthMethod.CLIENT_SECRET_BASIC,
        },
        ClientAuthMethod.CLIENT_SECRET_BASIC,
        "client_secret",
    ),
    "explicit_post_no_secret": (
        {"client_auth_method": ClientAuthMethod.CLIENT_SECRET_POST},
        ClientAuthMethod.CLIENT_SECRET_POST,
        "client_secret",
    ),
}


def _request(overrides: dict[str, Any]) -> pim.ClientCredentialsTokenRequest:
    return pim.ClientCredentialsTokenRequest(
        address=_ADDRESS, client_id=_CLIENT_ID, **overrides
    )


def _assert_missing(
    exc: pytest.ExceptionInfo[ClientAuthMethodError],
    method: ClientAuthMethod,
    credential: str,
) -> None:
    assert isinstance(exc.value, ConfigurationException)
    assert (exc.value.reason, exc.value.method, exc.value.credential) == (
        ClientAuthMethodErrorReason.MISSING_CREDENTIAL,
        method,
        credential,
    )


@pytest.mark.unit
@pytest.mark.parametrize("case", list(_NO_CREDENTIAL), ids=list(_NO_CREDENTIAL))
def test_no_credential_refused_before_request_sync(case: str) -> None:
    overrides, method, credential = _NO_CREDENTIAL[case]
    with respx.mock(assert_all_called=False) as router:
        route = router.route().respond(200, json={})
        with pytest.raises(ClientAuthMethodError) as exc:
            pim.request_client_credentials_token(_request(overrides))
    _assert_missing(exc, method, credential)
    assert route.call_count == 0


@pytest.mark.unit
@pytest.mark.asyncio
@pytest.mark.parametrize("case", list(_NO_CREDENTIAL), ids=list(_NO_CREDENTIAL))
async def test_no_credential_refused_before_request_aio(case: str) -> None:
    overrides, method, credential = _NO_CREDENTIAL[case]
    with respx.mock(assert_all_called=False) as router:
        route = router.route().respond(200, json={})
        with pytest.raises(ClientAuthMethodError) as exc:
            await aio.request_client_credentials_token(_request(overrides))
    _assert_missing(exc, method, credential)
    assert route.call_count == 0


@pytest.mark.unit
@respx.mock
def test_a_secret_still_authenticates_the_grant() -> None:
    """Positive control: a non-empty secret reaches the endpoint as Basic."""
    route = respx.post(_ADDRESS).mock(
        return_value=httpx.Response(
            200, json={"access_token": "at", "token_type": "Bearer"}
        )
    )
    response = pim.request_client_credentials_token(
        _request({"client_secret": "s3cret"})
    )
    assert response.is_successful is True
    assert route.call_count == 1
    assert route.calls.last.request.headers["authorization"].startswith("Basic ")


@pytest.mark.unit
@respx.mock
def test_public_authorization_code_exchange_is_still_allowed() -> None:
    """Only the client credentials grant requires a credential: a public
    client's authorization code exchange still sends client_id in the body."""
    route = respx.post(_ADDRESS).mock(
        return_value=httpx.Response(
            200, json={"access_token": "at", "token_type": "Bearer"}
        )
    )
    response = pim.request_authorization_code_token(
        pim.AuthorizationCodeTokenRequest(
            address=_ADDRESS,
            client_id=_CLIENT_ID,
            code="the-code",
            redirect_uri="https://rp.example.com/cb",
            code_verifier="v" * 43,
        )
    )
    assert response.is_successful is True
    assert route.call_count == 1
    assert "authorization" not in route.calls.last.request.headers
