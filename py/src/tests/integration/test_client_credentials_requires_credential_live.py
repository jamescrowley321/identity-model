"""The client credentials grant refuses a request with no credential (live provider).

RFC 6749 §4.4.2: the client MUST authenticate. Against the provider's real
token endpoint, a client-credentials request with no client_secret, an empty
one, or an explicit ``none`` method raises ClientAuthMethodError
(MISSING_CREDENTIAL) and sends nothing (contract vector CFG-006).
"""

from typing import Any

import httpx
import pytest

from py_identity_model import (
    ClientAuthMethod,
    ClientCredentialsTokenRequest,
    HTTPClient,
    request_client_credentials_token,
)
from py_identity_model.aio import AsyncHTTPClient
from py_identity_model.aio import (
    request_client_credentials_token as aio_request_client_credentials_token,
)
from py_identity_model.exceptions import (
    ClientAuthMethodError,
    ClientAuthMethodErrorReason,
)


_NO_CREDENTIAL: dict[str, dict[str, Any]] = {
    "omitted": {},
    "empty_secret": {"client_secret": ""},
    "explicit_none": {"client_auth_method": ClientAuthMethod.NONE},
}


def _request(
    raw_discovery: dict, test_config: dict, overrides: dict[str, Any]
) -> ClientCredentialsTokenRequest:
    address = raw_discovery.get("token_endpoint")
    if not address:
        pytest.skip("Provider does not expose token_endpoint")
    return ClientCredentialsTokenRequest(
        address=address,
        client_id=test_config["TEST_CLIENT_ID"],
        scope=test_config["TEST_SCOPE"],
        **overrides,
    )


@pytest.mark.parametrize("case", list(_NO_CREDENTIAL), ids=list(_NO_CREDENTIAL))
def test_no_credential_refused_before_request(case: str, raw_discovery, test_config):
    request = _request(raw_discovery, test_config, _NO_CREDENTIAL[case])
    sent: list[httpx.Request] = []

    with (
        httpx.Client(event_hooks={"request": [sent.append]}) as raw,
        pytest.raises(ClientAuthMethodError) as exc_info,
    ):
        request_client_credentials_token(request, http_client=HTTPClient(raw))

    assert exc_info.value.reason is ClientAuthMethodErrorReason.MISSING_CREDENTIAL
    assert sent == []


@pytest.mark.asyncio
@pytest.mark.parametrize("case", list(_NO_CREDENTIAL), ids=list(_NO_CREDENTIAL))
async def test_no_credential_refused_before_request_aio(
    case: str, raw_discovery, test_config
):
    request = _request(raw_discovery, test_config, _NO_CREDENTIAL[case])
    sent: list[httpx.Request] = []

    async def record(outgoing: httpx.Request) -> None:
        sent.append(outgoing)

    async with httpx.AsyncClient(event_hooks={"request": [record]}) as raw:
        with pytest.raises(ClientAuthMethodError) as exc_info:
            await aio_request_client_credentials_token(
                request, http_client=AsyncHTTPClient(raw)
            )

    assert exc_info.value.reason is ClientAuthMethodErrorReason.MISSING_CREDENTIAL
    assert sent == []


def test_the_secret_still_gets_a_token(raw_discovery, test_config):
    """Positive control: the same request with the real secret succeeds."""
    request = _request(
        raw_discovery,
        test_config,
        {"client_secret": test_config["TEST_CLIENT_SECRET"]},
    )
    response = request_client_credentials_token(request)
    assert response.is_successful is True, response.error
