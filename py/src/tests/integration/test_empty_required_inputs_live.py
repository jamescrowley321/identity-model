"""Empty code, token and client_id are refused before any request (live provider).

RFC 6749 §3.2: a parameter sent without a value counts as omitted, so an empty
``code`` (§4.1.3), introspection ``token`` (RFC 7662 §2.1), revocation
``token`` (RFC 7009 §2.1) or ``client_id`` (§2.3.1) is refused with
InvalidArgumentError (InvalidArgumentKind.MISSING) even against the
provider's real endpoints with real client credentials.
"""

from collections.abc import Callable
from typing import Any

import httpx
import pytest

from py_identity_model import (
    AuthorizationCodeTokenRequest,
    ClientCredentialsTokenRequest,
    HTTPClient,
    InvalidArgumentError,
    InvalidArgumentKind,
    TokenIntrospectionRequest,
    TokenRevocationRequest,
    introspect_token,
    request_authorization_code_token,
    request_client_credentials_token,
    revoke_token,
)
from py_identity_model.aio import (
    AsyncHTTPClient,
)
from py_identity_model.aio import (
    request_client_credentials_token as aio_request_client_credentials_token,
)


def _endpoint(raw_discovery: dict, name: str) -> str:
    endpoint = raw_discovery.get(name)
    if not endpoint:
        pytest.skip(f"Provider does not expose {name}")
    return endpoint


def _credentials(test_config: dict) -> dict[str, Any]:
    return {
        "client_id": test_config["TEST_CLIENT_ID"],
        "client_secret": test_config["TEST_CLIENT_SECRET"],
    }


@pytest.mark.parametrize(
    ("argument", "endpoint_name", "build"),
    [
        (
            "code",
            "token_endpoint",
            lambda address, creds: AuthorizationCodeTokenRequest(
                address=address,
                code="",
                redirect_uri="https://rp.example.com/cb",
                code_verifier="v" * 43,
                **creds,
            ),
        ),
        (
            "token",
            "introspection_endpoint",
            lambda address, creds: TokenIntrospectionRequest(
                address=address, token="", **creds
            ),
        ),
        (
            "token",
            "revocation_endpoint",
            lambda address, creds: TokenRevocationRequest(
                address=address, token="", **creds
            ),
        ),
    ],
    ids=["authorization_code.code", "introspection.token", "revocation.token"],
)
def test_empty_request_input_cannot_be_built(
    argument: str,
    endpoint_name: str,
    build: Callable[[str, dict[str, Any]], object],
    raw_discovery,
    test_config,
):
    with pytest.raises(InvalidArgumentError) as exc_info:
        build(_endpoint(raw_discovery, endpoint_name), _credentials(test_config))

    assert exc_info.value.argument == argument
    assert exc_info.value.kind is InvalidArgumentKind.MISSING


@pytest.mark.parametrize(
    ("endpoint_name", "call"),
    [
        (
            "token_endpoint",
            lambda address, secret, client: request_client_credentials_token(
                ClientCredentialsTokenRequest(
                    address=address, client_id="", client_secret=secret
                ),
                http_client=client,
            ),
        ),
        (
            "token_endpoint",
            lambda address, secret, client: request_authorization_code_token(
                AuthorizationCodeTokenRequest(
                    address=address,
                    client_id="",
                    client_secret=secret,
                    code="the-code",
                    redirect_uri="https://rp.example.com/cb",
                    code_verifier="v" * 43,
                ),
                http_client=client,
            ),
        ),
        (
            "introspection_endpoint",
            lambda address, secret, client: introspect_token(
                TokenIntrospectionRequest(
                    address=address, token="t", client_id="", client_secret=secret
                ),
                http_client=client,
            ),
        ),
        (
            "revocation_endpoint",
            lambda address, secret, client: revoke_token(
                TokenRevocationRequest(
                    address=address, token="t", client_id="", client_secret=secret
                ),
                http_client=client,
            ),
        ),
    ],
    ids=["client_credentials", "authorization_code", "introspection", "revocation"],
)
def test_empty_client_id_refused_before_request(
    endpoint_name: str, call: Callable[..., object], raw_discovery, test_config
):
    address = _endpoint(raw_discovery, endpoint_name)
    sent: list[httpx.Request] = []

    with (
        httpx.Client(event_hooks={"request": [sent.append]}) as raw,
        pytest.raises(InvalidArgumentError) as exc_info,
    ):
        call(address, test_config["TEST_CLIENT_SECRET"], HTTPClient(raw))

    assert exc_info.value.argument == "client_id"
    assert exc_info.value.kind is InvalidArgumentKind.MISSING
    assert sent == []


@pytest.mark.asyncio
async def test_empty_client_id_refused_before_request_aio(raw_discovery, test_config):
    sent: list[httpx.Request] = []

    async def record(request: httpx.Request) -> None:
        sent.append(request)

    async with httpx.AsyncClient(event_hooks={"request": [record]}) as raw:
        with pytest.raises(InvalidArgumentError) as exc_info:
            await aio_request_client_credentials_token(
                ClientCredentialsTokenRequest(
                    address=_endpoint(raw_discovery, "token_endpoint"),
                    client_id="",
                    client_secret=test_config["TEST_CLIENT_SECRET"],
                ),
                http_client=AsyncHTTPClient(raw),
            )

    assert exc_info.value.argument == "client_id"
    assert exc_info.value.kind is InvalidArgumentKind.MISSING
    assert sent == []
