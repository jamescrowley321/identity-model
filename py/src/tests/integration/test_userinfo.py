"""Integration tests for UserInfo endpoint operations."""

from typing import Any, NamedTuple

import httpx
import pytest

from py_identity_model import (
    HTTPClient,
    InvalidArgumentError,
    InvalidArgumentKind,
    TokenValidationConfig,
    UserInfoErrorKind,
    UserInfoRequest,
    UserInfoTokenPlacement,
    get_userinfo,
    validate_id_token,
)
from py_identity_model.aio import AsyncHTTPClient
from py_identity_model.aio import get_userinfo as aio_get_userinfo

from .conftest import AuthCodeFlowConfig, perform_auth_code_flow


# These requests fail before any sub comparison: a client credentials token
# has no end user, so there is no ID token sub to expect.
NO_END_USER_SUB = "no-end-user"

# Client registered in the node-oidc-provider fixture (provider.js) without a
# default resource. Its other clients get access tokens for ``urn:test:api``,
# which the UserInfo endpoint refuses. Test-only credentials for a disposable
# local provider.
_NODE_OIDC_CLIENT_ID = "test-userinfo"
_NODE_OIDC_CLIENT_SECRET = "test-userinfo-secret"

_NONCE = "live-userinfo-nonce"


class EndUserToken(NamedTuple):
    """An end user's access token and the ``sub`` of the matching ID Token."""

    access_token: str
    sub: str


@pytest.fixture(scope="session")
def end_user_token(
    provider_capabilities,
    is_node_oidc_fixture,
    discovery_document,
    test_config,
) -> EndUserToken:
    """Log an end user in and validate the ID Token the ``sub`` comes from."""
    if "dev_interactions" not in provider_capabilities:
        pytest.skip("Provider does not support an automated auth code flow")
    if is_node_oidc_fixture:
        client_id, client_secret = _NODE_OIDC_CLIENT_ID, _NODE_OIDC_CLIENT_SECRET
    else:
        client_id = test_config["TEST_AUTH_CODE_CLIENT_ID"]
        client_secret = test_config["TEST_AUTH_CODE_CLIENT_SECRET"]
    result = perform_auth_code_flow(
        discovery=discovery_document,
        client_id=client_id,
        redirect_uri=test_config["TEST_AUTH_CODE_REDIRECT_URI"],
        config=AuthCodeFlowConfig(
            client_secret=client_secret, scope="openid profile", nonce=_NONCE
        ),
    )
    response = result["token_response"]
    assert response.is_successful is True, response.error
    claims = validate_id_token(
        response.token["id_token"],
        TokenValidationConfig(
            perform_disco=True,
            audience=client_id,
            issuer=test_config["TEST_ISSUER"],
            require_https=test_config["TEST_REQUIRE_HTTPS"],
        ),
        issuer=test_config["TEST_ISSUER"],
        trusted_audiences=test_config["TEST_ID_TOKEN_TRUSTED_AUDIENCES"],
        nonce=_NONCE,
    )
    return EndUserToken(response.token["access_token"], claims["sub"])


def test_discovery_document_has_userinfo_endpoint(discovery_document, require_https):
    """Test that the discovery document includes a userinfo_endpoint."""
    assert discovery_document.is_successful is True
    assert discovery_document.userinfo_endpoint is not None
    if require_https:
        assert discovery_document.userinfo_endpoint.startswith("https://")
    else:
        assert discovery_document.userinfo_endpoint.startswith(
            "http://"
        ) or discovery_document.userinfo_endpoint.startswith("https://")


def test_get_userinfo_with_invalid_token(userinfo_endpoint):
    """Test that UserInfo fails with an invalid token."""
    assert userinfo_endpoint is not None

    request = UserInfoRequest(
        address=userinfo_endpoint,
        token="invalid-token-that-does-not-exist",
        expected_sub=NO_END_USER_SUB,
    )
    response = get_userinfo(request)

    assert response.is_successful is False
    assert response.error is not None


def test_get_userinfo_with_invalid_endpoint(client_credentials_token):
    """Test that UserInfo fails with an invalid endpoint."""
    assert client_credentials_token.token is not None

    request = UserInfoRequest(
        address="https://invalid.example.com/userinfo",
        token=client_credentials_token.token["access_token"],
        expected_sub=NO_END_USER_SUB,
    )
    response = get_userinfo(request)

    assert response.is_successful is False
    assert response.error is not None


@pytest.mark.parametrize("argument", ["token", "expected_sub"])
def test_get_userinfo_refuses_empty_input_before_request(
    argument, userinfo_endpoint, client_credentials_token
):
    """An empty token (RFC 6750 §2.1) or expected sub (OIDC Core 1.0 §5.3.2)
    is refused before any request, even with the provider's real endpoint and
    a real access token."""
    sent: list[httpx.Request] = []
    kwargs: dict[str, Any] = {
        "address": userinfo_endpoint,
        "token": client_credentials_token.token["access_token"],
        "expected_sub": NO_END_USER_SUB,
    } | {argument: ""}

    with (
        httpx.Client(event_hooks={"request": [sent.append]}) as raw,
        pytest.raises(InvalidArgumentError) as exc_info,
    ):
        get_userinfo(UserInfoRequest(**kwargs), http_client=HTTPClient(raw))

    assert exc_info.value.argument == argument
    assert exc_info.value.kind is InvalidArgumentKind.MISSING
    assert sent == []


def _sent_as(request: httpx.Request) -> tuple[str, bool]:
    """The method, and whether the request has an ``Authorization`` header."""
    return request.method, "Authorization" in request.headers


_SENT_AS = {
    UserInfoTokenPlacement.AUTHORIZATION_HEADER: ("GET", True),
    UserInfoTokenPlacement.FORM_BODY: ("POST", False),
}


@pytest.mark.parametrize("placement", UserInfoTokenPlacement)
class TestTokenPlacementLive:
    """A real end-user token at the provider's own UserInfo endpoint, in the
    header (RFC 6750 §2.1) and in the form body (§2.2)."""

    def test_returns_the_end_user(self, placement, userinfo_endpoint, end_user_token):
        sent: list[httpx.Request] = []
        with httpx.Client(event_hooks={"request": [sent.append]}) as raw:
            response = get_userinfo(
                UserInfoRequest(
                    address=userinfo_endpoint,
                    token=end_user_token.access_token,
                    expected_sub=end_user_token.sub,
                    token_placement=placement,
                ),
                http_client=HTTPClient(raw),
            )

        assert response.is_successful is True, response.error
        assert response.claims is not None
        assert response.claims["sub"] == end_user_token.sub
        assert [_sent_as(request) for request in sent] == [_SENT_AS[placement]]

    def test_another_sub_is_refused(self, placement, userinfo_endpoint, end_user_token):
        """OIDC Core 1.0 §5.3.2 applies whichever way the token was sent."""
        response = get_userinfo(
            UserInfoRequest(
                address=userinfo_endpoint,
                token=end_user_token.access_token,
                expected_sub=NO_END_USER_SUB,
                token_placement=placement,
            )
        )

        assert response.is_successful is False
        assert response.error_kind is UserInfoErrorKind.SUB_MISMATCH

    @pytest.mark.asyncio
    async def test_async_returns_the_end_user(
        self, placement, userinfo_endpoint, end_user_token
    ):
        sent: list[httpx.Request] = []

        async def record(request: httpx.Request) -> None:
            sent.append(request)

        async with httpx.AsyncClient(event_hooks={"request": [record]}) as raw:
            response = await aio_get_userinfo(
                UserInfoRequest(
                    address=userinfo_endpoint,
                    token=end_user_token.access_token,
                    expected_sub=end_user_token.sub,
                    token_placement=placement,
                ),
                http_client=AsyncHTTPClient(raw),
            )

        assert response.is_successful is True, response.error
        assert response.claims is not None
        assert response.claims["sub"] == end_user_token.sub
        assert [_sent_as(request) for request in sent] == [_SENT_AS[placement]]

    @pytest.mark.asyncio
    async def test_async_another_sub_is_refused(
        self, placement, userinfo_endpoint, end_user_token
    ):
        response = await aio_get_userinfo(
            UserInfoRequest(
                address=userinfo_endpoint,
                token=end_user_token.access_token,
                expected_sub=NO_END_USER_SUB,
                token_placement=placement,
            )
        )

        assert response.is_successful is False
        assert response.error_kind is UserInfoErrorKind.SUB_MISMATCH
