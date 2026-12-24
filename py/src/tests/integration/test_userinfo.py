"""Integration tests for UserInfo endpoint operations."""

from typing import Any

import httpx
import pytest

from py_identity_model import (
    HTTPClient,
    InvalidArgumentError,
    InvalidArgumentKind,
    UserInfoRequest,
    get_userinfo,
)


# These requests fail before any sub comparison: a client credentials token
# has no end user, so there is no ID token sub to expect.
NO_END_USER_SUB = "no-end-user"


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
