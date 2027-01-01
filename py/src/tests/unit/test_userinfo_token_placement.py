"""Where the access token goes on a UserInfo request (#1354).

RFC 6750 defines the Authorization header (§2.1, the default) and the
form-encoded body (§2.2). A client MUST NOT use more than one per request
(§2), and a DPoP-bound token is only ever sent in the header (RFC 9449 §7.1).
"""

import asyncio
from collections.abc import Callable
from urllib.parse import parse_qs

import httpx
import pytest
import respx

import py_identity_model as pim
from py_identity_model import (
    HTTPClient,
    HTTPConfig,
    InvalidArgumentError,
    InvalidArgumentKind,
    MtlsClientAuth,
    UserInfoErrorKind,
    UserInfoRequest,
    UserInfoResponse,
    UserInfoTokenPlacement,
    aio,
    generate_dpop_key,
)


URL = "https://op.example.com/userinfo"
TOKEN = "at-1"
SUB = "user-1"

Fetch = Callable[[UserInfoRequest], UserInfoResponse]


def _config() -> HTTPConfig:
    return HTTPConfig(http_retry_max_attempts=1, http_retry_base_delay=0)


def _sync(request: UserInfoRequest) -> UserInfoResponse:
    with HTTPClient(config=_config()) as client:
        return pim.get_userinfo(request, http_client=client)


def _aio(request: UserInfoRequest) -> UserInfoResponse:
    async def run() -> UserInfoResponse:
        async with aio.AsyncHTTPClient(config=_config()) as client:
            return await aio.get_userinfo(request, http_client=client)

    return asyncio.run(run())


both_apis = pytest.mark.parametrize("fetch", [_sync, _aio], ids=["sync", "aio"])


def _body_request(token: str = TOKEN, expected_sub: str = SUB) -> UserInfoRequest:
    return UserInfoRequest(
        address=URL,
        token=token,
        expected_sub=expected_sub,
        token_placement=UserInfoTokenPlacement.FORM_BODY,
    )


def _ok(sub: str = SUB) -> httpx.Response:
    return httpx.Response(200, json={"sub": sub})


@both_apis
@pytest.mark.parametrize("token", [TOKEN, "a+b/c=&access_token=d"])
@respx.mock
def test_form_body_posts_the_token_and_nothing_else(fetch: Fetch, token: str) -> None:
    route = respx.post(URL).mock(return_value=_ok())
    response = fetch(_body_request(token))
    assert response.is_successful, response.error
    sent = route.calls.last.request
    assert sent.headers["Content-Type"] == "application/x-www-form-urlencoded"
    assert parse_qs(sent.content.decode("ascii"), strict_parsing=True) == {
        "access_token": [token]
    }
    assert "Authorization" not in sent.headers
    assert str(sent.url) == URL


@both_apis
@respx.mock
def test_the_header_is_the_default(fetch: Fetch) -> None:
    route = respx.get(URL).mock(return_value=_ok())
    response = fetch(UserInfoRequest(address=URL, token=TOKEN, expected_sub=SUB))
    assert response.is_successful, response.error
    sent = route.calls.last.request
    assert (sent.headers["Authorization"], sent.content) == (f"Bearer {TOKEN}", b"")


@both_apis
@respx.mock
def test_a_retried_form_body_is_sent_unchanged(fetch: Fetch) -> None:
    route = respx.post(URL).mock(side_effect=[httpx.Response(503), _ok()])
    response = fetch(_body_request())
    assert response.is_successful, response.error
    assert [
        (call.request.content, "Authorization" in call.request.headers)
        for call in route.calls
    ] == [(b"access_token=at-1", False)] * 2


@both_apis
@respx.mock
def test_a_different_sub_is_refused_with_a_form_body(fetch: Fetch) -> None:
    respx.post(URL).mock(return_value=_ok("someone-else"))
    response = fetch(_body_request())
    assert (response.is_successful, response.error_kind) == (
        False,
        UserInfoErrorKind.SUB_MISMATCH,
    )


def test_a_dpop_key_with_a_form_body_is_refused() -> None:
    with pytest.raises(InvalidArgumentError) as exc:
        UserInfoRequest(
            address=URL,
            token=TOKEN,
            expected_sub=SUB,
            dpop_key=generate_dpop_key(),
            token_placement=UserInfoTokenPlacement.FORM_BODY,
        )
    assert (exc.value.argument, exc.value.kind) == (
        "token_placement",
        InvalidArgumentKind.CONFLICT,
    )


def test_a_dpop_key_with_the_header_placement_is_accepted() -> None:
    key = generate_dpop_key()
    request = UserInfoRequest(
        address=URL,
        token=TOKEN,
        expected_sub=SUB,
        dpop_key=key,
        token_placement=UserInfoTokenPlacement.AUTHORIZATION_HEADER,
    )
    assert request.dpop_key is key


def test_a_client_certificate_with_a_form_body_is_accepted() -> None:
    # RFC 8705 §3 binds the token at the TLS layer, whatever carries it.
    mtls = MtlsClientAuth(certificate_path="cert.pem", private_key_path="key.pem")
    request = UserInfoRequest(
        address=URL,
        token=TOKEN,
        expected_sub=SUB,
        mtls=mtls,
        token_placement=UserInfoTokenPlacement.FORM_BODY,
    )
    assert request.mtls is mtls


@pytest.mark.parametrize("placement", ["form_body", None])
def test_an_untyped_placement_is_refused(placement: object) -> None:
    # Sent in the header instead, it would look like the option worked.
    with pytest.raises(InvalidArgumentError) as exc:
        UserInfoRequest(
            address=URL,
            token=TOKEN,
            expected_sub=SUB,
            token_placement=placement,  # type: ignore[arg-type]
        )
    assert (exc.value.argument, exc.value.kind) == (
        "token_placement",
        InvalidArgumentKind.INVALID_TYPE,
    )


def test_the_placement_enum_is_public_in_both_apis() -> None:
    assert aio.UserInfoTokenPlacement is UserInfoTokenPlacement
    assert "UserInfoTokenPlacement" in pim.__all__
    assert "UserInfoTokenPlacement" in aio.__all__
