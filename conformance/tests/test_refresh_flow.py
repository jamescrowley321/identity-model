"""Tests for the Refresh Token RP plan wiring (#1144).

``oidcc-client-refreshtoken-test-plan`` expects the RP to exchange the code,
refresh (RFC 6749 §6), and call UserInfo only with a refreshed token whose ID
Token keeps the original ``iss``/``sub``/``aud`` (OIDC Core §12.2). The
continuity check is the library's (``validate_id_token(original_claims=...)``);
these tests pin that the harness calls it with the original claims and the
original nonce, records its typed rejection, and that the runner asks for the
refresh flow on this plan only.
"""

from __future__ import annotations

import json
from pathlib import Path
from urllib.parse import parse_qs

import app as harness_app
import httpx
import pytest
import respx
from fastapi.testclient import TestClient
from run_tests import drive_rp_authorize, load_manifest

from py_identity_model import (
    ClientAuthMethod,
    DiscoveryDocumentResponse,
    RefreshNonce,
    RefreshTokenResponse,
)
from py_identity_model.exceptions import (
    IdTokenRefreshContinuityError,
    RefreshContinuityClaim,
)


CONFORMANCE_DIR = Path(__file__).parent.parent
ISSUER = "https://op.example.com/"
TOKEN_ENDPOINT = "https://op.example.com/token"
ORIGINAL_CLAIMS = {
    "iss": ISSUER,
    "sub": "user-1",
    "aud": "conformance-rp",
    "iat": 1_700_000_000,
    "exp": 1_700_003_600,
    "nonce": "n-1",
}


def _session(**overrides) -> harness_app.AuthSession:
    fields = {
        "issuer": ISSUER,
        "state": "s-1",
        "nonce": "n-1",
        "client_id": "conformance-rp",
        "client_secret": "conformance-rp-secret",
        "refresh": True,
    }
    fields.update(overrides)
    session = harness_app.AuthSession(**fields)
    session.result["test_id"] = "t-1"
    return session


def _disco() -> DiscoveryDocumentResponse:
    return DiscoveryDocumentResponse(
        is_successful=True, issuer=ISSUER, token_endpoint=TOKEN_ENDPOINT
    )


@pytest.fixture
def validate_spy(monkeypatch: pytest.MonkeyPatch) -> list[dict]:
    """Replace the library call with a recorder; return what it was given."""
    calls: list[dict] = []

    def _spy(id_token: str, **kwargs: object) -> dict:
        calls.append({"id_token": id_token, **kwargs})
        return {**ORIGINAL_CLAIMS, "iat": ORIGINAL_CLAIMS["iat"] + 60}

    monkeypatch.setattr(harness_app, "validate_id_token", _spy)
    return calls


@respx.mock
def test_refresh_validates_the_refreshed_id_token_against_the_original(
    validate_spy: list[dict],
) -> None:
    route = respx.post(TOKEN_ENDPOINT).mock(
        return_value=httpx.Response(
            200,
            json={
                "access_token": "at-2",
                "token_type": "Bearer",
                "id_token": "refreshed.id.token",
                "refresh_token": "rt-2",
            },
        )
    )
    result = harness_app._refresh_tokens(
        _session(),
        _disco(),
        {"refresh_token": "rt-1"},
        ORIGINAL_CLAIMS,
        harness_app._get_http_client(),
    )
    assert result == (
        "at-2",
        {**ORIGINAL_CLAIMS, "iat": ORIGINAL_CLAIMS["iat"] + 60},
    )
    sent = parse_qs(route.calls.last.request.content.decode())
    assert {k: v for k, v in sent.items()} == {
        "grant_type": ["refresh_token"],
        "refresh_token": ["rt-1"],
    }
    assert len(validate_spy) == 1
    call = validate_spy[0]
    assert (
        call["id_token"],
        call["issuer"],
        call["nonce"],
        call["original_claims"],
    ) == ("refreshed.id.token", ISSUER, RefreshNonce("n-1"), ORIGINAL_CLAIMS)


@respx.mock
def test_continuity_rejection_is_recorded_under_its_typed_kind(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _reject(id_token: str, **kwargs: object) -> dict:
        raise IdTokenRefreshContinuityError(RefreshContinuityClaim.SUB)

    monkeypatch.setattr(harness_app, "validate_id_token", _reject)
    respx.post(TOKEN_ENDPOINT).mock(
        return_value=httpx.Response(
            200,
            json={"access_token": "at-2", "token_type": "Bearer", "id_token": "x.y.z"},
        )
    )
    session = _session()
    result = harness_app._refresh_tokens(
        session,
        _disco(),
        {"refresh_token": "rt-1"},
        ORIGINAL_CLAIMS,
        harness_app._get_http_client(),
    )
    assert getattr(result, "status_code", None) == httpx.codes.BAD_REQUEST
    assert session.result["status"] == "error"
    assert session.result["error"] == (
        "invalid_subject: "
        + IdTokenRefreshContinuityError(RefreshContinuityClaim.SUB).message
    )
    assert harness_app.test_results["t-1"] is session


@respx.mock
def test_refresh_without_an_id_token_keeps_the_original_claims(
    validate_spy: list[dict],
) -> None:
    # §12.2: the refresh response might not contain an id_token.
    respx.post(TOKEN_ENDPOINT).mock(
        return_value=httpx.Response(
            200, json={"access_token": "at-2", "token_type": "Bearer"}
        )
    )
    result = harness_app._refresh_tokens(
        _session(),
        _disco(),
        {"refresh_token": "rt-1"},
        ORIGINAL_CLAIMS,
        harness_app._get_http_client(),
    )
    assert (result, validate_spy) == (("at-2", ORIGINAL_CLAIMS), [])


def test_no_refresh_token_fails_loudly(validate_spy: list[dict]) -> None:
    session = _session()
    result = harness_app._refresh_tokens(
        session, _disco(), {}, ORIGINAL_CLAIMS, harness_app._get_http_client()
    )
    assert getattr(result, "status_code", None) == httpx.codes.BAD_REQUEST
    assert session.result["error"] == (
        "refresh: token response carried no refresh_token"
    )
    assert validate_spy == []


@respx.mock
def test_refused_refresh_is_recorded(validate_spy: list[dict]) -> None:
    respx.post(TOKEN_ENDPOINT).mock(
        return_value=httpx.Response(400, json={"error": "invalid_grant"})
    )
    session = _session()
    result = harness_app._refresh_tokens(
        session,
        _disco(),
        {"refresh_token": "rt-1"},
        ORIGINAL_CLAIMS,
        harness_app._get_http_client(),
    )
    assert getattr(result, "status_code", None) == httpx.codes.BAD_REQUEST
    assert session.result["error"] == (
        "refresh: Token refresh failed with status code: 400"
    )
    assert validate_spy == []


@respx.mock
def test_refresh_without_an_access_token_fails_loudly(
    validate_spy: list[dict],
) -> None:
    # RFC 6749 §5.1: a successful token response REQUIRES access_token. The
    # library's refresh_token enforces it; the harness records its error.
    respx.post(TOKEN_ENDPOINT).mock(
        return_value=httpx.Response(
            200, json={"token_type": "Bearer", "id_token": "refreshed.id.token"}
        )
    )
    session = _session()
    result = harness_app._refresh_tokens(
        session,
        _disco(),
        {"refresh_token": "rt-1"},
        ORIGINAL_CLAIMS,
        harness_app._get_http_client(),
    )
    assert getattr(result, "status_code", None) == httpx.codes.BAD_REQUEST
    assert session.result["error"] == (
        "refresh: Token response is missing required fields per RFC 6749 "
        "Section 5.1: access_token"
    )
    assert validate_spy == []


@pytest.mark.parametrize("method", [None, ClientAuthMethod.SELF_SIGNED_TLS_CLIENT_AUTH])
def test_refresh_uses_the_session_client(
    monkeypatch: pytest.MonkeyPatch, method: ClientAuthMethod | None
) -> None:
    shared = harness_app._get_http_client()
    seen: list[object] = []

    def _refresh(request: object, *, http_client: object) -> object:
        seen.append(http_client)
        return RefreshTokenResponse(
            is_successful=False, error="stopped after the client was chosen"
        )

    monkeypatch.setattr(harness_app, "refresh_token", _refresh)
    harness_app._refresh_tokens(
        _session(client_auth_method=method),
        _disco(),
        {"refresh_token": "rt-1"},
        ORIGINAL_CLAIMS,
        shared,
    )
    assert seen == [
        harness_app._client_for_session(_session(client_auth_method=method), shared)
    ]
    assert seen == [shared if method is None else None]


def test_refresh_config_names_the_suite_plan() -> None:
    config = json.loads((CONFORMANCE_DIR / "configs/refresh-token-rp.json").read_text())
    assert (config["plan_name"], config["refresh"], config["variant"]) == (
        "oidcc-client-refreshtoken-test-plan",
        True,
        {
            "client_registration": "static_client",
            "client_auth_type": "client_secret_basic",
            "response_type": "code",
            "response_mode": "default",
            "request_type": "plain_http_request",
        },
    )


def test_refresh_manifest_requires_the_typed_reasons() -> None:
    manifest = load_manifest("refresh-token-rp")
    assert {
        name: (exp.expect.value, sorted(exp.reasons)) for name, exp in manifest.items()
    } == {
        "oidcc-client-test-refresh-token": ("accept", []),
        "oidcc-client-test-refresh-token-invalid-issuer": (
            "reject",
            ["invalid_issuer"],
        ),
        "oidcc-client-test-refresh-token-invalid-sub": ("reject", ["invalid_subject"]),
    }


@pytest.mark.parametrize("refresh", [True, False])
@respx.mock
def test_runner_asks_the_rp_for_the_refresh_flow(refresh: bool) -> None:
    route = respx.get("http://rp.test/authorize").mock(
        return_value=httpx.Response(200, text="ok")
    )
    drive_rp_authorize(
        rp_base_url="http://rp.test",
        issuer=ISSUER,
        client_id="conformance-rp",
        client_secret="",
        test_id="t-1",
        refresh=refresh,
    )
    assert route.calls.last.request.url.params["refresh"] == str(refresh).lower()


@pytest.mark.parametrize(("value", "expected"), [("true", True), ("false", False)])
@respx.mock
def test_authorize_records_the_refresh_flag(value: str, expected: bool) -> None:
    from fastapi.testclient import TestClient

    disco = {
        "issuer": ISSUER,
        "jwks_uri": f"{ISSUER}jwks",
        "authorization_endpoint": f"{ISSUER}auth",
        "token_endpoint": TOKEN_ENDPOINT,
        "response_types_supported": ["code"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["RS256"],
    }
    respx.get(f"{ISSUER}.well-known/openid-configuration").mock(
        return_value=httpx.Response(200, json=disco)
    )
    harness_app.sessions.clear()
    response = TestClient(harness_app.app).get(
        "/authorize",
        params={"issuer": ISSUER, "client_id": "conformance-rp", "refresh": value},
        follow_redirects=False,
    )
    assert response.status_code == httpx.codes.FOUND
    [session] = harness_app.sessions.values()
    assert session.refresh is expected


@pytest.mark.parametrize("flag", ["fapi2", "jarm", "signed_request"])
def test_refresh_with_a_fapi_profile_fails_loudly(flag: str) -> None:
    # The refresh request authenticates with the client secret only; a FAPI
    # 2.0 session (private_key_jwt + DPoP, or mTLS) would be refreshed with
    # the wrong client authentication, so the combination is refused before
    # any request is sent.
    with respx.mock(assert_all_called=False) as mock:
        resp = TestClient(harness_app.app).get(
            "/authorize",
            params={
                "issuer": ISSUER,
                "client_id": "conformance-rp",
                "refresh": "true",
                flag: "true",
                "test_id": f"t-refresh-{flag}",
            },
            follow_redirects=False,
        )
        assert mock.calls.call_count == 0
    detail = (
        "refresh=true supports client_secret authentication only, not "
        "fapi2, jarm or signed_request"
    )
    assert (resp.status_code, resp.json()) == (
        httpx.codes.BAD_REQUEST,
        {"error": "refresh_unsupported", "detail": detail},
    )
    assert harness_app.test_results.pop(f"t-refresh-{flag}").result == {
        "test_id": f"t-refresh-{flag}",
        "status": "error",
        "error": f"refresh_unsupported: {detail}",
    }
