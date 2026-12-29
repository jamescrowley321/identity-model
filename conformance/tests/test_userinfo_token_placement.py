"""Tests for the UserInfo access-token placement wiring (#1354).

``oidcc-client-test-userinfo-bearer-body`` requires the access token as a
form-encoded body parameter (RFC 6750 §2.2). A plan config names the placement
for that module; the runner sends it to the RP, and the RP passes it to the
library's ``UserInfoRequest``. Every other module keeps the Authorization
header.
"""

from __future__ import annotations

from urllib.parse import parse_qs

import app as harness_app
from fake_suite import RunFakePlan
from fastapi.testclient import TestClient
import httpx
import pytest
import respx
from run_tests import (
    AUTH_NO_USERINFO_TESTS,
    DISCOVERY_ONLY_TESTS,
    DYNAMIC_REGISTER_ONLY_TESTS,
    LOGOUT_PROFILES,
    config_userinfo_token_placements,
    drive_rp_authorize,
)

from py_identity_model import DiscoveryDocumentResponse, UserInfoTokenPlacement


ISSUER = "https://op-userinfo.example.com/"
BODY_MODULE = "oidcc-client-test-userinfo-bearer-body"
HEADER_MODULE = "oidcc-client-test-userinfo-bearer-header"
KEY = "module_userinfo_token_placement"


def _authorize(**params: str) -> httpx.Response:
    return TestClient(harness_app.app).get(
        "/authorize",
        params={"issuer": ISSUER, "client_id": "conformance-rp", **params},
        follow_redirects=False,
    )


def _fetch(placement: UserInfoTokenPlacement) -> httpx.Request:
    """Fetch UserInfo as /callback does; return the request the OP received."""
    respx.get(f"{ISSUER}jwks").mock(return_value=httpx.Response(200, json={"keys": []}))
    userinfo = respx.route(url=f"{ISSUER}userinfo").mock(
        return_value=httpx.Response(200, json={"sub": "user-1"})
    )
    claims = harness_app._fetch_userinfo(
        harness_app.AuthSession(
            issuer=ISSUER, state="s", nonce="n", userinfo_token_placement=placement
        ),
        DiscoveryDocumentResponse(
            is_successful=True,
            issuer=ISSUER,
            jwks_uri=f"{ISSUER}jwks",
            userinfo_endpoint=f"{ISSUER}userinfo",
        ),
        "at-1",
        "user-1",
        harness_app._get_http_client(),
    )
    assert claims == {"sub": "user-1"}
    return userinfo.calls.last.request


@respx.mock
def test_a_form_body_session_posts_the_token() -> None:
    sent = _fetch(UserInfoTokenPlacement.FORM_BODY)
    assert (sent.method, parse_qs(sent.content.decode())) == (
        "POST",
        {"access_token": ["at-1"]},
    )
    assert "Authorization" not in sent.headers


@respx.mock
def test_a_header_session_sends_the_bearer_header() -> None:
    sent = _fetch(UserInfoTokenPlacement.AUTHORIZATION_HEADER)
    assert (sent.method, sent.headers["Authorization"], sent.content) == (
        "GET",
        "Bearer at-1",
        b"",
    )


@pytest.mark.parametrize(
    ("params", "expected"),
    [
        (
            {"userinfo_token_placement": "form_body"},
            UserInfoTokenPlacement.FORM_BODY,
        ),
        ({}, UserInfoTokenPlacement.AUTHORIZATION_HEADER),
    ],
    ids=["form-body", "default"],
)
@respx.mock
def test_authorize_keeps_the_placement_on_the_session(
    params: dict[str, str], expected: UserInfoTokenPlacement
) -> None:
    harness_app.sessions.clear()
    respx.get(f"{ISSUER}.well-known/openid-configuration").mock(
        return_value=httpx.Response(
            200,
            json={
                "issuer": ISSUER,
                "jwks_uri": f"{ISSUER}jwks",
                "authorization_endpoint": f"{ISSUER}auth",
                "token_endpoint": f"{ISSUER}token",
                "response_types_supported": ["code"],
                "subject_types_supported": ["public"],
                "id_token_signing_alg_values_supported": ["RS256"],
            },
        )
    )
    assert _authorize(**params).status_code == httpx.codes.FOUND
    [session] = harness_app.sessions.values()
    assert session.userinfo_token_placement is expected


@pytest.mark.parametrize(
    ("params", "error"),
    [
        ({"userinfo_token_placement": "query"}, "invalid_userinfo_token_placement"),
        *(
            (
                {"userinfo_token_placement": "form_body", flag: "true"},
                "userinfo_token_placement_unsupported",
            )
            for flag in ("fapi2", "jarm", "mtls", "signed_request")
        ),
    ],
    ids=["unknown", "fapi2", "jarm", "mtls", "signed_request"],
)
def test_a_placement_the_flow_cannot_use_is_refused(
    params: dict[str, str], error: str
) -> None:
    with respx.mock(assert_all_called=False) as mock:
        response = _authorize(test_id="t-placement", **params)
        assert mock.calls.call_count == 0
    assert (response.status_code, response.json()["error"]) == (
        httpx.codes.BAD_REQUEST,
        error,
    )
    recorded = harness_app.test_results.pop("t-placement").result
    assert recorded["error"].split(":", 1)[0] == error


# --- runner


@pytest.mark.parametrize("placement", ["form_body", None])
@respx.mock
def test_the_runner_sends_the_placement_only_when_set(placement: str | None) -> None:
    route = respx.get("http://rp.test/authorize").mock(return_value=httpx.Response(200))
    drive_rp_authorize(
        rp_base_url="http://rp.test",
        issuer=ISSUER,
        client_id="conformance-rp",
        client_secret="",
        test_id="t-1",
        userinfo_token_placement=placement,
    )
    params = route.calls.last.request.url.params
    assert params.get("userinfo_token_placement") == placement


def test_no_placements_by_default() -> None:
    assert (
        config_userinfo_token_placements({}, [BODY_MODULE], profile="comprehensive-rp")
        == {}
    )


@pytest.mark.parametrize(
    ("placements", "message"),
    [
        ("form_body", "must map module names"),
        ({BODY_MODULE: True}, "must map module names"),
        ({"oidcc-client-test-other": "form_body"}, "oidcc-client-test-other"),
    ],
    ids=["not-a-map", "not-a-string", "module-not-run"],
)
def test_malformed_placements_fail_loudly(placements: object, message: str) -> None:
    with pytest.raises(ValueError, match=message):
        config_userinfo_token_placements(
            {KEY: placements}, [BODY_MODULE], profile="comprehensive-rp"
        )


@pytest.mark.parametrize("profile", sorted(LOGOUT_PROFILES))
def test_placements_on_a_logout_profile_fail_loudly(profile: str) -> None:
    with pytest.raises(ValueError, match="logout"):
        config_userinfo_token_placements(
            {KEY: {BODY_MODULE: "form_body"}}, [BODY_MODULE], profile=profile
        )


@pytest.mark.parametrize(
    "module",
    sorted(DISCOVERY_ONLY_TESTS | DYNAMIC_REGISTER_ONLY_TESTS | AUTH_NO_USERINFO_TESTS),
)
def test_a_placement_on_a_module_without_userinfo_fails_loudly(module: str) -> None:
    with pytest.raises(ValueError, match=module):
        config_userinfo_token_placements(
            {KEY: {module: "form_body"}}, [module], profile="comprehensive-rp"
        )


def _sent(
    run_fake_plan: RunFakePlan, modules: list[str], placements: dict[str, str]
) -> list[tuple[object, object]]:
    """Run a plan against the fake suite; return (module, value) per flow."""
    flows = run_fake_plan(modules, {KEY: placements})
    return [(flow["test_name"], flow["userinfo_token_placement"]) for flow in flows]


def test_run_plan_sends_the_placement_to_its_module_only(
    run_fake_plan: RunFakePlan,
) -> None:
    sent = _sent(
        run_fake_plan, [HEADER_MODULE, BODY_MODULE], {BODY_MODULE: "form_body"}
    )
    assert dict(sent) == {HEADER_MODULE: None, BODY_MODULE: "form_body"}


def test_run_plan_sends_the_placement_on_both_flows_of_a_double_module(
    run_fake_plan: RunFakePlan,
) -> None:
    module = "oidcc-client-test-signing-key-rotation"
    sent = _sent(run_fake_plan, [module], {module: "form_body"})
    assert sent == [(module, "form_body"), (module, "form_body")]


def test_run_plan_exits_on_a_placement_for_a_module_it_does_not_run(
    run_fake_plan: RunFakePlan, caplog: pytest.LogCaptureFixture
) -> None:
    with pytest.raises(SystemExit) as exc:
        _sent(run_fake_plan, [HEADER_MODULE], {BODY_MODULE: "form_body"})
    assert exc.value.code == 1
    assert BODY_MODULE in caplog.text
