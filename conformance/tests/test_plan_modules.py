"""Tests for config-declared module subsets and authorize prompt/max_age (#1334).

``oidcc-client-test-plan`` ("Comprehensive") carries 39 modules; most repeat
the Basic, Config and Dynamic plans. A plan config may list the modules it
runs (``modules``): the runner keeps exactly those, and a listed module the
suite does not offer fails the run instead of shrinking it.

``oidcc-client-test-form-post-error`` requires the authorization request to
carry ``prompt=none`` and ``max_age=0`` (OIDC Core §3.1.2.1), so the OP answers
with a ``login_required`` error the RP must handle.
"""

from __future__ import annotations

from urllib.parse import parse_qs, urlsplit

import app as harness_app
import httpx
import pytest
import respx
from fastapi.testclient import TestClient
from run_tests import drive_rp_authorize, select_config_modules


PLAN_MODULES = [
    "oidcc-client-test",
    "oidcc-client-test-missing-aud",
    "oidcc-client-test-invalid-sig-es256",
    "oidcc-client-test-userinfo-bearer-header",
]
ISSUER = "https://op.example.com/"


def test_no_subset_keeps_every_module() -> None:
    assert select_config_modules(PLAN_MODULES, None) == PLAN_MODULES


def test_subset_keeps_the_listed_modules_in_plan_order() -> None:
    selected = select_config_modules(
        PLAN_MODULES,
        ["oidcc-client-test-userinfo-bearer-header", "oidcc-client-test-missing-aud"],
    )
    assert selected == [
        "oidcc-client-test-missing-aud",
        "oidcc-client-test-userinfo-bearer-header",
    ]


def test_a_listed_module_the_plan_lacks_fails_loudly() -> None:
    with pytest.raises(ValueError, match="oidcc-client-test-invalid-sig-hs256"):
        select_config_modules(
            PLAN_MODULES,
            ["oidcc-client-test-missing-aud", "oidcc-client-test-invalid-sig-hs256"],
        )


@pytest.mark.parametrize(
    ("modules", "message"),
    [
        ([], "must list at least one module"),
        ("oidcc-client-test", "must be a list of module names"),
        ([7], "must be a list of module names"),
        (
            ["oidcc-client-test-missing-aud", "oidcc-client-test-missing-aud"],
            "listed more than once: oidcc-client-test-missing-aud",
        ),
    ],
)
def test_a_malformed_subset_fails_loudly(modules: object, message: str) -> None:
    with pytest.raises(ValueError, match=message):
        select_config_modules(PLAN_MODULES, modules)


@respx.mock
def test_runner_sends_prompt_and_max_age() -> None:
    route = respx.get("http://rp.test/authorize").mock(
        return_value=httpx.Response(200, text="ok")
    )
    drive_rp_authorize(
        rp_base_url="http://rp.test",
        issuer=ISSUER,
        client_id="conformance-rp",
        client_secret="",
        test_id="t-1",
        prompt="none",
        max_age=0,
    )
    params = route.calls.last.request.url.params
    assert (params["prompt"], params["max_age"]) == ("none", "0")


@respx.mock
def test_runner_omits_prompt_and_max_age_by_default() -> None:
    route = respx.get("http://rp.test/authorize").mock(
        return_value=httpx.Response(200, text="ok")
    )
    drive_rp_authorize(
        rp_base_url="http://rp.test",
        issuer=ISSUER,
        client_id="conformance-rp",
        client_secret="",
        test_id="t-1",
    )
    params = route.calls.last.request.url.params
    assert ("prompt" in params, "max_age" in params) == (False, False)


def _authorize(**params: str) -> httpx.Response:
    disco = {
        "issuer": ISSUER,
        "jwks_uri": f"{ISSUER}jwks",
        "authorization_endpoint": f"{ISSUER}auth",
        "token_endpoint": f"{ISSUER}token",
        "response_types_supported": ["code"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["RS256"],
    }
    respx.get(f"{ISSUER}.well-known/openid-configuration").mock(
        return_value=httpx.Response(200, json=disco)
    )
    return TestClient(harness_app.app).get(
        "/authorize",
        params={"issuer": ISSUER, "client_id": "conformance-rp", **params},
        follow_redirects=False,
    )


@respx.mock
def test_authorize_forwards_prompt_and_max_age_to_the_op() -> None:
    response = _authorize(prompt="none", max_age="0")
    assert response.status_code == httpx.codes.FOUND
    query = parse_qs(urlsplit(response.headers["location"]).query)
    assert (query["prompt"], query["max_age"]) == (["none"], ["0"])


@respx.mock
def test_authorize_sends_neither_by_default() -> None:
    response = _authorize()
    assert response.status_code == httpx.codes.FOUND
    query = parse_qs(urlsplit(response.headers["location"]).query)
    assert ("prompt" in query, "max_age" in query) == (False, False)


@pytest.mark.parametrize(
    ("params", "error"),
    [
        ({"prompt": "sometimes"}, "invalid_prompt"),
        ({"max_age": "-1"}, "invalid_max_age"),
    ],
)
def test_authorize_refuses_an_invalid_prompt_or_max_age(
    params: dict[str, str], error: str
) -> None:
    with respx.mock(assert_all_called=False) as mock:
        response = TestClient(harness_app.app).get(
            "/authorize",
            params={"issuer": ISSUER, "client_id": "conformance-rp", **params},
            follow_redirects=False,
        )
        assert mock.calls.call_count == 0
    assert (response.status_code, response.json()["error"]) == (
        httpx.codes.BAD_REQUEST,
        error,
    )


@pytest.mark.parametrize(
    "flag", ["use_request_uri", "fapi2", "jarm", "mtls", "signed_request"]
)
def test_prompt_on_a_flow_that_cannot_carry_it_fails_loudly(flag: str) -> None:
    # Only the plain code-flow request carries prompt/max_age; the other flows
    # build their request elsewhere, so the RP refuses instead of dropping them.
    with respx.mock(assert_all_called=False) as mock:
        response = TestClient(harness_app.app).get(
            "/authorize",
            params={
                "issuer": ISSUER,
                "client_id": "conformance-rp",
                "prompt": "none",
                flag: "true",
                "test_id": f"t-prompt-{flag}",
            },
            follow_redirects=False,
        )
        assert mock.calls.call_count == 0
    assert (response.status_code, response.json()["error"]) == (
        httpx.codes.BAD_REQUEST,
        "prompt_unsupported",
    )
    recorded = harness_app.test_results.pop(f"t-prompt-{flag}").result
    assert recorded["error"].split(":", 1)[0] == "prompt_unsupported"
