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

import json
from pathlib import Path
import time
from urllib.parse import parse_qs, urlsplit

import app as harness_app
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient
import httpx
import jwt
from jwt.algorithms import RSAAlgorithm
import pytest
import respx
import run_tests
from run_tests import (
    LOGOUT_PROFILES,
    config_authorize_params,
    drive_rp_authorize,
    select_config_modules,
)

from py_identity_model import DiscoveryDocumentResponse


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


# --- max_age reaches the library's auth_time check (OIDC Core §3.1.3.7 step 12)

MAX_AGE_ISSUER = "https://op-max-age.example.com/"
_RP_SIGNING_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _mock_max_age_op(id_token_claims: dict) -> None:
    # ``id_token_claims`` is read when the token request arrives, so the caller
    # can fill in the nonce the RP sent after /authorize.
    """Serve discovery, JWKS and a token response carrying a signed ID Token."""
    jwk = json.loads(RSAAlgorithm.to_jwk(_RP_SIGNING_KEY.public_key()))
    respx.get(f"{MAX_AGE_ISSUER}.well-known/openid-configuration").mock(
        return_value=httpx.Response(
            200,
            json={
                "issuer": MAX_AGE_ISSUER,
                "jwks_uri": f"{MAX_AGE_ISSUER}jwks",
                "authorization_endpoint": f"{MAX_AGE_ISSUER}auth",
                "token_endpoint": f"{MAX_AGE_ISSUER}token",
                "response_types_supported": ["code"],
                "subject_types_supported": ["public"],
                "id_token_signing_alg_values_supported": ["RS256"],
            },
        )
    )
    respx.get(f"{MAX_AGE_ISSUER}jwks").mock(
        return_value=httpx.Response(
            200, json={"keys": [{**jwk, "kid": "k-max-age", "use": "sig"}]}
        )
    )

    def _token(request: httpx.Request) -> httpx.Response:
        id_token = jwt.encode(
            id_token_claims,
            _RP_SIGNING_KEY,
            algorithm="RS256",
            headers={"kid": "k-max-age"},
        )
        return httpx.Response(
            200,
            json={"access_token": "at-1", "token_type": "Bearer", "id_token": id_token},
        )

    respx.post(f"{MAX_AGE_ISSUER}token").mock(side_effect=_token)


@pytest.mark.parametrize(
    ("auth_time_offset", "expected_status"),
    [(None, "error"), (-5, "success"), (-3600, "error")],
)
@respx.mock
def test_a_max_age_flow_checks_auth_time(
    auth_time_offset: int | None, expected_status: str
) -> None:
    # §3.1.3.7 step 12: with max_age requested, auth_time MUST be present and
    # recent enough. The check is the library's; the RP passes the max_age it
    # sent on /authorize to validate_id_token.
    harness_app.sessions.clear()
    test_id = f"t-max-age-{auth_time_offset}"
    now = int(time.time())
    claims: dict = {}
    _mock_max_age_op(claims)
    client = TestClient(harness_app.app)
    authorize = client.get(
        "/authorize",
        params={
            "issuer": MAX_AGE_ISSUER,
            "client_id": "conformance-rp",
            "client_secret": "conformance-rp-secret",
            "max_age": "60",
            "test_id": test_id,
        },
        follow_redirects=False,
    )
    query = parse_qs(urlsplit(authorize.headers["location"]).query)
    claims.update(
        {
            "iss": MAX_AGE_ISSUER,
            "sub": "user-1",
            "aud": "conformance-rp",
            "iat": now,
            "exp": now + 300,
            "nonce": query["nonce"][0],
        }
    )
    if auth_time_offset is not None:
        claims["auth_time"] = now + auth_time_offset
    client.get("/callback", params={"code": "c-1", "state": query["state"][0]})
    result = harness_app.test_results.pop(test_id).result
    assert result["status"] == expected_status
    if expected_status == "error":
        assert "auth_time" in result["error"]


@pytest.mark.parametrize(
    ("value", "expected"), [("0", 0), ("3600", 3600), (None, None)]
)
@respx.mock
def test_authorize_keeps_max_age_on_the_session(
    value: str | None, expected: int | None
) -> None:
    harness_app.sessions.clear()
    response = _authorize(**({} if value is None else {"max_age": value}))
    assert response.status_code == httpx.codes.FOUND
    [session] = harness_app.sessions.values()
    assert session.max_age == expected


@respx.mock
def test_refresh_does_not_reapply_max_age(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # max_age bounds the original authentication, checked on the original ID
    # Token. A refreshed ID Token may omit auth_time (§12.2), and a refresh
    # after max_age seconds is not a stale login, so the refreshed token is
    # validated for continuity without max_age.
    calls: list[dict] = []

    def _spy(id_token: str, **kwargs: object) -> dict:
        calls.append(kwargs)
        return {"iss": ISSUER, "sub": "user-1", "aud": "conformance-rp"}

    monkeypatch.setattr(harness_app, "validate_id_token", _spy)
    respx.post(f"{ISSUER}token").mock(
        return_value=httpx.Response(
            200,
            json={"access_token": "at-2", "token_type": "Bearer", "id_token": "r.t.x"},
        )
    )
    session = harness_app.AuthSession(
        issuer=ISSUER,
        state="s-1",
        nonce="n-1",
        client_id="conformance-rp",
        client_secret="conformance-rp-secret",
        refresh=True,
        max_age=600,
    )
    harness_app._refresh_tokens(
        session,
        DiscoveryDocumentResponse(
            is_successful=True, issuer=ISSUER, token_endpoint=f"{ISSUER}token"
        ),
        {"refresh_token": "rt-1"},
        {"iss": ISSUER, "sub": "user-1", "aud": "conformance-rp"},
        harness_app._get_http_client(),
    )
    assert [call.get("max_age") for call in calls] == [None]


# --- prompt is a space-delimited list (OIDC Core §3.1.2.1)


@pytest.mark.parametrize("prompt", ["login consent", "select_account", "none"])
@respx.mock
def test_authorize_accepts_a_prompt_list(prompt: str) -> None:
    response = _authorize(prompt=prompt)
    assert response.status_code == httpx.codes.FOUND
    query = parse_qs(urlsplit(response.headers["location"]).query)
    assert query["prompt"] == [prompt]


@pytest.mark.parametrize(
    "prompt", ["none login", "login bogus", "", " ", "login  consent"]
)
def test_authorize_refuses_a_malformed_prompt_list(prompt: str) -> None:
    # 'none' MUST NOT be combined with any other value (§3.1.2.1).
    with respx.mock(assert_all_called=False) as mock:
        response = TestClient(harness_app.app).get(
            "/authorize",
            params={"issuer": ISSUER, "client_id": "conformance-rp", "prompt": prompt},
            follow_redirects=False,
        )
        assert mock.calls.call_count == 0
    assert (response.status_code, response.json()["error"]) == (
        httpx.codes.BAD_REQUEST,
        "invalid_prompt",
    )


# --- the plan config's prompt / max_age reach the RP, or the run fails


@pytest.mark.parametrize(
    ("config", "message"),
    [
        ({"prompt": 7}, "'prompt' must be a string"),
        ({"prompt": ["none"]}, "'prompt' must be a string"),
        ({"max_age": "0"}, "'max_age' must be a non-negative integer"),
        ({"max_age": True}, "'max_age' must be a non-negative integer"),
        ({"max_age": -1}, "'max_age' must be a non-negative integer"),
        ({"max_age": 1.5}, "'max_age' must be a non-negative integer"),
    ],
)
def test_a_malformed_prompt_or_max_age_fails_loudly(config: dict, message: str) -> None:
    with pytest.raises(ValueError, match=message):
        config_authorize_params(config, profile="comprehensive-form-post-rp")


@pytest.mark.parametrize("profile", sorted(LOGOUT_PROFILES))
def test_prompt_on_a_logout_profile_fails_loudly(profile: str) -> None:
    # The logout flow builds its own authorization request and would drop them.
    with pytest.raises(ValueError, match="logout"):
        config_authorize_params({"max_age": 0}, profile=profile)


def test_config_authorize_params_defaults_to_neither() -> None:
    assert config_authorize_params({}, profile="basic-rp") == (None, None)


class _FakeSuite:
    """The suite API run_plan / run_test_module drive, without a suite."""

    base_url = "http://suite.test"

    def __init__(self, modules: list[str]) -> None:
        self._modules = modules

    def create_plan(self, *args: object, **kwargs: object) -> dict:
        return {"id": "plan-1", "modules": [{"testModule": m} for m in self._modules]}

    def create_test_module(self, test_name: str, plan_id: str) -> dict:
        return {"id": f"id-{test_name}", "url": ISSUER}

    def get_test_info(self, module_id: str) -> dict:
        return {"status": "WAITING"}

    def poll_until_done(self, module_id: str) -> dict:
        return {"status": "FINISHED", "result": "PASSED"}

    def get_test_log(self, module_id: str) -> list:
        return []


@pytest.mark.parametrize(
    ("module", "flows"),
    [
        ("oidcc-client-test-form-post-error", 1),
        ("oidcc-client-test-signing-key-rotation", 2),
    ],
)
def test_run_plan_sends_the_config_prompt_and_max_age(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, module: str, flows: int
) -> None:
    config_path = tmp_path / "plan.json"
    config_path.write_text(
        json.dumps(
            {
                "plan_name": "oidcc-client-test-plan",
                "variant": {},
                "alias": "a",
                "modules": [module],
                "prompt": "none",
                "max_age": 0,
            }
        )
    )
    sent: list[tuple[object, object]] = []

    def _drive(**kwargs: object) -> list[str]:
        sent.append((kwargs.get("prompt"), kwargs.get("max_age")))
        return []

    monkeypatch.setattr(
        run_tests, "ConformanceSuiteClient", lambda *a, **k: _FakeSuite([module])
    )
    monkeypatch.setattr(run_tests, "drive_rp_authorize", _drive)
    monkeypatch.setattr(run_tests, "_clear_rp_cache", lambda url: None)
    monkeypatch.setattr(run_tests, "_fetch_rp_result", lambda url, mid: None)
    monkeypatch.setattr(run_tests.time, "sleep", lambda s: None)
    monkeypatch.setattr(
        run_tests,
        "load_manifest",
        lambda profile: {module: run_tests.ModuleExpectation(expect="accept")},
    )
    run_tests.run_plan(str(config_path), profile="comprehensive-rp")
    assert sent == [("none", 0)] * flows


def test_run_plan_exits_on_a_malformed_max_age(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    config_path = tmp_path / "plan.json"
    config_path.write_text(
        json.dumps({"plan_name": "p", "variant": {}, "alias": "a", "max_age": "0"})
    )
    monkeypatch.setattr(
        run_tests,
        "ConformanceSuiteClient",
        lambda *a, **k: pytest.fail("the suite must not be contacted"),
    )
    with pytest.raises(SystemExit) as exc:
        run_tests.run_plan(str(config_path), profile="comprehensive-rp")
    assert exc.value.code == 1
    assert str(config_path) in caplog.text
