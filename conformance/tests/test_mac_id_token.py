"""Tests for the MAC-signed ID Token wiring (#1353).

``oidcc-client-test-invalid-sig-hs256`` registers the client with
``id_token_signed_response_alg=HS256`` and signs the ID Token with the client
secret, then breaks the MAC. A plan config names that module's registered
algorithm; the runner sends it to the RP, and the RP validates with the
library's ``ClientSecretKey`` (OIDC Core §3.1.3.7 step 8). Every other module
keeps the OP's published keys.
"""

from __future__ import annotations

import time
from urllib.parse import parse_qs, urlsplit

import app as harness_app
from fake_suite import RunFakePlan
from fastapi.testclient import TestClient
import httpx
import jwt
import pytest
import respx
from run_tests import (
    DISCOVERY_ONLY_TESTS,
    DYNAMIC_REGISTER_ONLY_TESTS,
    LOGOUT_PROFILES,
    config_mac_algorithms,
    drive_rp_authorize,
)

from py_identity_model import ClientSecretKey, DiscoveryDocumentResponse


ISSUER = "https://op-mac.example.com/"
CLIENT_ID = "conformance-rp"
SECRET = "conformance-rp-secret-of-32-octets-or-more"
HS256_MODULE = "oidcc-client-test-invalid-sig-hs256"
ES256_MODULE = "oidcc-client-test-invalid-sig-es256"


def _mock_op(id_token: dict[str, str]) -> respx.Route:
    """Serve discovery and the token endpoint; a JWKS fetch would fail.

    ``id_token["jwt"]`` is read when the token request arrives, so the caller
    can fill it in after /authorize sent the nonce.
    """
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
                "id_token_signing_alg_values_supported": ["HS256", "RS256"],
            },
        )
    )
    respx.post(f"{ISSUER}token").mock(
        side_effect=lambda request: httpx.Response(
            200,
            json={
                "access_token": "at-1",
                "token_type": "Bearer",
                "id_token": id_token["jwt"],
            },
        )
    )
    return respx.get(f"{ISSUER}jwks").mock(return_value=httpx.Response(500))


def _break_mac(token: str) -> str:
    head, signature = token.rsplit(".", 1)
    return f"{head}.{'B' if signature.startswith('A') else 'A'}{signature[1:]}"


@pytest.mark.parametrize(
    ("broken", "status", "reason"),
    [(False, "success", None), (True, "error", "invalid_signature")],
    ids=["valid-mac", "broken-mac"],
)
@respx.mock
def test_the_client_secret_verifies_the_id_token(
    broken: bool, status: str, reason: str | None
) -> None:
    harness_app.sessions.clear()
    id_token: dict[str, str] = {}
    jwks = _mock_op(id_token)
    client = TestClient(harness_app.app)
    test_id = f"t-mac-{broken}"
    authorize = client.get(
        "/authorize",
        params={
            "issuer": ISSUER,
            "client_id": CLIENT_ID,
            "client_secret": SECRET,
            "id_token_signed_response_alg": "HS256",
            "test_id": test_id,
        },
        follow_redirects=False,
    )
    query = parse_qs(urlsplit(authorize.headers["location"]).query)
    now = int(time.time())
    token = jwt.encode(
        {
            "iss": ISSUER,
            "sub": "user-1",
            "aud": CLIENT_ID,
            "iat": now,
            "exp": now + 300,
            "nonce": query["nonce"][0],
        },
        SECRET.encode("utf-8"),
        algorithm="HS256",
    )
    id_token["jwt"] = _break_mac(token) if broken else token
    client.get("/callback", params={"code": "c-1", "state": query["state"][0]})
    result = harness_app.test_results.pop(test_id).result
    error = result.get("error")
    assert (result["status"], error and error.split(":", 1)[0]) == (status, reason)
    assert not jwks.called


@pytest.mark.parametrize(
    ("alg", "expected"), [("HS256", ClientSecretKey(SECRET, "HS256")), (None, None)]
)
@respx.mock
def test_the_key_is_kept_on_the_session_only_when_registered(
    alg: str | None, expected: ClientSecretKey | None
) -> None:
    harness_app.sessions.clear()
    _mock_op({})
    params = {"issuer": ISSUER, "client_id": CLIENT_ID, "client_secret": SECRET}
    if alg is not None:
        params["id_token_signed_response_alg"] = alg
    TestClient(harness_app.app).get("/authorize", params=params, follow_redirects=False)
    [session] = harness_app.sessions.values()
    assert session.client_secret_key == expected


@respx.mock
def test_a_refreshed_id_token_is_verified_with_the_same_key(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[dict] = []

    def _spy(id_token: str, **kwargs: object) -> dict:
        calls.append(kwargs)
        return {"iss": ISSUER, "sub": "user-1", "aud": CLIENT_ID}

    monkeypatch.setattr(harness_app, "validate_id_token", _spy)
    respx.post(f"{ISSUER}token").mock(
        return_value=httpx.Response(
            200,
            json={"access_token": "at-2", "token_type": "Bearer", "id_token": "r.t.x"},
        )
    )
    key = ClientSecretKey(SECRET, "HS256")
    harness_app._refresh_tokens(
        harness_app.AuthSession(
            issuer=ISSUER,
            state="s-1",
            nonce="n-1",
            client_id=CLIENT_ID,
            client_secret=SECRET,
            refresh=True,
            client_secret_key=key,
        ),
        DiscoveryDocumentResponse(
            is_successful=True, issuer=ISSUER, token_endpoint=f"{ISSUER}token"
        ),
        {"refresh_token": "rt-1"},
        {"iss": ISSUER, "sub": "user-1", "aud": CLIENT_ID},
        harness_app._get_http_client(),
    )
    assert [call.get("client_secret_key") for call in calls] == [key]


@pytest.mark.parametrize(
    ("alg", "secret"),
    [("RS256", SECRET), ("none", SECRET), ("HS256", "conformance-rp-secret")],
    ids=["asymmetric", "none", "short-secret"],
)
def test_a_key_the_library_refuses_stops_the_flow(alg: str, secret: str) -> None:
    test_id = f"t-refused-{alg}"
    with respx.mock(assert_all_called=False) as mock:
        response = TestClient(harness_app.app).get(
            "/authorize",
            params={
                "issuer": ISSUER,
                "client_id": CLIENT_ID,
                "client_secret": secret,
                "id_token_signed_response_alg": alg,
                "test_id": test_id,
            },
            follow_redirects=False,
        )
        assert mock.calls.call_count == 0
    assert (response.status_code, response.json()["error"]) == (
        httpx.codes.BAD_REQUEST,
        "invalid_client_secret_key",
    )
    recorded = harness_app.test_results.pop(test_id).result
    assert recorded["error"].split(":", 1)[0] == "invalid_client_secret_key"
    assert secret not in recorded["error"]


@pytest.mark.parametrize("flag", ["fapi2", "jarm", "mtls", "signed_request"])
def test_a_fapi_flow_refuses_a_mac_algorithm(flag: str) -> None:
    # FAPI 2.0 allows PS256/ES256/EdDSA only (Security Profile §5.4.1), and its
    # session has no client secret: refuse rather than drop the algorithm.
    with respx.mock(assert_all_called=False) as mock:
        response = TestClient(harness_app.app).get(
            "/authorize",
            params={
                "issuer": ISSUER,
                "client_id": CLIENT_ID,
                "client_secret": SECRET,
                "id_token_signed_response_alg": "HS256",
                flag: "true",
            },
            follow_redirects=False,
        )
        assert mock.calls.call_count == 0
    assert (response.status_code, response.json()["error"]) == (
        httpx.codes.BAD_REQUEST,
        "id_token_alg_unsupported",
    )


# --- runner


@pytest.mark.parametrize("alg", ["HS256", None])
@respx.mock
def test_the_runner_sends_the_algorithm_only_when_set(alg: str | None) -> None:
    route = respx.get("http://rp.test/authorize").mock(return_value=httpx.Response(200))
    drive_rp_authorize(
        rp_base_url="http://rp.test",
        issuer=ISSUER,
        client_id=CLIENT_ID,
        client_secret=SECRET,
        test_id="t-1",
        id_token_signed_response_alg=alg,
    )
    params = route.calls.last.request.url.params
    assert params.get("id_token_signed_response_alg") == alg


def test_no_mac_algorithms_by_default() -> None:
    assert config_mac_algorithms({}, [HS256_MODULE], profile="comprehensive-rp") == {}


@pytest.mark.parametrize(
    ("algorithms", "message"),
    [
        ("HS256", "must map module names"),
        ({HS256_MODULE: 256}, "must map module names"),
        ({"oidcc-client-test-other": "HS256"}, "oidcc-client-test-other"),
    ],
    ids=["not-a-map", "not-a-string", "module-not-run"],
)
def test_malformed_mac_algorithms_fail_loudly(algorithms: object, message: str) -> None:
    with pytest.raises(ValueError, match=message):
        config_mac_algorithms(
            {"module_id_token_signed_response_alg": algorithms},
            [HS256_MODULE],
            profile="comprehensive-rp",
        )


@pytest.mark.parametrize("profile", sorted(LOGOUT_PROFILES))
def test_mac_algorithms_on_a_logout_profile_fail_loudly(profile: str) -> None:
    # The logout flow drives its own login and would drop the algorithm.
    with pytest.raises(ValueError, match="logout"):
        config_mac_algorithms(
            {"module_id_token_signed_response_alg": {HS256_MODULE: "HS256"}},
            [HS256_MODULE],
            profile=profile,
        )


@pytest.mark.parametrize(
    "module",
    sorted(DISCOVERY_ONLY_TESTS | DYNAMIC_REGISTER_ONLY_TESTS),
)
def test_mac_algorithm_on_a_module_without_an_id_token_fails_loudly(
    module: str,
) -> None:
    # No authorization request is driven, so the algorithm would be dropped.
    with pytest.raises(ValueError, match=module):
        config_mac_algorithms(
            {"module_id_token_signed_response_alg": {module: "HS256"}},
            [module],
            profile="comprehensive-rp",
        )


def _sent(
    run_fake_plan: RunFakePlan, modules: list[str], algorithms: dict[str, str]
) -> list[tuple[object, object]]:
    """Run a plan against the fake suite; return (module, value) per flow."""
    flows = run_fake_plan(modules, {"module_id_token_signed_response_alg": algorithms})
    return [(flow["test_name"], flow["id_token_signed_response_alg"]) for flow in flows]


def test_run_plan_sends_the_algorithm_to_its_module_only(
    run_fake_plan: RunFakePlan,
) -> None:
    sent = _sent(run_fake_plan, [ES256_MODULE, HS256_MODULE], {HS256_MODULE: "HS256"})
    assert dict(sent) == {ES256_MODULE: None, HS256_MODULE: "HS256"}


def test_run_plan_sends_the_algorithm_on_both_flows_of_a_double_module(
    run_fake_plan: RunFakePlan,
) -> None:
    module = "oidcc-client-test-signing-key-rotation"
    sent = _sent(run_fake_plan, [module], {module: "HS256"})
    assert sent == [(module, "HS256"), (module, "HS256")]


def test_run_plan_exits_on_an_algorithm_for_a_module_it_does_not_run(
    run_fake_plan: RunFakePlan, caplog: pytest.LogCaptureFixture
) -> None:
    with pytest.raises(SystemExit) as exc:
        _sent(run_fake_plan, [ES256_MODULE], {HS256_MODULE: "HS256"})
    assert exc.value.code == 1
    assert HS256_MODULE in caplog.text
