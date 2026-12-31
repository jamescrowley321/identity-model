"""Tests for the client authentication method of the plain code flow (#1355, #1141).

The Config plan runs once per method the library implements, and
``oidcc-client-test-mtls-endpoint-aliases`` requires a certificate (RFC 8705
§2.2) at the token endpoint in ``mtls_endpoint_aliases`` (§5), all outside the
FAPI 2.0 profile. The runner takes the method from the plan's
``client_auth_type`` variant, registers what the OP checks the client against
and names the method to the RP; the RP passes it to the library's token request.
"""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass
import json
import time
from urllib.parse import parse_qs, urlsplit

import app as harness_app
from cryptography.hazmat.primitives.asymmetric import rsa
from fake_suite import FakeSuite, RunFakePlan
from fastapi.testclient import TestClient
import httpx
import jwt
from jwt.algorithms import RSAAlgorithm
import pytest
import respx
import run_tests
from run_tests import LOGOUT_PROFILES, config_client_auth_method, drive_rp_authorize

from py_identity_model import (
    AuthorizationCodeTokenRequest,
    ClientAuthMethod,
    DiscoveryDocumentResponse,
    MtlsClientAuth,
    request_authorization_code_token,
)


ISSUER = "https://op-client-auth.example.com/"
MTLS_ORIGIN = "https://mtls.op-client-auth.example.com/"
CLIENT_ID = "conformance-rp"
SECRET = "conformance-rp-secret"
SELF_SIGNED = "self_signed_tls_client_auth"
TLS = "tls_client_auth"
PRIVATE_KEY_JWT = "private_key_jwt"
SECRET_POST = "client_secret_post"
_OP_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)


@dataclass
class FlowRun:
    """What a driven code flow sent to the OP's token and UserInfo endpoints."""

    result: dict
    token_url: str
    token_form: dict[str, list[str]]
    token_authorization: str | None
    token_request: AuthorizationCodeTokenRequest
    token_client: object
    userinfo_url: str
    userinfo_client: object


@pytest.fixture(autouse=True)
def _no_leftover_state() -> Iterator[None]:
    # The runner clears the library's caches before each module: a document
    # cached by an earlier test would hide a refused discovery.
    harness_app.clear_cache()
    harness_app.sessions.clear()
    yield
    harness_app.clear_cache()
    harness_app.sessions.clear()


def _mock_discovery(token_origin: str = ISSUER, aliases: dict | None = None) -> None:
    disco = {
        "issuer": ISSUER,
        "jwks_uri": f"{ISSUER}jwks",
        "authorization_endpoint": f"{ISSUER}auth",
        "token_endpoint": f"{token_origin}token",
        "userinfo_endpoint": f"{ISSUER}userinfo",
        "response_types_supported": ["code"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["RS256"],
    }
    if aliases is not None:
        disco["mtls_endpoint_aliases"] = aliases
    respx.get(f"{ISSUER}.well-known/openid-configuration").mock(
        return_value=httpx.Response(200, json=disco)
    )


def _run_flow(
    monkeypatch: pytest.MonkeyPatch,
    aliases: dict | None = None,
    *,
    token_origin: str = ISSUER,
    **params: str,
) -> FlowRun:
    """Drive /authorize and /callback against a mocked OP."""
    _mock_discovery(token_origin, aliases)
    jwk = json.loads(RSAAlgorithm.to_jwk(_OP_KEY.public_key()))
    claims: dict = {}
    respx.get(f"{ISSUER}jwks").mock(
        return_value=httpx.Response(200, json={"keys": [{**jwk, "kid": "k-1"}]})
    )
    token = respx.post(path="/token").mock(
        side_effect=lambda request: httpx.Response(
            200,
            json={
                "access_token": "at-1",
                "token_type": "Bearer",
                "id_token": jwt.encode(
                    claims, _OP_KEY, algorithm="RS256", headers={"kid": "k-1"}
                ),
            },
        )
    )
    userinfo = respx.get(path="/userinfo").mock(
        return_value=httpx.Response(200, json={"sub": "user-1"})
    )
    # The certificate is presented in the TLS handshake, which respx replaces,
    # so record what the library was asked to present as well.
    seen: dict = {}

    def _exchange(request: AuthorizationCodeTokenRequest, *, http_client: object):
        seen["token"] = (request, http_client)
        return request_authorization_code_token(request, http_client=http_client)

    get_userinfo = harness_app.get_userinfo

    def _userinfo(request: object, *, http_client: object):
        seen["userinfo"] = (request, http_client)
        return get_userinfo(request, http_client=http_client)

    monkeypatch.setattr(harness_app, "request_authorization_code_token", _exchange)
    monkeypatch.setattr(harness_app, "get_userinfo", _userinfo)

    client = TestClient(harness_app.app)
    authorize = client.get(
        "/authorize",
        params={
            "issuer": ISSUER,
            "client_id": CLIENT_ID,
            "client_secret": SECRET,
            "test_id": "t-client-auth",
            **params,
        },
        follow_redirects=False,
    )
    query = parse_qs(urlsplit(authorize.headers["location"]).query)
    now = int(time.time())
    claims.update(
        {
            "iss": ISSUER,
            "sub": "user-1",
            "aud": CLIENT_ID,
            "iat": now,
            "exp": now + 300,
            "nonce": query["nonce"][0],
        }
    )
    client.get("/callback", params={"code": "c-1", "state": query["state"][0]})
    sent = token.calls.last.request
    token_request, token_client = seen["token"]
    userinfo_request, userinfo_client = seen["userinfo"]
    assert userinfo_request.mtls is None
    return FlowRun(
        result=harness_app.test_results.pop("t-client-auth").result,
        token_url=str(sent.url),
        token_form=parse_qs(sent.content.decode()),
        token_authorization=sent.headers.get("Authorization"),
        token_request=token_request,
        token_client=token_client,
        userinfo_url=str(userinfo.calls.last.request.url),
        userinfo_client=userinfo_client,
    )


@pytest.mark.parametrize(
    ("aliases", "token_url"),
    [
        ({"token_endpoint": f"{MTLS_ORIGIN}token"}, f"{MTLS_ORIGIN}token"),
        (None, f"{ISSUER}token"),
    ],
    ids=["alias", "no-alias"],
)
@respx.mock
def test_a_self_signed_client_authenticates_with_its_certificate(
    monkeypatch: pytest.MonkeyPatch, aliases: dict | None, token_url: str
) -> None:
    run = _run_flow(monkeypatch, aliases, client_auth_method=SELF_SIGNED)
    assert run.result["status"] == "success"
    # RFC 8705 §5: the alias when the OP advertises one.
    assert run.token_url == token_url
    # §2: client_id in the body; the secret the RP was given is not sent.
    assert run.token_form["client_id"] == [CLIENT_ID]
    assert "client_secret" not in run.token_form
    assert run.token_authorization is None
    assert run.token_request.mtls == harness_app._fapi2_mtls_auth()
    assert run.token_request.client_auth_method is (
        ClientAuthMethod.SELF_SIGNED_TLS_CLIENT_AUTH
    )
    # The library builds the client that presents the certificate.
    assert run.token_client is None


@respx.mock
def test_a_self_signed_client_calls_the_plain_userinfo_endpoint(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The token is not certificate-bound (RFC 8705 §3), so UserInfo needs no
    # certificate and no mTLS endpoint.
    run = _run_flow(
        monkeypatch,
        {"token_endpoint": f"{MTLS_ORIGIN}token"},
        client_auth_method=SELF_SIGNED,
    )
    assert run.userinfo_url == f"{ISSUER}userinfo"
    assert run.userinfo_client is harness_app._get_http_client()


@pytest.fixture
def suite_mtls_origin(monkeypatch: pytest.MonkeyPatch) -> str:
    """The origin the OP serves its mTLS endpoints from."""
    monkeypatch.setattr(harness_app, "SUITE_MTLS_BASE_URL", MTLS_ORIGIN.rstrip("/"))
    return MTLS_ORIGIN


@pytest.mark.parametrize("method", [TLS, SELF_SIGNED])
@respx.mock
def test_an_mtls_client_accepts_a_plain_token_endpoint_on_the_mtls_origin(
    monkeypatch: pytest.MonkeyPatch, suite_mtls_origin: str, method: str
) -> None:
    # The Config plan advertises no alias: token_endpoint itself is on the mTLS
    # origin, in the /authorize, /callback and ID Token discovery fetches.
    run = _run_flow(
        monkeypatch, token_origin=suite_mtls_origin, client_auth_method=method
    )
    assert run.result["status"] == "success"
    assert run.token_url == f"{suite_mtls_origin}token"
    assert run.token_form["client_id"] == [CLIENT_ID]
    assert "client_secret" not in run.token_form
    assert run.token_authorization is None
    # RFC 8705 §2.1 and §2.2 are different methods with the same certificate.
    assert run.token_request.mtls == MtlsClientAuth(
        certificate_path=harness_app._FAPI2_MTLS_CERT_PATH,
        private_key_path=harness_app._FAPI2_MTLS_KEY_PATH,
        auth_method=ClientAuthMethod(method),
    )
    assert run.token_request.client_auth_method is ClientAuthMethod(method)
    assert run.token_client is None
    assert run.userinfo_url == f"{ISSUER}userinfo"


@pytest.mark.parametrize(
    "method", [None, "client_secret_basic", SECRET_POST, PRIVATE_KEY_JWT]
)
@pytest.mark.parametrize("path", ["/authorize", "/discover"])
@pytest.mark.usefixtures("suite_mtls_origin")
@respx.mock
def test_any_other_client_refuses_an_endpoint_on_the_mtls_origin(
    path: str, method: str | None
) -> None:
    _mock_discovery(MTLS_ORIGIN)
    params = {"issuer": ISSUER, "client_id": CLIENT_ID, "test_id": "t-origin"}
    if method is not None:
        params["client_auth_method"] = method
    response = TestClient(harness_app.app).get(
        path, params=params, follow_redirects=False
    )
    assert (response.status_code, response.json()["error"]) == (
        httpx.codes.BAD_GATEWAY,
        "discovery_failed",
    )
    recorded = harness_app.test_results.pop("t-origin").result
    assert recorded["error"].split(":", 1)[0] == "discovery_failed"


@pytest.mark.parametrize("method", [TLS, SELF_SIGNED])
@pytest.mark.usefixtures("suite_mtls_origin")
@respx.mock
def test_discover_accepts_the_mtls_origin_for_an_mtls_client(method: str) -> None:
    _mock_discovery(MTLS_ORIGIN)
    response = TestClient(harness_app.app).get(
        "/discover",
        params={"issuer": ISSUER, "test_id": "t-disco", "client_auth_method": method},
    )
    assert response.status_code == httpx.codes.OK
    assert harness_app.test_results.pop("t-disco").result["status"] == "success"


@respx.mock
def test_discover_refuses_an_unknown_method() -> None:
    response = TestClient(harness_app.app).get(
        "/discover",
        params={"issuer": ISSUER, "test_id": "t-bad", "client_auth_method": "mtls"},
    )
    assert (response.status_code, response.json()["error"]) == (
        httpx.codes.BAD_REQUEST,
        "invalid_client_auth_method",
    )
    recorded = harness_app.test_results.pop("t-bad").result
    assert recorded["error"].split(":", 1)[0] == "invalid_client_auth_method"


@respx.mock
def test_a_client_secret_post_client_sends_its_secret_in_the_form(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    run = _run_flow(monkeypatch, client_auth_method=SECRET_POST)
    assert run.result["status"] == "success"
    assert run.token_form["client_id"] == [CLIENT_ID]
    assert run.token_form["client_secret"] == [SECRET]
    assert run.token_authorization is None


@respx.mock
def test_a_private_key_jwt_client_sends_a_signed_assertion(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    run = _run_flow(monkeypatch, client_auth_method=PRIVATE_KEY_JWT)
    assert run.result["status"] == "success"
    assert run.token_url == f"{ISSUER}token"
    assert "client_secret" not in run.token_form
    assert run.token_authorization is None
    assert run.token_form["client_assertion_type"] == [
        "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
    ]
    # RFC 7523 §3, verified with the key the runner registers.
    [assertion] = run.token_form["client_assertion"]
    [jwk] = TestClient(harness_app.app).get("/fapi2-jwks").json()["keys"]
    claims = jwt.decode(
        assertion,
        jwt.PyJWK(jwk).key,
        algorithms=["ES256"],
        audience=ISSUER,
        options={"require": ["iss", "sub", "aud", "exp", "jti"]},
    )
    assert (claims["iss"], claims["sub"]) == (CLIENT_ID, CLIENT_ID)
    assert run.token_request.client_auth_method is ClientAuthMethod.PRIVATE_KEY_JWT


@respx.mock
def test_a_client_secret_post_client_refreshes_with_the_same_method() -> None:
    route = respx.post(f"{ISSUER}token").mock(
        return_value=httpx.Response(
            200, json={"access_token": "at-2", "token_type": "Bearer"}
        )
    )
    claims = {"iss": ISSUER, "sub": "user-1", "aud": CLIENT_ID}
    result = harness_app._refresh_tokens(
        harness_app.AuthSession(
            issuer=ISSUER,
            state="s",
            nonce="n",
            client_id=CLIENT_ID,
            client_secret=SECRET,
            client_auth_method=ClientAuthMethod.CLIENT_SECRET_POST,
        ),
        DiscoveryDocumentResponse(
            is_successful=True, issuer=ISSUER, token_endpoint=f"{ISSUER}token"
        ),
        {"refresh_token": "rt-1"},
        claims,
        harness_app._get_http_client(),
    )
    assert result == ("at-2", claims)
    sent = route.calls.last.request
    assert parse_qs(sent.content.decode())["client_secret"] == [SECRET]
    assert "Authorization" not in sent.headers


@pytest.mark.parametrize(
    "params", [{}, {"client_auth_method": "client_secret_basic"}], ids=["unset", "set"]
)
@respx.mock
def test_a_client_secret_client_ignores_the_mtls_alias(
    monkeypatch: pytest.MonkeyPatch, params: dict[str, str]
) -> None:
    run = _run_flow(monkeypatch, {"token_endpoint": f"{MTLS_ORIGIN}token"}, **params)
    assert run.result["status"] == "success"
    assert run.token_url == f"{ISSUER}token"
    assert run.token_authorization == httpx.BasicAuth(CLIENT_ID, SECRET)._auth_header
    assert run.token_request.mtls is None
    assert run.token_client is harness_app._get_http_client()


@pytest.mark.parametrize(
    ("params", "error"),
    [
        ({"client_auth_method": "mtls"}, "invalid_client_auth_method"),
        ({"client_auth_method": "none"}, "client_auth_method_unsupported"),
        *(
            (
                {"client_auth_method": method, "refresh": "true"},
                "client_auth_method_unsupported",
            )
            for method in (PRIVATE_KEY_JWT, TLS)
        ),
        *(
            (
                {"client_auth_method": SELF_SIGNED, flag: "true"},
                "client_auth_method_unsupported",
            )
            for flag in ("fapi2", "jarm", "signed_request", "refresh")
        ),
    ],
    ids=lambda value: (
        "-".join(k if v == "true" else v for k, v in value.items())
        if isinstance(value, dict)
        else None
    ),
)
def test_a_method_the_flow_cannot_use_is_refused(
    params: dict[str, str], error: str
) -> None:
    with respx.mock(assert_all_called=False) as mock:
        response = TestClient(harness_app.app).get(
            "/authorize",
            params={
                "issuer": ISSUER,
                "client_id": CLIENT_ID,
                "test_id": "t-refused",
                **params,
            },
            follow_redirects=False,
        )
        assert mock.calls.call_count == 0
    assert (response.status_code, response.json()["error"]) == (
        httpx.codes.BAD_REQUEST,
        error,
    )
    recorded = harness_app.test_results.pop("t-refused").result
    assert recorded["error"].split(":", 1)[0] == error


# --- runner

ALIAS_MODULE = "oidcc-client-test-mtls-endpoint-aliases"
RP_CERTIFICATE_JWKS = {"keys": [{"kty": "EC", "kid": "rp-cert", "x5c": ["MII"]}]}
RP_SIGNING_JWKS = {"keys": [{"kty": "EC", "kid": "rp-signing"}]}


def _config(method: str | None, **extra: object) -> dict:
    variant = {} if method is None else {"client_auth_type": method}
    return {"plan_name": "oidcc-client-test-plan", "variant": variant, **extra}


@pytest.mark.parametrize("method", [None, "client_secret_basic", SELF_SIGNED])
def test_the_method_is_the_plan_variants(method: str | None) -> None:
    config = _config(method)
    assert config_client_auth_method(config, profile="comprehensive-rp") == method


@pytest.mark.parametrize(
    "plan_name",
    [
        "fapi2-security-profile-final-client-test-plan",
        "fapi2-message-signing-final-client-test-plan",
    ],
)
def test_a_fapi_config_names_no_method(plan_name: str) -> None:
    # Its variant has other values ("mtls").
    config = _config("mtls", plan_name=plan_name)
    assert config_client_auth_method(config, profile="fapi2-mtls-rp") is None


@pytest.mark.parametrize("profile", sorted(LOGOUT_PROFILES))
def test_a_logout_plan_refuses_another_method(profile: str) -> None:
    # The logout flow builds its own authorization request.
    basic = _config("client_secret_basic")
    assert config_client_auth_method(basic, profile=profile) is None
    with pytest.raises(ValueError, match=SELF_SIGNED):
        config_client_auth_method(_config(SELF_SIGNED), profile=profile)


def test_a_dynamic_plan_refuses_another_method() -> None:
    # The RP registers itself with client_secret_basic.
    config = _config(SELF_SIGNED)
    config["plan_name"] = "oidcc-client-dynamic-certification-test-plan"
    with pytest.raises(ValueError, match=SELF_SIGNED):
        config_client_auth_method(config, profile="dynamic-rp")


@pytest.mark.parametrize("method", [SELF_SIGNED, None])
@respx.mock
def test_the_runner_sends_the_method_only_when_set(method: str | None) -> None:
    route = respx.get("http://rp.test/authorize").mock(return_value=httpx.Response(200))
    drive_rp_authorize(
        rp_base_url="http://rp.test",
        issuer=ISSUER,
        client_id=CLIENT_ID,
        client_secret="",
        test_id="t-1",
        client_auth_method=method,
    )
    params = route.calls.last.request.url.params
    assert params.get("client_auth_method") == method


def _run_plan(
    monkeypatch: pytest.MonkeyPatch,
    run_fake_plan: RunFakePlan,
    module: str,
    method: str,
) -> tuple[list[dict], dict]:
    """Run one module; return its flows and the client the suite registers."""
    registered: list[dict] = []

    def _create_plan(self: FakeSuite, *args: object, **kwargs: dict) -> dict:
        registered.append(kwargs["client_overrides"])
        return {"id": "plan-1", "modules": [{"testModule": module}]}

    monkeypatch.setattr(FakeSuite, "create_plan", _create_plan)
    monkeypatch.setattr(
        run_tests,
        "_fetch_rp_jwks",
        lambda url, path: {
            "/fapi2-mtls-jwks": RP_CERTIFICATE_JWKS,
            "/fapi2-jwks": RP_SIGNING_JWKS,
        }[path],
    )
    flows = run_fake_plan(
        [module],
        {
            "variant": {"client_auth_type": method},
            "client": {"client_id": CLIENT_ID, "client_secret": SECRET},
        },
    )
    [client] = registered
    return flows, client


@pytest.mark.parametrize(
    ("method", "registered"),
    [
        (SELF_SIGNED, {"jwks": RP_CERTIFICATE_JWKS}),
        (PRIVATE_KEY_JWT, {"jwks": RP_SIGNING_JWKS}),
        # The config file carries the certificate subject (RFC 8705 §2.1).
        (TLS, {}),
    ],
)
def test_run_plan_registers_the_key_of_a_client_without_a_secret(
    monkeypatch: pytest.MonkeyPatch,
    run_fake_plan: RunFakePlan,
    method: str,
    registered: dict,
) -> None:
    flows, client = _run_plan(monkeypatch, run_fake_plan, ALIAS_MODULE, method)
    assert client == {"client_id": CLIENT_ID, "client_secret": SECRET, **registered}
    [flow] = flows
    # The client has no secret to authenticate with.
    assert (flow["client_auth_method"], flow["client_secret"]) == (method, "")


@pytest.mark.parametrize(
    ("method", "secret"),
    [
        ("client_secret_basic", SECRET),
        (SECRET_POST, SECRET),
        (PRIVATE_KEY_JWT, None),
        (TLS, None),
        (SELF_SIGNED, None),
    ],
)
@respx.mock
def test_create_plan_registers_a_secret_only_for_a_secret_method(
    method: str, secret: str | None
) -> None:
    route = respx.post("http://suite.test/api/plan").mock(
        return_value=httpx.Response(201, json={"id": "plan-1"})
    )
    run_tests.ConformanceSuiteClient("http://suite.test").create_plan(
        "oidcc-client-test-plan",
        {"client_auth_type": method},
        "alias",
        rp_base_url="http://rp.test",
        client_overrides={"client_id": CLIENT_ID, "client_secret": SECRET},
    )
    client = json.loads(route.calls.last.request.content)["client"]
    assert client["client_id"] == CLIENT_ID
    assert client.get("client_secret") == secret


@pytest.mark.parametrize("method", [TLS, None])
def test_a_discovery_only_module_names_the_method(
    run_fake_plan: RunFakePlan, method: str | None
) -> None:
    # The mTLS plans advertise an endpoint the RP accepts for this method only.
    with respx.mock:
        route = respx.get(f"{run_tests.RP_BASE_URL}/discover").mock(
            return_value=httpx.Response(200)
        )
        variant = {} if method is None else {"client_auth_type": method}
        run_fake_plan(
            ["oidcc-client-test-discovery-openid-config"], {"variant": variant}
        )
    assert route.calls.last.request.url.params.get("client_auth_method") == method


@pytest.mark.parametrize("method", ["client_secret_basic", SECRET_POST])
def test_run_plan_registers_no_certificate_for_a_client_secret(
    monkeypatch: pytest.MonkeyPatch, run_fake_plan: RunFakePlan, method: str
) -> None:
    # A key-rotation module runs two flows, and both name the method.
    module = "oidcc-client-test-signing-key-rotation"
    flows, client = _run_plan(monkeypatch, run_fake_plan, module, method)
    assert client == {"client_id": CLIENT_ID, "client_secret": SECRET}
    assert [(flow["client_auth_method"], flow["client_secret"]) for flow in flows] == [
        (method, SECRET),
        (method, SECRET),
    ]
