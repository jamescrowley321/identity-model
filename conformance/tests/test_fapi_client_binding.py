"""Tests for a FAPI 2.0 client's variant choices (#1142, #1407, #1408).

The suite sets ``client_auth_type`` and ``sender_constrain`` apart. Which
requests must present the client certificate follows from both (suite
``AbstractFAPI2SPFinalClientTest``): PAR when it authenticates the client, the
token endpoint when it authenticates the client or binds the token, and the
resource endpoints when it binds the token. The Message Signing plan also sets
``fapi_request_method`` and ``fapi_response_mode``, apart from both.
``authorization_request_type`` decides whether the request carries
``authorization_details`` (RFC 9396).
"""

from __future__ import annotations

from collections.abc import Iterator
import json
import time
from typing import TYPE_CHECKING, NamedTuple
from urllib.parse import parse_qsl, urlsplit

import app as harness_app
from cryptography.hazmat.primitives.asymmetric import ec
from fake_suite import FakeSuite
from fapi_plans import FAPI_PLAN_CONFIGS
from fastapi.testclient import TestClient
import httpx
import jwt
from jwt.algorithms import ECAlgorithm
import pytest
import respx
import run_tests
from run_tests import FapiClient, FapiClientAuth, FapiSenderConstraint


if TYPE_CHECKING:
    from fake_suite import RunFakePlan


ISSUER = "https://op-binding.example.com/"
MTLS_ORIGIN = "https://mtls.op-binding.example.com/"
CLIENT_ID = "conformance-rp"
REQUEST_URI = "urn:ietf:params:oauth:request_uri:abc"
ACCOUNTS = harness_app._FAPI2_RESOURCE_PATH
_OP_KEY = ec.generate_private_key(ec.SECP256R1())

PAIRS = [
    ("private_key_jwt", "dpop"),
    ("private_key_jwt", "mtls"),
    ("mtls", "dpop"),
    ("mtls", "mtls"),
]
SECURITY_PROFILE = "fapi2-security-profile-final-client-test-plan"
MESSAGE_SIGNING = "fapi2-message-signing-final-client-test-plan"


class Sent(NamedTuple):
    """One request of the flow, as the OP and the TLS layer see it."""

    url: str
    certificate: bool
    dpop: bool


@pytest.fixture(autouse=True)
def _clean_harness(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setattr(harness_app, "SUITE_MTLS_BASE_URL", MTLS_ORIGIN.rstrip("/"))
    harness_app.clear_cache()
    harness_app.sessions.clear()
    yield
    harness_app.clear_cache()
    harness_app.sessions.clear()


def _params(auth: str, constraint: str) -> dict[str, str]:
    return {
        "fapi2": "true",
        "fapi_client_auth": auth,
        "fapi_sender_constraint": constraint,
    }


def _mock_discovery(**overrides: object) -> None:
    metadata = {
        "issuer": ISSUER,
        "jwks_uri": f"{ISSUER}jwks",
        "authorization_endpoint": f"{ISSUER}auth",
        "token_endpoint": f"{ISSUER}token",
        "userinfo_endpoint": f"{ISSUER}userinfo",
        "pushed_authorization_request_endpoint": f"{ISSUER}par",
        "response_types_supported": ["code"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["ES256"],
        "authorization_response_iss_parameter_supported": True,
        "token_endpoint_auth_methods_supported": [
            "private_key_jwt",
            "self_signed_tls_client_auth",
        ],
        "token_endpoint_auth_signing_alg_values_supported": ["ES256"],
        "code_challenge_methods_supported": ["S256"],
        "dpop_signing_alg_values_supported": ["ES256"],
        "tls_client_certificate_bound_access_tokens": True,
        "mtls_endpoint_aliases": {
            "token_endpoint": f"{MTLS_ORIGIN}token",
            "userinfo_endpoint": f"{MTLS_ORIGIN}userinfo",
            "pushed_authorization_request_endpoint": f"{MTLS_ORIGIN}par",
        },
        **overrides,
    }
    respx.get(f"{ISSUER}.well-known/openid-configuration").mock(
        return_value=httpx.Response(
            200, json={k: v for k, v in metadata.items() if v is not None}
        )
    )


def _authorization_response(state: str, *, jarm: bool) -> dict[str, str]:
    """The callback parameters, or the JARM ``response`` that holds them."""
    params = {"code": "c-1", "state": state, "iss": ISSUER}
    if not jarm:
        return params
    claims = {**params, "aud": CLIENT_ID, "exp": int(time.time()) + 300}
    return {
        "response": jwt.encode(
            claims, _OP_KEY, algorithm="ES256", headers={"kid": "k-1"}
        )
    }


def _run_flow(
    monkeypatch: pytest.MonkeyPatch,
    auth: str,
    constraint: str,
    *,
    jarm: bool = False,
    **metadata: object,
) -> dict[str, Sent]:
    """Drive /authorize and /callback; return the requests by name."""
    _mock_discovery(**metadata)
    jwk = json.loads(ECAlgorithm.to_jwk(_OP_KEY.public_key()))
    claims: dict = {}
    respx.get(f"{ISSUER}jwks").mock(
        return_value=httpx.Response(200, json={"keys": [{**jwk, "kid": "k-1"}]})
    )
    respx.post(path="/par").mock(
        return_value=httpx.Response(
            201, json={"request_uri": REQUEST_URI, "expires_in": 60}
        )
    )
    respx.post(path="/token").mock(
        side_effect=lambda request: httpx.Response(
            200,
            json={
                "access_token": "at-1",
                "token_type": "DPoP" if constraint == "dpop" else "Bearer",
                "id_token": jwt.encode(
                    claims, _OP_KEY, algorithm="ES256", headers={"kid": "k-1"}
                ),
            },
        )
    )
    respx.get(path="/userinfo").mock(
        return_value=httpx.Response(200, json={"sub": "user-1"})
    )
    respx.get(path=f"/{ACCOUNTS}").mock(
        return_value=httpx.Response(200, json={"sub": "user-1"})
    )

    # respx replaces the TLS handshake, so what it would present is taken from
    # the library call: the request's certificate, sent only without a client.
    certificates: dict[str, bool] = {}
    shared = harness_app._get_http_client()

    def _spy(name: str) -> None:
        real = getattr(harness_app, name)

        def _call(request, *, http_client):
            assert http_client is (None if request.mtls else shared)
            path = urlsplit(request.address).path.lstrip("/")
            certificates[path] = request.mtls is not None
            return real(request, http_client=http_client)

        monkeypatch.setattr(harness_app, name, _call)

    for name in (
        "push_authorization_request",
        "request_authorization_code_token",
        "get_userinfo",
    ):
        _spy(name)

    client = TestClient(harness_app.app)
    authorize = client.get(
        "/authorize",
        params={
            "issuer": ISSUER,
            "client_id": CLIENT_ID,
            "test_id": "t-binding",
            "jarm": str(jarm).lower(),
            **_params(auth, constraint),
        },
        follow_redirects=False,
    )
    assert authorize.status_code == httpx.codes.FOUND, authorize.text
    [session] = harness_app.sessions.values()
    now = int(time.time())
    claims.update(
        {
            "iss": ISSUER,
            "sub": "user-1",
            "aud": CLIENT_ID,
            "iat": now,
            "exp": now + 300,
            "nonce": session.nonce,
        }
    )
    client.get("/callback", params=_authorization_response(session.state, jarm=jarm))
    result = harness_app.test_results.pop("t-binding").result
    assert result["status"] == "success", result

    sent = {
        call.request.url.path.lstrip("/"): call.request
        for call in respx.calls
        if call.request.url.path.lstrip("/") in certificates
    }
    return {
        path: Sent(str(request.url), certificates[path], "DPoP" in request.headers)
        for path, request in sent.items()
    }


@pytest.mark.parametrize(("auth", "constraint"), PAIRS)
@respx.mock
def test_each_request_uses_the_certificate_for_its_own_reason(
    monkeypatch: pytest.MonkeyPatch, auth: str, constraint: str
) -> None:
    authenticates, binds = auth == "mtls", constraint == "mtls"

    def expected(path: str, *, certificate: bool) -> Sent:
        origin = MTLS_ORIGIN if certificate else ISSUER
        return Sent(f"{origin}{path}", certificate, dpop=not binds)

    assert _run_flow(monkeypatch, auth, constraint) == {
        "par": expected("par", certificate=authenticates),
        "token": expected("token", certificate=authenticates or binds),
        "userinfo": expected("userinfo", certificate=binds),
        ACCOUNTS: expected(ACCOUNTS, certificate=binds),
    }


@pytest.mark.parametrize("jarm", [True, False])
@pytest.mark.parametrize("signed", [True, False])
@pytest.mark.parametrize(("auth", "constraint"), PAIRS)
@respx.mock
def test_the_request_method_and_response_mode_are_independent_of_the_client(
    auth: str, constraint: str, signed: bool, jarm: bool
) -> None:
    _mock_discovery()
    respx.post(path="/par").mock(
        return_value=httpx.Response(
            201, json={"request_uri": REQUEST_URI, "expires_in": 60}
        )
    )
    client = TestClient(harness_app.app)
    response = client.get(
        "/authorize",
        params={
            "issuer": ISSUER,
            "client_id": CLIENT_ID,
            "signed_request": str(signed).lower(),
            "jarm": str(jarm).lower(),
            **_params(auth, constraint),
        },
        follow_redirects=False,
    )
    assert response.status_code == httpx.codes.FOUND, response.text

    [form] = [
        dict(parse_qsl(call.request.content.decode()))
        for call in respx.calls
        if call.request.url.path == "/par"
    ]
    authentication = (
        {"client_assertion", "client_assertion_type"}
        if auth == "private_key_jwt"
        else set()
    )
    if signed:
        # RFC 9126 §3: only the request object and client authentication.
        assert set(form) == {"client_id", "request"} | authentication
        [key] = client.get("/fapi2-jwks").json()["keys"]
        request = jwt.decode(
            form["request"],
            jwt.PyJWK(key).key,
            algorithms=["ES256"],
            audience=ISSUER,
        )
        assert jwt.get_unverified_header(form["request"])["kid"] == key["kid"]
    else:
        assert "request" not in form
        request = form
    assert request.get("response_mode") == ("jwt" if jarm else None)
    [session] = harness_app.sessions.values()
    assert (request["state"], session.jarm) == (session.state, jarm)


@pytest.mark.parametrize("details_type", ["payment_initiation", None])
@pytest.mark.parametrize("signed", [True, False])
@pytest.mark.parametrize(("auth", "constraint"), PAIRS)
@respx.mock
def test_the_rp_pushes_authorization_details_of_the_type_it_is_given(
    auth: str, constraint: str, signed: bool, details_type: str | None
) -> None:
    _mock_discovery()
    par = respx.post(path="/par").mock(
        return_value=httpx.Response(
            201, json={"request_uri": REQUEST_URI, "expires_in": 60}
        )
    )
    response = TestClient(harness_app.app).get(
        "/authorize",
        params={
            "issuer": ISSUER,
            "client_id": CLIENT_ID,
            "signed_request": str(signed).lower(),
            **_params(auth, constraint),
            **({"authorization_details_type": details_type} if details_type else {}),
        },
        follow_redirects=False,
    )
    assert response.status_code == httpx.codes.FOUND, response.text
    form = dict(parse_qsl(par.calls.last.request.content.decode()))
    expected = [
        {
            "type": "payment_initiation",
            "actions": ["initiate"],
            "instructedAmount": {"currency": "EUR", "amount": "123.50"},
        }
    ]
    if signed:
        # RFC 9101 §4: a JSON array in the request object, not a string.
        assert "authorization_details" not in form
        claims = jwt.decode(form["request"], options={"verify_signature": False})
        details = claims.get("authorization_details")
    else:
        # RFC 9396 §2: a form parameter holds the array as JSON text.
        details = json.loads(form.get("authorization_details", "null"))
    assert details == (expected if details_type else None)


def test_the_rps_two_keys_have_different_kids() -> None:
    # A signing mTLS client registers both in one set.
    client = TestClient(harness_app.app)
    kids = [
        key["kid"]
        for path in ("/fapi2-jwks", "/fapi2-mtls-jwks")
        for key in client.get(path).json()["keys"]
    ]
    assert len(set(kids)) == len(kids) == len(("signing", "certificate"))


@pytest.mark.parametrize("jarm", [True, False])
@pytest.mark.parametrize(("auth", "constraint"), PAIRS[1:])
@respx.mock
def test_a_certificate_client_accepts_plain_endpoints_on_the_mtls_origin(
    monkeypatch: pytest.MonkeyPatch, auth: str, constraint: str, jarm: bool
) -> None:
    # happy-path-no-mtls-endpoint-aliases: the metadata has no aliases.
    sent = _run_flow(
        monkeypatch,
        auth,
        constraint,
        jarm=jarm,
        token_endpoint=f"{MTLS_ORIGIN}token",
        mtls_endpoint_aliases=None,
    )
    assert sent["token"].url == f"{MTLS_ORIGIN}token"
    assert sent["token"].certificate


@pytest.mark.parametrize(
    ("requested_jarm", "reason"),
    [(True, "jarm_validation"), (False, "callback_parse")],
)
@respx.mock
def test_the_rp_refuses_the_response_mode_it_did_not_ask_for(
    requested_jarm: bool, reason: str
) -> None:
    # The suite does not check the requested mode, so the RP has to: a client that
    # asked for a signed response must not take an unsigned one.
    _mock_discovery()
    jwk = json.loads(ECAlgorithm.to_jwk(_OP_KEY.public_key()))
    respx.get(f"{ISSUER}jwks").mock(
        return_value=httpx.Response(200, json={"keys": [{**jwk, "kid": "k-1"}]})
    )
    respx.post(f"{ISSUER}par").mock(
        return_value=httpx.Response(
            201, json={"request_uri": REQUEST_URI, "expires_in": 60}
        )
    )
    token = respx.post(f"{ISSUER}token")
    client = TestClient(harness_app.app)
    client.get(
        "/authorize",
        params={
            "issuer": ISSUER,
            "client_id": CLIENT_ID,
            "test_id": "t-mode",
            "jarm": str(requested_jarm).lower(),
            **_params("private_key_jwt", "dpop"),
        },
        follow_redirects=False,
    )
    [session] = harness_app.sessions.values()
    response = client.get(
        "/callback",
        params=_authorization_response(session.state, jarm=not requested_jarm),
    )
    assert response.status_code == httpx.codes.BAD_REQUEST
    assert not token.called
    result = harness_app.test_results.pop("t-mode").result
    assert (result["status"], result["error"].split(":", 1)[0]) == ("error", reason)


@respx.mock
def test_a_plain_flow_after_a_jarm_flow_reads_a_plain_response() -> None:
    _mock_discovery()
    respx.post(f"{ISSUER}par").mock(
        return_value=httpx.Response(
            201, json={"request_uri": REQUEST_URI, "expires_in": 60}
        )
    )
    token = respx.post(f"{ISSUER}token").mock(return_value=httpx.Response(400))
    client = TestClient(harness_app.app)
    flow = {"issuer": ISSUER, "client_id": CLIENT_ID}
    jarm = {"jarm": "true", **_params("private_key_jwt", "dpop")}
    client.get("/authorize", params={**flow, **jarm}, follow_redirects=False)
    harness_app.sessions.clear()
    client.get(
        "/authorize",
        params={**flow, "client_secret": "secret"},
        follow_redirects=False,
    )
    [session] = harness_app.sessions.values()
    client.get("/callback", params=_authorization_response(session.state, jarm=False))
    # The code reached the token endpoint, so the response was read.
    assert token.called


@respx.mock
def test_a_client_without_a_certificate_refuses_the_mtls_origin() -> None:
    _mock_discovery(token_endpoint=f"{MTLS_ORIGIN}token", mtls_endpoint_aliases=None)
    response = TestClient(harness_app.app).get(
        "/authorize",
        params={
            "issuer": ISSUER,
            "client_id": CLIENT_ID,
            **_params("private_key_jwt", "dpop"),
        },
        follow_redirects=False,
    )
    assert response.json()["error"] == "discovery_failed"


@pytest.mark.parametrize(
    ("params", "detail"),
    [
        (
            {"fapi2": "true", "fapi_sender_constraint": "dpop"},
            "fapi_client_auth must be one of private_key_jwt, mtls, got None",
        ),
        (
            {"fapi2": "true", "fapi_client_auth": "mtls"},
            "fapi_sender_constraint must be one of dpop, mtls, got None",
        ),
        (
            {"jarm": "true", "fapi_client_auth": "mtls"},
            "fapi_sender_constraint must be one of dpop, mtls, got None",
        ),
        (
            {"signed_request": "true"},
            "fapi_client_auth must be one of private_key_jwt, mtls, got None",
        ),
        (
            _params("client_secret_basic", "dpop"),
            "fapi_client_auth must be one of private_key_jwt, mtls, "
            "got 'client_secret_basic'",
        ),
        (
            _params("mtls", "none"),
            "fapi_sender_constraint must be one of dpop, mtls, got 'none'",
        ),
        (
            {"fapi_client_auth": "mtls"},
            "fapi_client_auth and fapi_sender_constraint are used only with "
            "fapi2, jarm or signed_request",
        ),
        (
            {"fapi_sender_constraint": "mtls"},
            "fapi_client_auth and fapi_sender_constraint are used only with "
            "fapi2, jarm or signed_request",
        ),
        (
            {"authorization_details_type": "payment_initiation"},
            "authorization_details_type is used only with fapi2, jarm or "
            "signed_request",
        ),
        (
            {**_params("mtls", "dpop"), "authorization_details_type": ""},
            "authorization_details_type must not be empty",
        ),
    ],
)
def test_the_rp_refuses_a_missing_unknown_or_unused_choice(
    params: dict[str, str], detail: str
) -> None:
    with respx.mock(assert_all_called=False) as mock:
        response = TestClient(harness_app.app).get(
            "/authorize",
            params={
                "issuer": ISSUER,
                "client_id": CLIENT_ID,
                "test_id": "t-choice",
                **params,
            },
            follow_redirects=False,
        )
        assert mock.calls.call_count == 0
    assert (response.status_code, response.json()) == (
        httpx.codes.BAD_REQUEST,
        {"error": "invalid_fapi_client", "detail": detail},
    )
    assert harness_app.test_results.pop("t-choice").result["error"] == (
        f"invalid_fapi_client: {detail}"
    )


# --- runner

CERTIFICATE_JWKS = {"keys": [{"kty": "EC", "kid": "rp-cert", "x5c": ["MII"]}]}
SIGNING_JWKS = {"keys": [{"kty": "EC", "kid": "rp-signing"}]}
BOTH_JWKS = {"keys": [*CERTIFICATE_JWKS["keys"], *SIGNING_JWKS["keys"]]}
CERTIFICATE = {
    "certificate": "-----BEGIN CERTIFICATE-----\nMII\n-----END CERTIFICATE-----\n"
}
BOUND = {"tls_client_certificate_bound_access_tokens": True}
WITH_KEY = {"jwks": SIGNING_JWKS, "token_endpoint_auth_method": "private_key_jwt"}
WITH_CERTIFICATE = {
    "jwks": CERTIFICATE_JWKS,
    "token_endpoint_auth_method": "self_signed_tls_client_auth",
}


@pytest.fixture
def registered(monkeypatch: pytest.MonkeyPatch) -> list[dict]:
    """The clients run_plan registers with the suite."""
    clients: list[dict] = []
    create_plan = FakeSuite.create_plan

    def _create_plan(self: FakeSuite, *args: object, **kwargs: object) -> dict:
        clients.append(kwargs["client_overrides"])
        return create_plan(self, *args, **kwargs)

    monkeypatch.setattr(FakeSuite, "create_plan", _create_plan)
    monkeypatch.setattr(
        run_tests,
        "_fetch_rp_jwks",
        lambda url, path: {
            "/fapi2-mtls-jwks": CERTIFICATE_JWKS,
            "/fapi2-jwks": SIGNING_JWKS,
        }[path],
    )
    return clients


JARM = {"authorization_signed_response_alg": "ES256"}


@pytest.mark.parametrize(
    ("auth", "constraint", "client"),
    [
        ("private_key_jwt", "dpop", WITH_KEY),
        ("private_key_jwt", "mtls", {**WITH_KEY, **CERTIFICATE, **BOUND}),
        ("mtls", "dpop", {**WITH_CERTIFICATE, **CERTIFICATE}),
        ("mtls", "mtls", {**WITH_CERTIFICATE, **CERTIFICATE, **BOUND}),
    ],
)
def test_run_plan_registers_and_drives_the_variants_client(
    run_fake_plan: RunFakePlan,
    registered: list[dict],
    auth: str,
    constraint: str,
    client: dict,
) -> None:
    [flow] = run_fake_plan(
        ["fapi2-security-profile-final-client-test-happy-path"],
        {
            "plan_name": SECURITY_PROFILE,
            "variant": {
                "client_auth_type": auth,
                "sender_constrain": constraint,
                "authorization_request_type": "simple",
            },
        },
    )
    assert registered == [{**client, "scope": "openid"}]
    assert flow["fapi_client"] == FapiClient(
        FapiClientAuth(auth), FapiSenderConstraint(constraint)
    )


@pytest.mark.parametrize(
    ("auth", "request_method", "response_mode", "client"),
    [
        (
            "private_key_jwt",
            "signed_non_repudiation",
            "jarm",
            {**WITH_KEY, **JARM},
        ),
        ("private_key_jwt", "signed_non_repudiation", "plain_response", WITH_KEY),
        ("private_key_jwt", "unsigned", "jarm", {**WITH_KEY, **JARM}),
        # The suite verifies the request object with a key in the client's jwks
        # (ValidateRequestObjectSignature), so the certificate alone is not enough.
        (
            "mtls",
            "signed_non_repudiation",
            "jarm",
            {**WITH_CERTIFICATE, **CERTIFICATE, "jwks": BOTH_JWKS, **JARM},
        ),
        (
            "mtls",
            "signed_non_repudiation",
            "plain_response",
            {**WITH_CERTIFICATE, **CERTIFICATE, "jwks": BOTH_JWKS},
        ),
        ("mtls", "unsigned", "jarm", {**WITH_CERTIFICATE, **CERTIFICATE, **JARM}),
    ],
)
def test_run_plan_registers_what_message_signing_needs(
    run_fake_plan: RunFakePlan,
    registered: list[dict],
    auth: str,
    request_method: str,
    response_mode: str,
    client: dict,
) -> None:
    [flow] = run_fake_plan(
        ["m"],
        {
            "plan_name": MESSAGE_SIGNING,
            "variant": {
                "client_auth_type": auth,
                "sender_constrain": "dpop",
                "authorization_request_type": "simple",
                "fapi_request_method": request_method,
                "fapi_response_mode": response_mode,
            },
        },
    )
    assert registered == [{**client, "scope": "openid"}]
    assert flow["fapi_client"] == FapiClient(
        FapiClientAuth(auth),
        FapiSenderConstraint.DPOP,
        signed_request=request_method == "signed_non_repudiation",
        jarm=response_mode == "jarm",
    )


@pytest.mark.parametrize(("request_type", "rar"), [("simple", False), ("rar", True)])
@pytest.mark.parametrize("plan_name", [SECURITY_PROFILE, MESSAGE_SIGNING])
def test_run_plan_drives_the_variants_request_type(
    run_fake_plan: RunFakePlan,
    registered: list[dict],
    plan_name: str,
    request_type: str,
    rar: bool,
) -> None:
    signing = SIGNED_JARM if plan_name == MESSAGE_SIGNING else {}
    [flow] = run_fake_plan(
        ["m"],
        {
            "plan_name": plan_name,
            "variant": {**PAIR, **signing, "authorization_request_type": request_type},
        },
    )
    assert flow["fapi_client"].rar is rar


@pytest.mark.parametrize(
    ("variant", "resource"),
    [
        # AddSupportedAuthorizationTypesToServerConfiguration publishes the value
        # as it is, and RFC 9396 §10 makes it an array.
        (
            {"authorization_request_type": "rar"},
            {"authorization_details_types_supported": ["payment_initiation"]},
        ),
        ({"authorization_request_type": "simple"}, None),
        ({}, None),
    ],
)
@respx.mock
def test_only_a_rar_plan_tells_the_suite_the_type(
    variant: dict, resource: dict | None
) -> None:
    route = respx.post("https://suite.test/api/plan").mock(
        return_value=httpx.Response(201, json={"id": "p-1"})
    )
    run_tests.ConformanceSuiteClient("https://suite.test").create_plan(
        MESSAGE_SIGNING, variant, "a"
    )
    assert json.loads(route.calls.last.request.content).get("resource") == resource


PAIR = {
    "client_auth_type": "mtls",
    "sender_constrain": "dpop",
    "authorization_request_type": "simple",
}
WITHOUT_REQUEST_TYPE = {"client_auth_type": "mtls", "sender_constrain": "dpop"}
SIGNED_JARM = {
    "fapi_request_method": "signed_non_repudiation",
    "fapi_response_mode": "jarm",
}


@pytest.mark.parametrize(
    ("config", "message"),
    [
        (
            {
                "plan_name": SECURITY_PROFILE,
                "variant": {"client_auth_type": "mtls"},
            },
            "config variant sender_constrain must be one of dpop, mtls, got None",
        ),
        (
            {
                "plan_name": SECURITY_PROFILE,
                "variant": {"client_auth_type": "mtls", "sender_constrain": "MTLS"},
            },
            "config variant sender_constrain must be one of dpop, mtls, got 'MTLS'",
        ),
        (
            {
                "plan_name": SECURITY_PROFILE,
                "variant": {"sender_constrain": "dpop"},
            },
            "config variant client_auth_type must be one of private_key_jwt, mtls, "
            "got None",
        ),
        (
            {
                "plan_name": SECURITY_PROFILE,
                "variant": {
                    "client_auth_type": "client_attestation",
                    "sender_constrain": "dpop",
                },
            },
            "config variant client_auth_type must be one of private_key_jwt, mtls, "
            "got 'client_attestation'",
        ),
        (
            {
                "plan_name": MESSAGE_SIGNING,
                "variant": {**PAIR, "fapi_response_mode": "jarm"},
            },
            "config variant fapi_request_method must be one of unsigned, "
            "signed_non_repudiation, got None",
        ),
        (
            {
                "plan_name": MESSAGE_SIGNING,
                "variant": {**PAIR, "fapi_request_method": "unsigned"},
            },
            "config variant fapi_response_mode must be one of plain_response, jarm, "
            "got None",
        ),
        (
            {
                "plan_name": MESSAGE_SIGNING,
                "variant": {**PAIR, **SIGNED_JARM, "fapi_request_method": "signed"},
            },
            "config variant fapi_request_method must be one of unsigned, "
            "signed_non_repudiation, got 'signed'",
        ),
        (
            {
                "plan_name": MESSAGE_SIGNING,
                "variant": {**PAIR, **SIGNED_JARM, "fapi_response_mode": "jwt"},
            },
            "config variant fapi_response_mode must be one of plain_response, jarm, "
            "got 'jwt'",
        ),
        *(
            (
                {"plan_name": plan_name, "variant": {**variant, **signing}},
                "config variant authorization_request_type must be one of simple, "
                f"rar, got {value!r}",
            )
            for plan_name, signing in (
                (SECURITY_PROFILE, {}),
                (MESSAGE_SIGNING, SIGNED_JARM),
            )
            for variant, value in (
                (WITHOUT_REQUEST_TYPE, None),
                ({**PAIR, "authorization_request_type": "RAR"}, "RAR"),
            )
        ),
        (
            {
                "plan_name": "oidcc-client-test-plan",
                "variant": {"authorization_request_type": "rar"},
            },
            "config variant authorization_request_type: only FAPI 2.0 plans take this",
        ),
        (
            {"plan_name": SECURITY_PROFILE, "variant": {**PAIR, **SIGNED_JARM}},
            "config variant fapi_request_method, fapi_response_mode: only "
            f"{MESSAGE_SIGNING} takes these",
        ),
        (
            {
                "plan_name": "oidcc-client-test-plan",
                "variant": {"fapi_response_mode": "jarm"},
            },
            f"config variant fapi_response_mode: only {MESSAGE_SIGNING} takes these",
        ),
        *(
            (
                {
                    "plan_name": plan_name,
                    "variant": {**PAIR, **SIGNED_JARM},
                    key: True,
                },
                f"config '{key}' is not a setting: plan_name and variant decide "
                "the FAPI flow",
            )
            for plan_name in (MESSAGE_SIGNING, "oidcc-client-test-plan")
            for key in ("fapi2", "jarm", "signed_request", "resource")
        ),
    ],
)
def test_run_plan_refuses_a_config_it_cannot_run(
    run_fake_plan: RunFakePlan,
    registered: list[dict],
    caplog: pytest.LogCaptureFixture,
    config: dict,
    message: str,
) -> None:
    with pytest.raises(SystemExit):
        run_fake_plan(["m"], config)
    assert message in caplog.text
    assert registered == []


@pytest.mark.parametrize(
    ("client", "expected"),
    [
        (
            FapiClient(FapiClientAuth.MTLS, FapiSenderConstraint.DPOP),
            ("true", "mtls", "dpop", "false", "false", None),
        ),
        (
            FapiClient(
                FapiClientAuth.MTLS, FapiSenderConstraint.DPOP, signed_request=True
            ),
            ("true", "mtls", "dpop", "true", "false", None),
        ),
        (
            FapiClient(FapiClientAuth.MTLS, FapiSenderConstraint.DPOP, jarm=True),
            ("true", "mtls", "dpop", "false", "true", None),
        ),
        (
            FapiClient(FapiClientAuth.MTLS, FapiSenderConstraint.DPOP, rar=True),
            ("true", "mtls", "dpop", "false", "false", "payment_initiation"),
        ),
        (None, ("false", None, None, "false", "false", None)),
    ],
)
@respx.mock
def test_the_runner_sends_every_choice(
    client: FapiClient | None, expected: tuple
) -> None:
    route = respx.get("http://rp.test/authorize").mock(return_value=httpx.Response(200))
    run_tests.drive_rp_authorize(
        rp_base_url="http://rp.test",
        issuer=ISSUER,
        client_id=CLIENT_ID,
        client_secret="",
        test_id="t-1",
        fapi_client=client,
    )
    params = route.calls.last.request.url.params
    assert (
        params["fapi2"],
        params.get("fapi_client_auth"),
        params.get("fapi_sender_constraint"),
        params["signed_request"],
        params["jarm"],
        params.get("authorization_details_type"),
    ) == expected


FAPI_PLANS = {
    "fapi2-rp": PAIRS[0],
    "fapi2-private-key-jwt-mtls-rp": PAIRS[1],
    "fapi2-mtls-dpop-rp": PAIRS[2],
    "fapi2-mtls-rp": PAIRS[3],
}
MESSAGE_SIGNING_PREFIXES = {
    "fapi2-message-signing": PAIRS[0],
    "fapi2-message-signing-private-key-jwt-mtls": PAIRS[1],
    "fapi2-message-signing-mtls-dpop": PAIRS[2],
    "fapi2-message-signing-mtls": PAIRS[3],
}


@pytest.mark.parametrize(
    ("plan", "pair", "choices"),
    [
        *((plan, pair, {}) for plan, pair in FAPI_PLANS.items()),
        *(
            (f"{prefix}{suffix}-rp", pair, choices)
            for prefix, pair in MESSAGE_SIGNING_PREFIXES.items()
            for suffix, choices in (
                ("", {"signed_request": True, "jarm": True}),
                ("-plain-response", {"signed_request": True}),
                ("-unsigned", {"jarm": True}),
                ("-rar", {"signed_request": True, "jarm": True, "rar": True}),
                ("-rar-plain-response", {"signed_request": True, "rar": True}),
                ("-rar-unsigned", {"jarm": True, "rar": True}),
                ("-rar-unsigned-plain-response", {"rar": True}),
            )
        ),
    ],
)
def test_the_fapi_plans_cover_each_combination(
    plan: str, pair: tuple[str, str], choices: dict[str, bool]
) -> None:
    config = FAPI_PLAN_CONFIGS[plan]
    auth, constraint = pair
    assert run_tests.config_fapi_client(config) == FapiClient(
        FapiClientAuth(auth), FapiSenderConstraint(constraint), **choices
    )
    assert config["alias"] == f"py-identity-model-{plan}"


def test_no_fapi_plan_is_left_out_of_the_combinations() -> None:
    signing = [p for p in FAPI_PLAN_CONFIGS if p.startswith("fapi2-message-signing")]

    assert set(FAPI_PLANS) == set(FAPI_PLAN_CONFIGS) - set(signing)
    assert len(signing) == 7 * len(MESSAGE_SIGNING_PREFIXES)
