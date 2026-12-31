"""Tests for a FAPI 2.0 client's authentication and sender constraint (#1142).

The suite sets ``client_auth_type`` and ``sender_constrain`` apart. Which
requests must present the client certificate follows from both (suite
``AbstractFAPI2SPFinalClientTest``): PAR when it authenticates the client, the
token endpoint when it authenticates the client or binds the token, and the
resource endpoints when it binds the token.
"""

from __future__ import annotations

from collections.abc import Iterator
import json
from pathlib import Path
import time
from typing import TYPE_CHECKING, NamedTuple
from urllib.parse import urlsplit

import app as harness_app
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi.testclient import TestClient
import httpx
import jwt
from jwt.algorithms import ECAlgorithm
import pytest
import respx
import run_tests
from run_tests import FapiClient, FapiClientAuth, FapiSenderConstraint

from fake_suite import FakeSuite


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


def _run_flow(
    monkeypatch: pytest.MonkeyPatch, auth: str, constraint: str, **metadata: object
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
    client.get(
        "/callback", params={"code": "c-1", "state": session.state, "iss": ISSUER}
    )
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


@pytest.mark.parametrize(("auth", "constraint"), PAIRS[1:])
@respx.mock
def test_a_certificate_client_accepts_plain_endpoints_on_the_mtls_origin(
    monkeypatch: pytest.MonkeyPatch, auth: str, constraint: str
) -> None:
    # happy-path-no-mtls-endpoint-aliases: the metadata has no aliases.
    sent = _run_flow(
        monkeypatch,
        auth,
        constraint,
        token_endpoint=f"{MTLS_ORIGIN}token",
        mtls_endpoint_aliases=None,
    )
    assert sent["token"].url == f"{MTLS_ORIGIN}token"
    assert sent["token"].certificate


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
            "fapi2": True,
            "variant": {"client_auth_type": auth, "sender_constrain": constraint},
        },
    )
    assert registered == [{**client, "scope": "openid"}]
    assert flow["fapi_client"] == FapiClient(
        FapiClientAuth(auth), FapiSenderConstraint(constraint)
    )


@pytest.mark.parametrize(
    ("variant", "message"),
    [
        (
            {"client_auth_type": "mtls"},
            "config variant sender_constrain must be one of dpop, mtls, got None",
        ),
        (
            {"client_auth_type": "mtls", "sender_constrain": "MTLS"},
            "config variant sender_constrain must be one of dpop, mtls, got 'MTLS'",
        ),
        (
            {"sender_constrain": "dpop"},
            "config variant client_auth_type must be one of private_key_jwt, mtls, "
            "got None",
        ),
        (
            {"client_auth_type": "client_attestation", "sender_constrain": "dpop"},
            "config variant client_auth_type must be one of private_key_jwt, mtls, "
            "got 'client_attestation'",
        ),
    ],
)
def test_run_plan_refuses_a_variant_it_cannot_run(
    run_fake_plan: RunFakePlan,
    registered: list[dict],
    caplog: pytest.LogCaptureFixture,
    variant: dict,
    message: str,
) -> None:
    with pytest.raises(SystemExit):
        run_fake_plan(["m"], {"fapi2": True, "variant": variant})
    assert message in caplog.text
    assert registered == []


@pytest.mark.parametrize(
    ("client", "expected"),
    [
        (
            FapiClient(FapiClientAuth.MTLS, FapiSenderConstraint.DPOP),
            ("true", "mtls", "dpop"),
        ),
        (None, ("false", None, None)),
    ],
)
@respx.mock
def test_the_runner_sends_both_choices(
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
    ) == expected


@pytest.mark.parametrize(
    ("plan", "auth", "constraint"),
    [
        ("fapi2-rp", "private_key_jwt", "dpop"),
        ("fapi2-mtls-rp", "mtls", "mtls"),
        ("fapi2-private-key-jwt-mtls-rp", "private_key_jwt", "mtls"),
        ("fapi2-mtls-dpop-rp", "mtls", "dpop"),
    ],
)
def test_the_security_profile_plans_cover_each_pair(
    plan: str, auth: str, constraint: str
) -> None:
    path = Path(run_tests.__file__).parent / "configs" / f"{plan}.json"
    assert run_tests.config_fapi_client(json.loads(path.read_text())) == FapiClient(
        FapiClientAuth(auth), FapiSenderConstraint(constraint)
    )
