"""``authorization_details`` in the authorization request (RFC 9396)."""

from __future__ import annotations

from dataclasses import replace
from decimal import Decimal
import json
from types import MappingProxyType
from typing import Any
from urllib.parse import parse_qs

import httpx
import jwt as pyjwt
import pytest
import respx

from py_identity_model import (
    AuthorizationCodeTokenRequest,
    DiscoveryDocumentResponse,
    FAPI2ClientProfile,
    PrivateKeyJwt,
    PushedAuthorizationRequest,
    RequestObjectKey,
    SignedPushedAuthorizationRequest,
    create_request_object,
    generate_dpop_key,
)
from py_identity_model.aio.par import (
    push_authorization_request as async_push_authorization_request,
)
from py_identity_model.core.par_logic import prepare_par_request_data
from py_identity_model.exceptions import (
    ConfigurationException,
    InvalidArgumentError,
    InvalidArgumentKind,
)
from py_identity_model.sync.par import push_authorization_request
from py_identity_model.sync.token_client import request_authorization_code_token


ISSUER = "https://auth.example.com"
PAR_URL = f"{ISSUER}/par"
TOKEN_URL = f"{ISSUER}/token"
REDIRECT_URI = "https://client.example.com/callback"
CLIENT_ID = "fapi-client"
KEY = generate_dpop_key("ES256")
PAR_RESPONSE = {
    "request_uri": "urn:ietf:params:oauth:request_uri:abc123",
    "expires_in": 60,
}

# RFC 9396 §2: two types in one request, with API-defined members.
DETAILS: list[dict[str, Any]] = [
    {
        "type": "payment_initiation",
        "actions": ["initiate", "status"],
        "instructedAmount": {"currency": "EUR", "amount": "123.50"},
        "creditorName": "Merchant Å & Co",
        "recurring": False,
        "limit": None,
        "count": 3,
        "rate": 0.5,
    },
    {"type": "account_information", "locations": ["https://example.com/accounts"]},
]


def _details() -> list[dict[str, Any]]:
    return json.loads(json.dumps(DETAILS))


def _par(**overrides: Any) -> PushedAuthorizationRequest:
    fields: dict[str, Any] = {
        "address": PAR_URL,
        "client_id": CLIENT_ID,
        "redirect_uri": REDIRECT_URI,
        **overrides,
    }
    return PushedAuthorizationRequest(**fields)


def _profile(**overrides: Any) -> FAPI2ClientProfile:
    discovery = DiscoveryDocumentResponse(
        is_successful=True,
        issuer=ISSUER,
        authorization_endpoint=f"{ISSUER}/authorize",
        token_endpoint=TOKEN_URL,
        pushed_authorization_request_endpoint=PAR_URL,
        grant_types_supported=["authorization_code"],
        response_types_supported=["code"],
        token_endpoint_auth_methods_supported=["private_key_jwt"],
        token_endpoint_auth_signing_alg_values_supported=["ES256"],
        id_token_signing_alg_values_supported=["ES256"],
        code_challenge_methods_supported=["S256"],
        authorization_response_iss_parameter_supported=True,
        dpop_signing_alg_values_supported=["ES256"],
    )
    fields: dict[str, Any] = {
        "client_id": CLIENT_ID,
        "redirect_uri": REDIRECT_URI,
        "client_auth": PrivateKeyJwt(
            private_key=KEY.private_key_pem, algorithm="ES256", issuer=ISSUER
        ),
        **overrides,
    }
    return FAPI2ClientProfile(discovery=discovery, **fields)


def _signed_profile() -> FAPI2ClientProfile:
    return _profile(
        request_object_key=RequestObjectKey(
            private_key=KEY.private_key_pem, algorithm="ES256"
        )
    )


def _build(profile: FAPI2ClientProfile, **kwargs: Any) -> Any:
    return profile.pushed_authorization_request(
        state="state",
        code_challenge="challenge",
        nonce="nonce",
        dpop_key=KEY,
        **kwargs,
    )


def _request_object(**kwargs: Any) -> str:
    return create_request_object(
        private_key=KEY.private_key_pem,
        algorithm="ES256",
        client_id=CLIENT_ID,
        audience=ISSUER,
        redirect_uri=REDIRECT_URI,
        **kwargs,
    )


def _claims(request_object: str) -> dict[str, Any]:
    return pyjwt.decode(
        request_object,
        pyjwt.PyJWK(KEY.public_jwk).key,
        algorithms=["ES256"],
        audience=ISSUER,
    )


def _cyclic() -> list[dict[str, Any]]:
    entry: dict[str, Any] = {"type": "t"}
    entry["self"] = entry
    return [entry]


INVALID = [
    pytest.param(json.dumps(DETAILS), InvalidArgumentKind.INVALID_TYPE, id="json-str"),
    pytest.param({"type": "t"}, InvalidArgumentKind.INVALID_TYPE, id="single-object"),
    pytest.param(False, InvalidArgumentKind.INVALID_TYPE, id="false"),
    pytest.param("", InvalidArgumentKind.INVALID_TYPE, id="empty-str"),
    pytest.param([], InvalidArgumentKind.MISSING, id="empty-array"),
    pytest.param(["t"], InvalidArgumentKind.INVALID_TYPE, id="string-entry"),
    pytest.param([None], InvalidArgumentKind.INVALID_TYPE, id="null-entry"),
    pytest.param([[]], InvalidArgumentKind.INVALID_TYPE, id="array-entry"),
    pytest.param([{}], InvalidArgumentKind.MISSING, id="no-type"),
    pytest.param(
        [{"type": "t"}, {"actions": ["read"]}],
        InvalidArgumentKind.MISSING,
        id="second-entry-no-type",
    ),
    pytest.param([{"type": 1}], InvalidArgumentKind.INVALID_TYPE, id="int-type"),
    pytest.param([{"type": None}], InvalidArgumentKind.INVALID_TYPE, id="null-type"),
    pytest.param([{"type": ""}], InvalidArgumentKind.INVALID_VALUE, id="empty-type"),
    pytest.param([{"type": " "}], InvalidArgumentKind.INVALID_VALUE, id="blank-type"),
    pytest.param(
        [{"type": "t", 1: "x"}], InvalidArgumentKind.INVALID_TYPE, id="int-member-name"
    ),
    pytest.param(
        [{"type": "t", "amount": Decimal("1.5")}],
        InvalidArgumentKind.INVALID_TYPE,
        id="decimal",
    ),
    pytest.param(
        [{"type": "t", "a": {"b": [float("nan")]}}],
        InvalidArgumentKind.INVALID_VALUE,
        id="nested-nan",
    ),
    pytest.param(
        [{"type": "t", "a": float("inf")}],
        InvalidArgumentKind.INVALID_VALUE,
        id="infinity",
    ),
    pytest.param(_cyclic(), InvalidArgumentKind.INVALID_VALUE, id="cyclic"),
]


@pytest.mark.unit
class TestInvalidDetailsAreRefused:
    """Refused when the request is built, with a typed error (RFC 9396 §2)."""

    @pytest.mark.parametrize(("details", "kind"), INVALID)
    def test_pushed_request(self, details, kind):
        with pytest.raises(InvalidArgumentError) as exc_info:
            _par(authorization_details=details)
        assert exc_info.value.argument == "authorization_details"
        assert exc_info.value.kind is kind

    @pytest.mark.parametrize(("details", "kind"), INVALID)
    def test_request_object(self, details, kind):
        with pytest.raises(InvalidArgumentError) as exc_info:
            _request_object(authorization_details=details)
        assert exc_info.value.argument == "authorization_details"
        assert exc_info.value.kind is kind

    @pytest.mark.parametrize("profile", [_profile, _signed_profile])
    @pytest.mark.parametrize(("details", "kind"), INVALID)
    def test_profile(self, profile, details, kind):
        with pytest.raises(InvalidArgumentError) as exc_info:
            _build(profile(), authorization_details=details)
        assert exc_info.value.kind is kind

    def test_is_a_configuration_error(self):
        with pytest.raises(ConfigurationException):
            _par(authorization_details=[])

    def test_message_names_the_place_and_not_the_value(self):
        details = [
            {"type": "t"},
            {"type": "t", "account": {"ibans": ["DE00", Decimal("98765.43")]}},
        ]
        with pytest.raises(InvalidArgumentError) as exc_info:
            _par(authorization_details=details)
        message = str(exc_info.value)
        assert "authorization_details[1].account.ibans[1]" in message
        assert "98765" not in message
        assert "DE00" not in message

    def test_changed_after_construction_refused_at_send(self):
        request = _par(authorization_details=_details())
        # Frozen models block reassignment; the entries are still dicts.
        for entry in request.authorization_details or ():
            entry.pop("type")  # type: ignore[attr-defined]
        with pytest.raises(InvalidArgumentError) as exc_info:
            prepare_par_request_data(request)
        assert exc_info.value.kind is InvalidArgumentKind.MISSING


@pytest.mark.unit
class TestPushedRequest:
    def test_form_carries_the_array_as_one_json_string(self):
        form, _, _ = prepare_par_request_data(_par(authorization_details=_details()))
        assert isinstance(form["authorization_details"], str)
        assert json.loads(form["authorization_details"]) == DETAILS

    def test_everything_else_in_the_form_is_unchanged(self):
        form, headers, auth = prepare_par_request_data(
            _par(authorization_details=_details())
        )
        form.pop("authorization_details")
        assert (form, headers, auth) == prepare_par_request_data(_par())

    def test_no_details_no_parameter(self):
        form, _, _ = prepare_par_request_data(_par())
        assert "authorization_details" not in form

    def test_callers_later_changes_do_not_reach_the_request(self):
        details = _details()
        request = _par(authorization_details=details)
        for entry in details:
            entry["type"] = "changed"
            entry.setdefault("actions", []).append("delete")
        details.append({"type": "extra"})
        form, _, _ = prepare_par_request_data(request)
        assert json.loads(form["authorization_details"]) == DETAILS

    def test_any_mapping_and_tuple_accepted(self):
        details = (
            MappingProxyType(
                {"type": "t", "actions": ("read",), "data": MappingProxyType({"a": 1})}
            ),
        )
        form, _, _ = prepare_par_request_data(_par(authorization_details=details))
        assert json.loads(form["authorization_details"]) == [
            {"type": "t", "actions": ["read"], "data": {"a": 1}}
        ]

    def test_same_entry_twice_is_not_a_cycle(self):
        entry = {"type": "t"}
        form, _, _ = prepare_par_request_data(
            _par(authorization_details=[entry, entry])
        )
        assert json.loads(form["authorization_details"]) == [entry, entry]

    def test_repr_hides_details(self):
        # Details can name accounts and amounts (RFC 9396 §13).
        text = repr(_par(authorization_details=_details()))
        assert "payment_initiation" not in text
        assert "123.50" not in text

    def test_request_stays_hashable_and_comparable(self):
        request = _par(authorization_details=_details())
        assert hash(request) == hash(_par(authorization_details=_details()))
        assert request == _par(authorization_details=_details())
        assert request != _par()

    def test_replace_keeps_details(self):
        request = replace(_par(authorization_details=_details()), state="s")
        form, _, _ = prepare_par_request_data(request)
        assert json.loads(form["authorization_details"]) == DETAILS


@pytest.mark.unit
class TestRequestObject:
    def test_claim_is_an_array(self):
        # A JSON string here is not the claim RFC 9396 §14.2 registers.
        claims = _claims(_request_object(authorization_details=_details()))
        assert claims["authorization_details"] == DETAILS

    def test_no_details_no_claim(self):
        assert "authorization_details" not in _claims(_request_object())


@pytest.mark.unit
class TestFAPIProfile:
    def test_plain_request(self):
        request = _build(_profile(), authorization_details=_details())
        assert isinstance(request, PushedAuthorizationRequest)
        assert request == replace(_build(_profile()), authorization_details=_details())

    def test_signed_request(self):
        request = _build(_signed_profile(), authorization_details=_details())
        assert isinstance(request, SignedPushedAuthorizationRequest)
        assert _claims(request.request)["authorization_details"] == DETAILS

    def test_signed_request_without_details_has_no_claim(self):
        request = _build(_signed_profile())
        assert "authorization_details" not in _claims(request.request)


def _assert_plain_wire(content: bytes) -> None:
    form = parse_qs(content.decode(), strict_parsing=True)
    (value,) = form["authorization_details"]
    assert json.loads(value) == DETAILS


def _assert_signed_wire(content: bytes) -> None:
    form = parse_qs(content.decode(), strict_parsing=True)
    # RFC 9126 §3: nothing but the request object and client authentication.
    assert set(form) == {
        "client_id",
        "request",
        "client_assertion_type",
        "client_assertion",
    }
    (request_object,) = form["request"]
    assert _claims(request_object)["authorization_details"] == DETAILS


WIRE = pytest.mark.parametrize(
    ("profile", "check"),
    [
        pytest.param(_profile, _assert_plain_wire, id="plain"),
        pytest.param(_signed_profile, _assert_signed_wire, id="signed"),
    ],
)


@pytest.mark.unit
class TestOnTheWire:
    @WIRE
    @respx.mock
    def test_sync(self, profile, check):
        route = respx.post(PAR_URL).mock(
            return_value=httpx.Response(201, json=PAR_RESPONSE)
        )
        response = push_authorization_request(
            _build(profile(), authorization_details=_details())
        )
        assert response.is_successful is True
        check(route.calls.last.request.content)

    @WIRE
    @pytest.mark.asyncio
    @respx.mock
    async def test_async(self, profile, check):
        route = respx.post(PAR_URL).mock(
            return_value=httpx.Response(201, json=PAR_RESPONSE)
        )
        response = await async_push_authorization_request(
            _build(profile(), authorization_details=_details())
        )
        assert response.is_successful is True
        check(route.calls.last.request.content)

    @respx.mock
    def test_granted_details_are_readable_from_the_token_response(self):
        # RFC 9396 §7: the server returns the details it granted.
        respx.post(TOKEN_URL).mock(
            return_value=httpx.Response(
                200,
                json={
                    "access_token": "at",
                    "token_type": "Bearer",
                    "authorization_details": DETAILS,
                },
            )
        )
        response = request_authorization_code_token(
            AuthorizationCodeTokenRequest(
                address=TOKEN_URL,
                client_id=CLIENT_ID,
                code="code",
                redirect_uri=REDIRECT_URI,
                code_verifier="v" * 43,
            )
        )
        assert response.token is not None
        assert response.token["authorization_details"] == DETAILS
