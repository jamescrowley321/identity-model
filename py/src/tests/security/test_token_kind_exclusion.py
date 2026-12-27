"""Each validator accepts only its own kind of JWT (RFC 8725 §3.12).

One issuer signs ID Tokens, Logout Tokens and access tokens with the same keys,
and an ID Token and a Logout Token share their audience, so only ``typ`` and
``events`` tell them apart. The checks run by default, sync and async alike;
``TokenValidationConfig.check_token_kind=False`` turns off those checks only.
"""

import asyncio
from collections.abc import Callable
import dataclasses
import time

import pytest

from py_identity_model import (
    AccessTokenTypeError,
    IdTokenValidationException,
    LogoutTokenValidationException,
    RefreshNonce,
    TokenValidationConfig,
    TokenValidationErrorKind,
    TokenValidationException,
    aio,
    validate_id_token,
    validate_logout_token,
    validate_token,
)
from py_identity_model.core.logout_logic import BACKCHANNEL_LOGOUT_EVENT

from ..token_validation_helpers import generate_rsa_keypair, sign_jwt


pytestmark = pytest.mark.unit

ISSUER = "https://op.example.com"
CLIENT_ID = "client-123"
NO_TYP = None
LOGOUT_EVENTS = {BACKCHANNEL_LOGOUT_EVENT: {}}

# JWT kinds that are neither an ID Token, a Logout Token nor an access token.
THIRD_KINDS = [
    "token-introspection+jwt",
    "secevent+jwt",
    "dpop+jwt",
    "oauth-authz-req+jwt",
    "client-authentication+jwt",
]
ACCESS_TOKEN_SPELLINGS = [
    "at+jwt",
    "AT+JWT",
    "application/at+jwt",
    "Application/At+Jwt",
]
LOGOUT_TOKEN_SPELLINGS = ["logout+jwt", "LOGOUT+JWT", "application/logout+jwt"]
# Not another kind's media type, so not a reason to refuse the token.
ORDINARY_TYPS = [NO_TYP, "JWT", "jwt", "application/jwt", "id_token+jwt", "xat+jwt"]


@pytest.fixture(scope="module")
def keypair():
    return generate_rsa_keypair()


@pytest.fixture
def config(keypair) -> TokenValidationConfig:
    return TokenValidationConfig(
        perform_disco=False,
        key=keypair[0],
        algorithms=["RS256"],
        audience=CLIENT_ID,
        issuer=ISSUER,
    )


@pytest.fixture
def mint(keypair) -> Callable[..., str]:
    key_dict, pem = keypair

    def _mint(typ: str | None, **claims: object) -> str:
        now = int(time.time())
        base = {
            "iss": ISSUER,
            "aud": CLIENT_ID,
            "sub": "user-1",
            "iat": now,
            "exp": now + 300,
            "jti": "jti-1",
        }
        headers = {"kid": key_dict["kid"], "typ": typ}
        return sign_jwt(pem, {**base, **claims}, headers=headers)

    return _mint


def _sync_id_token(token, config, nonce=None):
    return validate_id_token(token, config, nonce=nonce)


def _aio_id_token(token, config, nonce=None):
    return asyncio.run(aio.validate_id_token(token, config, nonce=nonce))


def _aio_logout_token(token, config):
    return asyncio.run(aio.validate_logout_token(token, config))


def _aio_access_token(token, config):
    return asyncio.run(aio.validate_token(token, config))


id_token_validators = pytest.mark.parametrize(
    "validate", [_sync_id_token, _aio_id_token], ids=["sync", "aio"]
)
logout_validators = pytest.mark.parametrize(
    "validate", [validate_logout_token, _aio_logout_token], ids=["sync", "aio"]
)
access_token_validators = pytest.mark.parametrize(
    "validate", [validate_token, _aio_access_token], ids=["sync", "aio"]
)


@id_token_validators
@pytest.mark.parametrize(
    "typ", [*ACCESS_TOKEN_SPELLINGS, *LOGOUT_TOKEN_SPELLINGS, *THIRD_KINDS]
)
def test_id_token_validation_refuses_a_typ_of_another_kind(validate, typ, config, mint):
    with pytest.raises(IdTokenValidationException) as caught:
        validate(mint(typ), config)
    assert caught.value.validation_kind is TokenValidationErrorKind.TOKEN_TYPE
    assert caught.value.token_part == "header"
    assert caught.value.details == {"typ": typ.lower().removeprefix("application/")}
    assert str(caught.value) == (
        f"JWT typ '{caught.value.details['typ']}' is not an ID Token (RFC 8725 §3.12)"
    )


@id_token_validators
@pytest.mark.parametrize("nonce", [None, RefreshNonce("original")], ids=repr)
@pytest.mark.parametrize("typ", [NO_TYP, "JWT"])
def test_id_token_validation_refuses_a_logout_token_that_is_not_typed(
    validate, nonce, typ, config, mint
):
    # Back-Channel Logout §2.4 only RECOMMENDS typ, so events has to decide.
    token = mint(typ, events=LOGOUT_EVENTS)
    with pytest.raises(IdTokenValidationException) as caught:
        validate(token, config, nonce)
    assert caught.value.validation_kind is TokenValidationErrorKind.TOKEN_TYPE
    assert caught.value.token_part == "payload"
    assert str(caught.value) == (
        "JWT with the back-channel logout event is a Logout Token, "
        "not an ID Token (RFC 8725 §3.12)"
    )


@id_token_validators
@pytest.mark.parametrize("typ", ORDINARY_TYPS)
def test_id_token_validation_accepts_an_ordinary_id_token(validate, typ, config, mint):
    assert validate(mint(typ), config)["sub"] == "user-1"


@id_token_validators
@pytest.mark.parametrize(
    "events", [{}, {"https://example.com/event": {}}, [BACKCHANNEL_LOGOUT_EVENT], None]
)
def test_id_token_validation_ignores_an_events_claim_that_is_not_a_logout(
    validate, events, config, mint
):
    assert validate(mint("JWT", events=events), config)["events"] == events


@logout_validators
@pytest.mark.parametrize("typ", [*ACCESS_TOKEN_SPELLINGS, *THIRD_KINDS])
def test_logout_token_validation_refuses_a_typ_of_another_kind(
    validate, typ, config, mint
):
    with pytest.raises(LogoutTokenValidationException) as caught:
        validate(mint(typ, events=LOGOUT_EVENTS), config)
    assert caught.value.validation_kind is TokenValidationErrorKind.TOKEN_TYPE
    assert caught.value.token_part == "header"
    assert caught.value.details == {"typ": typ.lower().removeprefix("application/")}
    assert str(caught.value) == (
        f"JWT typ '{caught.value.details['typ']}' is not a Logout Token "
        "(RFC 8725 §3.12)"
    )


@logout_validators
@pytest.mark.parametrize("typ", [*LOGOUT_TOKEN_SPELLINGS, *ORDINARY_TYPS])
def test_logout_token_validation_accepts_a_logout_token_typed_or_not(
    validate, typ, config, mint
):
    # §4.1: requiring the explicit typ "will break most existing deployments".
    assert validate(mint(typ, events=LOGOUT_EVENTS), config)["jti"] == "jti-1"


@access_token_validators
@pytest.mark.parametrize("typ", [NO_TYP, "JWT", "at+jwt"])
def test_access_token_validation_refuses_a_logout_token_that_is_not_typed(
    validate, typ, config, mint
):
    with pytest.raises(TokenValidationException) as caught:
        validate(mint(typ, events=LOGOUT_EVENTS), config)
    assert caught.value.validation_kind is TokenValidationErrorKind.TOKEN_TYPE
    assert caught.value.token_part == "payload"
    assert str(caught.value) == (
        "JWT with the back-channel logout event is a Logout Token, "
        "not an access token (RFC 8725 §3.12)"
    )


@access_token_validators
def test_access_token_typ_error_reports_the_token_type_kind(validate, config, mint):
    with pytest.raises(AccessTokenTypeError) as caught:
        validate(mint("logout+jwt"), config)
    assert caught.value.validation_kind is TokenValidationErrorKind.TOKEN_TYPE


@id_token_validators
def test_switched_off_id_token_validation_accepts_other_kinds(validate, config, mint):
    off = dataclasses.replace(config, check_token_kind=False)
    assert validate(mint("at+jwt"), off)["sub"] == "user-1"
    assert validate(mint("logout+jwt", events=LOGOUT_EVENTS), off)["sub"] == "user-1"


@access_token_validators
def test_switched_off_access_token_validation_accepts_other_kinds(
    validate, config, mint
):
    off = dataclasses.replace(config, check_token_kind=False)
    assert validate(mint("logout+jwt", events=LOGOUT_EVENTS), off)["sub"] == "user-1"


@logout_validators
def test_switched_off_logout_validation_keeps_the_logout_token_rules(
    validate, config, mint
):
    off = dataclasses.replace(config, check_token_kind=False)
    assert validate(mint("at+jwt", events=LOGOUT_EVENTS), off)["jti"] == "jti-1"
    # §2.6 steps 5-6 are Logout Token rules, not the switch's.
    with pytest.raises(LogoutTokenValidationException, match="'events'"):
        validate(mint("at+jwt"), off)
    with pytest.raises(LogoutTokenValidationException, match="'nonce'"):
        validate(mint("at+jwt", events=LOGOUT_EVENTS, nonce="n"), off)


@id_token_validators
def test_the_switch_leaves_every_other_id_token_check_on(validate, config, mint):
    off = dataclasses.replace(config, check_token_kind=False)
    with pytest.raises(TokenValidationException):
        validate(mint("at+jwt", aud="another-client"), off)


def test_the_check_is_on_by_default(config):
    assert config.check_token_kind is True
