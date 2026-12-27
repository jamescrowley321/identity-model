"""Each validator accepts only its own kind of JWT (RFC 8725 §3.12).

One issuer signs ID Tokens, Logout Tokens and access tokens with the same keys,
and an ID Token and a Logout Token share their audience, so only ``typ`` and
``events`` tell them apart. The checks run by default, sync and async alike;
``TokenValidationConfig.check_token_kind=False`` turns off those checks only.
"""

import asyncio
from collections.abc import Callable
import dataclasses
import logging
import time

import httpx
import pytest
import respx

from py_identity_model import (
    AccessTokenTypeError,
    ConfigurationException,
    IdTokenValidationException,
    LogoutTokenValidationException,
    RefreshNonce,
    TokenValidationConfig,
    TokenValidationErrorKind,
    TokenValidationException,
    ValidationCache,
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


# A media type may carry parameters after ";", and whitespace is not part of it.
@id_token_validators
@pytest.mark.parametrize(
    "typ", ["at+jwt ", " at+jwt", "at+jwt; charset=utf-8", "application/AT+JWT ;v=1"]
)
def test_whitespace_and_parameters_do_not_hide_the_typ(validate, typ, config, mint):
    with pytest.raises(IdTokenValidationException) as caught:
        validate(mint(typ), config)
    assert caught.value.details == {"typ": "at+jwt"}


@access_token_validators
def test_parameters_do_not_hide_the_typ_from_access_token_validation(
    validate, config, mint
):
    with pytest.raises(AccessTokenTypeError):
        validate(mint("logout+jwt; charset=utf-8"), config)


@pytest.mark.parametrize("switch", [None, 0, "", 1, "false"], ids=repr)
def test_a_switch_that_is_not_a_bool_is_a_configuration_error(switch, config):
    # None from an unset setting must not turn the check off. The config is
    # frozen, so refusing it here keeps it from every validator, sync and async.
    with pytest.raises(ConfigurationException, match="check_token_kind must be a bool"):
        TokenValidationConfig(
            perform_disco=True, audience=CLIENT_ID, check_token_kind=switch
        )
    with pytest.raises(ConfigurationException, match="check_token_kind must be a bool"):
        dataclasses.replace(config, check_token_kind=switch)


# --- Discovery mode: the keys come from the issuer over HTTP ---------------


def _disco_id_token(token, config):
    return validate_id_token(token, config, ISSUER, nonce=None, cache=ValidationCache())


def _disco_logout_token(token, config):
    return validate_logout_token(token, config, ISSUER, cache=ValidationCache())


def _disco_access_token(token, config):
    return validate_token(token, config, ISSUER, cache=ValidationCache())


def _in_aio(validator: Callable, **kwargs: object) -> Callable:
    def _validate(token, config):
        async def _run():
            async with aio.AsyncHTTPClient() as client:
                return await validator(
                    token,
                    config,
                    ISSUER,
                    client,
                    cache=aio.AsyncValidationCache(),
                    **kwargs,
                )

        return asyncio.run(_run())

    return _validate


DISCO_ID_TOKEN = [
    pytest.param(_disco_id_token, id="id-sync"),
    pytest.param(_in_aio(aio.validate_id_token, nonce=None), id="id-aio"),
]
DISCO_LOGOUT_TOKEN = [
    pytest.param(_disco_logout_token, id="logout-sync"),
    pytest.param(_in_aio(aio.validate_logout_token), id="logout-aio"),
]
DISCO_ACCESS_TOKEN = [
    pytest.param(_disco_access_token, id="access-sync"),
    pytest.param(_in_aio(aio.validate_token), id="access-aio"),
]


@pytest.fixture
def disco_config() -> TokenValidationConfig:
    return TokenValidationConfig(perform_disco=True, audience=CLIENT_ID)


@pytest.fixture
def provider(keypair):
    """The issuer's discovery document and JWKS; records every request."""
    document = {
        "issuer": ISSUER,
        "jwks_uri": f"{ISSUER}/jwks",
        "authorization_endpoint": f"{ISSUER}/authorize",
        "token_endpoint": f"{ISSUER}/token",
        "response_types_supported": ["code"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["RS256"],
    }
    with respx.mock(assert_all_called=False) as router:
        router.get(f"{ISSUER}/.well-known/openid-configuration").mock(
            return_value=httpx.Response(200, json=document)
        )
        router.get(f"{ISSUER}/jwks").mock(
            return_value=httpx.Response(200, json={"keys": [keypair[0]]})
        )
        yield router


@pytest.mark.parametrize(
    ("validate", "typ"),
    [
        *[pytest.param(*p.values, "at+jwt", id=p.id) for p in DISCO_ID_TOKEN],
        *[pytest.param(*p.values, "at+jwt", id=p.id) for p in DISCO_LOGOUT_TOKEN],
        *[pytest.param(*p.values, "logout+jwt", id=p.id) for p in DISCO_ACCESS_TOKEN],
    ],
)
def test_discovery_mode_refuses_a_wrong_typ_before_any_request(
    validate, typ, disco_config, provider, mint
):
    with pytest.raises(TokenValidationException) as caught:
        validate(mint(typ, events=LOGOUT_EVENTS), disco_config)
    assert caught.value.validation_kind is TokenValidationErrorKind.TOKEN_TYPE
    assert caught.value.token_part == "header"
    assert provider.calls.call_count == 0


@pytest.mark.parametrize("validate", [*DISCO_ID_TOKEN, *DISCO_ACCESS_TOKEN])
def test_discovery_mode_refuses_a_logout_token_by_events(
    validate, disco_config, provider, mint
):
    with pytest.raises(TokenValidationException) as caught:
        validate(mint("JWT", events=LOGOUT_EVENTS), disco_config)
    assert caught.value.validation_kind is TokenValidationErrorKind.TOKEN_TYPE
    assert caught.value.token_part == "payload"
    # events is trusted only from a verified token.
    assert provider.calls.call_count > 0


@pytest.mark.parametrize(
    ("validate", "claims"),
    [
        *[pytest.param(*p.values, {}, id=p.id) for p in DISCO_ID_TOKEN],
        *[
            pytest.param(*p.values, {"events": LOGOUT_EVENTS}, id=p.id)
            for p in DISCO_LOGOUT_TOKEN
        ],
        *[pytest.param(*p.values, {}, id=p.id) for p in DISCO_ACCESS_TOKEN],
    ],
)
def test_discovery_mode_accepts_the_validators_own_kind(
    validate, claims, disco_config, provider, mint
):
    assert validate(mint("JWT", **claims), disco_config)["sub"] == "user-1"
    assert provider.calls.call_count > 0


@pytest.mark.parametrize("validate", [*DISCO_ID_TOKEN, *DISCO_ACCESS_TOKEN])
def test_switched_off_discovery_mode_accepts_other_kinds(
    validate, disco_config, provider, mint
):
    off = dataclasses.replace(disco_config, check_token_kind=False)
    token = mint("logout+jwt", events=LOGOUT_EVENTS)
    assert validate(token, off)["sub"] == "user-1"
    assert provider.calls.call_count > 0


@pytest.mark.usefixtures("provider")
@pytest.mark.parametrize("validate", [*DISCO_ID_TOKEN, *DISCO_ACCESS_TOKEN])
def test_custom_code_never_sees_a_token_of_another_kind(
    validate, disco_config, mint, caplog
):
    seen = []
    config = dataclasses.replace(disco_config, claims_validator=seen.append)
    caplog.set_level(logging.INFO, logger="py_identity_model")
    with pytest.raises(TokenValidationException):
        validate(mint("JWT", events=LOGOUT_EVENTS), config)
    assert seen == []
    assert "Token validation successful" not in caplog.text
    # The claims validator does run for the right kind of token.
    validate(mint("JWT"), config)
    assert [claims["sub"] for claims in seen] == ["user-1"]
    assert "Token validation successful" in caplog.text
