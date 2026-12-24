"""``validate_token`` requires ``exp`` and ``iat`` (RFC 9068 §2.2, #1127 item 2).

A JWT access token without either claim is rejected in manual and discovery
mode, sync and async, and no caller ``require`` option drops the requirement.
Generic JWT decoding (``decode_and_validate_jwt``, used for JARM and JWT
introspection responses, each with its own claim set) keeps both optional.
"""

import time

import httpx
import pytest
import respx

from py_identity_model import (
    ConfigurationException,
    TokenValidationErrorKind,
    TokenValidationException,
)
from py_identity_model.aio.token_validation import (
    validate_token as aio_validate_token,
)
from py_identity_model.core.jwt_helpers import decode_and_validate_jwt
from py_identity_model.core.models import TokenValidationConfig
from py_identity_model.core.token_validation_logic import (
    ACCESS_TOKEN_REQUIRED_CLAIMS,
    decode_with_config,
)
from py_identity_model.sync.token_validation import (
    clear_discovery_cache,
    clear_jwks_cache,
    validate_token,
)

from ..constants import DISCO_URL, ISSUER
from ..token_validation_helpers import (
    DISCO_RESPONSE_WITH_JWKS,
    generate_rsa_keypair,
    sign_jwt,
)


_AUDIENCE = "client-123"

_EXPECTED_KIND = {
    "exp": TokenValidationErrorKind.EXPIRATION,
    "iat": TokenValidationErrorKind.ISSUED_AT,
}


@pytest.fixture(scope="module")
def rsa_keypair():
    return generate_rsa_keypair()


@pytest.fixture(autouse=True)
def _clear_caches():
    clear_discovery_cache()
    clear_jwks_cache()
    yield
    clear_discovery_cache()
    clear_jwks_cache()


def _claims(without: str | None = None) -> dict:
    now = int(time.time())
    claims = {
        "iss": ISSUER,
        "aud": _AUDIENCE,
        "sub": "user-1",
        "iat": now,
        "exp": now + 300,
    }
    if without is not None:
        del claims[without]
    return claims


def _sign(rsa_keypair, claims: dict) -> str:
    key_dict, pem = rsa_keypair
    return sign_jwt(pem, claims, headers={"kid": key_dict["kid"], "typ": "at+jwt"})


def _manual_config(rsa_keypair, options: dict | None = None) -> TokenValidationConfig:
    key_dict, _ = rsa_keypair
    return TokenValidationConfig(
        perform_disco=False,
        key=key_dict,
        algorithms=["RS256"],
        audience=_AUDIENCE,
        issuer=ISSUER,
        options=options,
    )


def _disco_config() -> TokenValidationConfig:
    return TokenValidationConfig(perform_disco=True, audience=_AUDIENCE)


def _mock_disco_and_jwks(key_dict: dict) -> None:
    respx.get(DISCO_URL).mock(
        return_value=httpx.Response(200, json=DISCO_RESPONSE_WITH_JWKS)
    )
    respx.get(DISCO_RESPONSE_WITH_JWKS["jwks_uri"]).mock(
        return_value=httpx.Response(200, json={"keys": [key_dict]})
    )


def _fields(err: TokenValidationException) -> dict:
    return {"type": type(err), "kind": err.validation_kind, "details": err.details}


def _expected(claim: str) -> dict:
    return {
        "type": TokenValidationException,
        "kind": _EXPECTED_KIND[claim],
        "details": {"error": f'Token is missing the "{claim}" claim'},
    }


def test_access_token_required_claims_are_exp_and_iat():
    assert ACCESS_TOKEN_REQUIRED_CLAIMS == ("exp", "iat")


@pytest.mark.parametrize("claim", ["exp", "iat"])
class TestMissingClaimRejected:
    def test_manual(self, rsa_keypair, claim):
        token = _sign(rsa_keypair, _claims(without=claim))
        with pytest.raises(TokenValidationException) as exc_info:
            validate_token(token, _manual_config(rsa_keypair))
        assert _fields(exc_info.value) == _expected(claim)

    async def test_manual_async(self, rsa_keypair, claim):
        token = _sign(rsa_keypair, _claims(without=claim))
        with pytest.raises(TokenValidationException) as exc_info:
            await aio_validate_token(token, _manual_config(rsa_keypair))
        assert _fields(exc_info.value) == _expected(claim)

    @respx.mock
    def test_discovery(self, rsa_keypair, claim):
        _mock_disco_and_jwks(rsa_keypair[0])
        token = _sign(rsa_keypair, _claims(without=claim))
        with pytest.raises(TokenValidationException) as exc_info:
            validate_token(token, _disco_config(), issuer=ISSUER)
        assert _fields(exc_info.value) == _expected(claim)

    @respx.mock
    async def test_discovery_async(self, rsa_keypair, claim):
        _mock_disco_and_jwks(rsa_keypair[0])
        token = _sign(rsa_keypair, _claims(without=claim))
        with pytest.raises(TokenValidationException) as exc_info:
            await aio_validate_token(token, _disco_config(), issuer=ISSUER)
        assert _fields(exc_info.value) == _expected(claim)

    @pytest.mark.parametrize(
        "options", [{"require": []}, {"require": ["sub"]}, {"verify_aud": True}]
    )
    def test_caller_options_do_not_drop_it(self, rsa_keypair, claim, options):
        token = _sign(rsa_keypair, _claims(without=claim))
        with pytest.raises(TokenValidationException) as exc_info:
            validate_token(token, _manual_config(rsa_keypair, options))
        assert _fields(exc_info.value) == _expected(claim)


class TestCallerRequireStillApplies:
    def test_extra_required_claim_enforced(self, rsa_keypair):
        token = _sign(rsa_keypair, _claims())
        config = _manual_config(rsa_keypair, {"require": ["jti"]})
        with pytest.raises(TokenValidationException) as exc_info:
            validate_token(token, config)
        assert exc_info.value.details == {"error": 'Token is missing the "jti" claim'}

    def test_caller_options_not_mutated(self, rsa_keypair):
        options = {"require": ["sub"]}
        token = _sign(rsa_keypair, _claims())
        validate_token(token, _manual_config(rsa_keypair, options))
        assert options == {"require": ["sub"]}

    def test_invalid_require_still_refused(self, rsa_keypair):
        token = _sign(rsa_keypair, _claims())
        with pytest.raises(ConfigurationException):
            validate_token(token, _manual_config(rsa_keypair, {"require": "jti"}))


class TestCompleteAccessTokenAccepted:
    def test_manual(self, rsa_keypair):
        claims = _claims()
        assert (
            validate_token(_sign(rsa_keypair, claims), _manual_config(rsa_keypair))
            == claims
        )

    async def test_manual_async(self, rsa_keypair):
        claims = _claims()
        token = _sign(rsa_keypair, claims)
        assert await aio_validate_token(token, _manual_config(rsa_keypair)) == claims


@pytest.mark.parametrize("claim", ["exp", "iat"])
class TestGenericDecodingKeepsThemOptional:
    def test_decode_with_config_default(self, rsa_keypair, claim):
        claims = _claims(without=claim)
        token = _sign(rsa_keypair, claims)
        assert decode_with_config(token, _manual_config(rsa_keypair)) == claims

    def test_decode_and_validate_jwt(self, rsa_keypair, claim):
        claims = _claims(without=claim)
        token = _sign(rsa_keypair, claims)
        decoded = decode_and_validate_jwt(
            token,
            rsa_keypair[0],
            ["RS256"],
            audience=_AUDIENCE,
            issuer=ISSUER,
            options=None,
        )
        assert decoded == claims
