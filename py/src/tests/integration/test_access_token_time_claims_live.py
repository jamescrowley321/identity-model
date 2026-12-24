"""Live: ``validate_token`` requires ``exp`` and ``iat`` (RFC 9068 §2.2, #1127).

A real access token from the provider carries both, so it still validates
through discovery, sync and async, and the validated claims hold a current
``iat``/``exp`` window. A token missing either is refused before its other
claims are trusted; that half is covered by the unit tests and the shared
vectors JWT-013/JWT-018, since a provider cannot be made to issue one.
"""

import time

import pytest

from py_identity_model import TokenValidationConfig, validate_token
from py_identity_model.aio import validate_token as aio_validate_token


def _config(require_https: bool) -> TokenValidationConfig:
    return TokenValidationConfig(
        perform_disco=True,
        require_https=require_https,
        options={"verify_aud": False, "require_aud": False},
    )


def _time_window(claims: dict) -> dict:
    now = int(time.time())
    return {
        "iat_is_int": isinstance(claims["iat"], int),
        "exp_is_int": isinstance(claims["exp"], int),
        "iat_not_in_future": claims["iat"] <= now + 60,
        "exp_in_future": claims["exp"] > now,
    }


_VALID_WINDOW = {
    "iat_is_int": True,
    "exp_is_int": True,
    "iat_not_in_future": True,
    "exp_in_future": True,
}


@pytest.mark.integration
class TestRealAccessTokenCarriesExpAndIat:
    def test_sync(self, jwt_access_token, test_config, require_https):
        claims = validate_token(
            jwt_access_token["access_token"],
            _config(require_https),
            issuer=test_config["TEST_ISSUER"],
        )
        assert _time_window(claims) == _VALID_WINDOW

    async def test_async(self, jwt_access_token, test_config, require_https):
        claims = await aio_validate_token(
            jwt_access_token["access_token"],
            _config(require_https),
            issuer=test_config["TEST_ISSUER"],
        )
        assert _time_window(claims) == _VALID_WINDOW
