"""Fail-closed control test: the key-rotation retry still checks an access token.

When a cached key no longer verifies a token's signature, ``validate_token``
re-fetches the JWKS and decodes once more. That second decode must apply the
same access token rules as the first: ``exp`` and ``iat`` are REQUIRED (RFC
9068 §2.2). Without them, a token that never expires would be accepted
whenever the provider rotates a key under the same ``kid``.
"""

import time

import httpx
import pytest
import respx

from py_identity_model import ValidationCache
from py_identity_model.aio import AsyncValidationCache
from py_identity_model.aio.token_validation import (
    validate_token as aio_validate_token,
)
from py_identity_model.core.models import TokenValidationConfig
from py_identity_model.exceptions import (
    TokenValidationErrorKind,
    TokenValidationException,
)
from py_identity_model.sync.token_validation import validate_token

from ..constants import DISCO_URL
from ..token_validation_helpers import DISCO_RESPONSE_WITH_JWKS
from ._security_helpers import generate_rsa_keypair, sign_jwt


pytestmark = pytest.mark.unit

ISSUER = DISCO_RESPONSE_WITH_JWKS["issuer"]
JWKS_URL = DISCO_RESPONSE_WITH_JWKS["jwks_uri"]
AUDIENCE = "client-123"
KID = "rotated-in-place"
FIRST_FETCH_AND_REFRESH = 2

SYNC = "sync"
ASYNC = "async"


@pytest.fixture(scope="module")
def stale_key() -> dict:
    key_dict, _pem = generate_rsa_keypair()
    return {**key_dict, "kid": KID}


@pytest.fixture(scope="module")
def rotated_keypair() -> tuple[dict, bytes]:
    key_dict, pem = generate_rsa_keypair()
    return {**key_dict, "kid": KID}, pem


def _mock_rotation(stale_key: dict, rotated_key: dict) -> respx.Route:
    """The first JWKS fetch returns the stale key, the refresh the rotated one."""
    respx.get(DISCO_URL).mock(
        return_value=httpx.Response(200, json=DISCO_RESPONSE_WITH_JWKS)
    )
    return respx.get(JWKS_URL).mock(
        side_effect=[
            httpx.Response(200, json={"keys": [stale_key]}),
            httpx.Response(200, json={"keys": [rotated_key]}),
        ]
    )


def _claims() -> dict:
    now = int(time.time())
    return {
        "iss": ISSUER,
        "aud": AUDIENCE,
        "sub": "user-1",
        "iat": now,
        "exp": now + 300,
    }


async def _validate(api: str, token: str) -> dict:
    config = TokenValidationConfig(perform_disco=True, audience=AUDIENCE)
    if api == SYNC:
        return validate_token(token, config, ISSUER, cache=ValidationCache())
    return await aio_validate_token(token, config, ISSUER, cache=AsyncValidationCache())


@pytest.mark.parametrize("api", [SYNC, ASYNC])
class TestRotationRetryChecksAccessTokenClaims:
    @pytest.mark.parametrize(
        ("missing", "kind"),
        [
            pytest.param("exp", TokenValidationErrorKind.EXPIRATION, id="exp"),
            pytest.param("iat", TokenValidationErrorKind.ISSUED_AT, id="iat"),
        ],
    )
    @respx.mock
    async def test_token_without_a_required_claim_is_rejected_after_rotation(
        self, api, stale_key, rotated_keypair, missing, kind
    ):
        rotated_key, pem = rotated_keypair
        jwks_route = _mock_rotation(stale_key, rotated_key)
        claims = _claims()
        del claims[missing]

        with pytest.raises(TokenValidationException) as exc_info:
            await _validate(api, sign_jwt(pem, claims, headers={"kid": KID}))

        exc = exc_info.value
        assert {
            "type": type(exc),
            "validation_kind": exc.validation_kind,
            "details": exc.details,
        } == {
            "type": TokenValidationException,
            "validation_kind": kind,
            "details": {"error": f'Token is missing the "{missing}" claim'},
        }
        # The rejection came from the retry, not from the first decode.
        assert jwks_route.call_count == FIRST_FETCH_AND_REFRESH

    @respx.mock
    async def test_complete_token_is_accepted_after_rotation(
        self, api, stale_key, rotated_keypair
    ):
        rotated_key, pem = rotated_keypair
        jwks_route = _mock_rotation(stale_key, rotated_key)
        claims = _claims()

        decoded = await _validate(api, sign_jwt(pem, claims, headers={"kid": KID}))

        assert decoded == claims
        assert jwks_route.call_count == FIRST_FETCH_AND_REFRESH
