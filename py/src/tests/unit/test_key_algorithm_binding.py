"""A JWK Set key with no ``alg`` is used with one algorithm only (#1159).

RFC 8725 §3.1: "each key MUST be used with exactly one algorithm, and this
MUST be checked when the cryptographic operation is performed". A key that
declares ``alg`` is held to it. A key that does not is bound to the algorithm
of the first token it validates, for as long as its cached JWK Set lives: a
token with another algorithm is refused with
``KeyAlgorithmMismatchException``. Refetching or clearing the set resets it.
"""

from concurrent.futures import ThreadPoolExecutor
import threading
import time

import httpx
import jwt as pyjwt
import pytest
import respx

from py_identity_model.aio import token_validation as aio_tv
from py_identity_model.core.jwks_cache import KeyAlgorithmBindings
from py_identity_model.core.models import TokenValidationConfig
from py_identity_model.exceptions import (
    IdTokenValidationException,
    KeyAlgorithmMismatchException,
    TokenExpiredException,
    TokenValidationException,
)
from py_identity_model.sync import token_validation as sync_tv
from py_identity_model.sync.id_token import validate_id_token

from ..constants import DISCO_URL, ISSUER
from ..token_validation_helpers import DISCO_RESPONSE_WITH_JWKS, generate_rsa_keypair


JWKS_URL = DISCO_RESPONSE_WITH_JWKS["jwks_uri"]
KID = "test-key-1"
_NOW = int(time.time())
CLAIMS = {"sub": "user1", "iss": ISSUER, "iat": _NOW, "exp": _NOW + 3600}
ALGORITHMS = ["RS256", "PS256"]
CLIENT_ID = "client-1"


@pytest.fixture(autouse=True)
async def _clear_caches():
    sync_tv.clear_discovery_cache()
    sync_tv.clear_jwks_cache()
    await aio_tv.clear_discovery_cache()
    await aio_tv.clear_jwks_cache()
    yield
    sync_tv.clear_discovery_cache()
    sync_tv.clear_jwks_cache()
    await aio_tv.clear_discovery_cache()
    await aio_tv.clear_jwks_cache()


class _Signer:
    """Signs tokens with one RSA key served without ``alg``."""

    def __init__(self) -> None:
        key_dict, self.pem = generate_rsa_keypair()
        self.public_jwk = {k: v for k, v in key_dict.items() if k != "alg"}

    def token(self, alg: str, claims: dict | None = None) -> str:
        return pyjwt.encode(
            claims if claims is not None else CLAIMS,
            self.pem,
            algorithm=alg,
            headers={"kid": KID},
        )


@pytest.fixture
def signer() -> _Signer:
    return _Signer()


def _mock_op(jwk: dict) -> respx.Route:
    respx.get(DISCO_URL).mock(
        return_value=httpx.Response(200, json=DISCO_RESPONSE_WITH_JWKS)
    )
    return respx.get(JWKS_URL).mock(
        return_value=httpx.Response(200, json={"keys": [jwk]})
    )


def _mock_op_rotating(stale_jwk: dict, current_jwk: dict) -> respx.Route:
    """Serve *stale_jwk* on the first JWKS fetch and *current_jwk* after it."""
    respx.get(DISCO_URL).mock(
        return_value=httpx.Response(200, json=DISCO_RESPONSE_WITH_JWKS)
    )
    responses = iter([{"keys": [stale_jwk]}])

    def serve(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=next(responses, {"keys": [current_jwk]}))

    return respx.get(JWKS_URL).mock(side_effect=serve)


def _config() -> TokenValidationConfig:
    return TokenValidationConfig(
        perform_disco=True, audience=None, issuer=ISSUER, algorithms=ALGORITHMS
    )


_MISMATCH_DETAILS = {"kid": KID, "key_alg": "RS256", "jwt_alg": "PS256"}


class TestSyncBinding:
    @respx.mock
    def test_second_algorithm_with_same_key_is_refused(self, signer):
        _mock_op(signer.public_jwk)
        assert sync_tv.validate_token(signer.token("RS256"), _config(), ISSUER) == (
            CLAIMS
        )

        with pytest.raises(KeyAlgorithmMismatchException) as exc_info:
            sync_tv.validate_token(signer.token("PS256"), _config(), ISSUER)

        assert exc_info.value.details == _MISMATCH_DETAILS

    @respx.mock
    def test_same_algorithm_is_accepted_again(self, signer):
        _mock_op(signer.public_jwk)
        first = sync_tv.validate_token(signer.token("RS256"), _config(), ISSUER)
        second = sync_tv.validate_token(signer.token("RS256"), _config(), ISSUER)

        assert [first, second] == [CLAIMS, CLAIMS]

    @respx.mock
    def test_clearing_the_cache_resets_the_binding(self, signer):
        jwks_route = _mock_op(signer.public_jwk)
        sync_tv.validate_token(signer.token("RS256"), _config(), ISSUER)
        sync_tv.clear_jwks_cache()

        assert sync_tv.validate_token(signer.token("PS256"), _config(), ISSUER) == (
            CLAIMS
        )
        assert jwks_route.call_count == len(["first fetch", "refetch"])

    @respx.mock
    def test_refetched_key_set_has_no_binding(self, signer):
        _mock_op(signer.public_jwk)
        sync_tv.validate_token(signer.token("RS256"), _config(), ISSUER)
        sync_tv._refresh_jwks(JWKS_URL)

        assert sync_tv.validate_token(signer.token("PS256"), _config(), ISSUER) == (
            CLAIMS
        )

    @respx.mock
    def test_rejected_token_does_not_bind(self, signer):
        _mock_op(signer.public_jwk)
        expired = {**CLAIMS, "exp": int(time.time()) - 3600}
        with pytest.raises(TokenExpiredException):
            sync_tv.validate_token(signer.token("PS256", expired), _config(), ISSUER)

        assert sync_tv.validate_token(signer.token("RS256"), _config(), ISSUER) == (
            CLAIMS
        )

    @respx.mock
    def test_token_refused_by_claims_validator_does_not_bind(self, signer):
        _mock_op(signer.public_jwk)

        def refuse_sub(claims: dict) -> None:
            if claims["sub"] == "refused":
                raise ValueError("refused by the application")

        config = TokenValidationConfig(
            perform_disco=True,
            audience=None,
            issuer=ISSUER,
            algorithms=ALGORITHMS,
            claims_validator=refuse_sub,
        )
        refused = {**CLAIMS, "sub": "refused"}
        with pytest.raises(TokenValidationException):
            sync_tv.validate_token(signer.token("PS256", refused), config, ISSUER)

        assert sync_tv.validate_token(signer.token("RS256"), config, ISSUER) == CLAIMS

    @respx.mock
    def test_id_token_refused_by_profile_check_does_not_bind(self, signer):
        _mock_op(signer.public_jwk)
        config = TokenValidationConfig(
            perform_disco=True, audience=CLIENT_ID, issuer=ISSUER, algorithms=ALGORITHMS
        )
        now = int(time.time())
        id_claims = {**CLAIMS, "aud": CLIENT_ID, "iat": now, "exp": now + 3600}
        with pytest.raises(IdTokenValidationException):
            validate_id_token(
                signer.token("PS256", id_claims), config, ISSUER, nonce="expected"
            )

        assert (
            validate_id_token(
                signer.token("RS256", id_claims), config, ISSUER, nonce=None
            )
            == id_claims
        )

    @respx.mock
    def test_token_verified_after_key_rotation_binds_the_key(self, signer):
        jwks_route = _mock_op_rotating(_Signer().public_jwk, signer.public_jwk)
        assert sync_tv.validate_token(signer.token("RS256"), _config(), ISSUER) == (
            CLAIMS
        )

        with pytest.raises(KeyAlgorithmMismatchException) as exc_info:
            sync_tv.validate_token(signer.token("PS256"), _config(), ISSUER)

        assert exc_info.value.details == _MISMATCH_DETAILS
        assert jwks_route.call_count == len(["stale fetch", "rotation refetch"])

    @respx.mock
    def test_key_declaring_alg_is_not_bound_further(self, signer):
        _mock_op({**signer.public_jwk, "alg": "RS256"})
        first = sync_tv.validate_token(signer.token("RS256"), _config(), ISSUER)
        second = sync_tv.validate_token(signer.token("RS256"), _config(), ISSUER)

        assert [first, second] == [CLAIMS, CLAIMS]


class TestAsyncBinding:
    @pytest.mark.asyncio
    @respx.mock
    async def test_second_algorithm_with_same_key_is_refused(self, signer):
        _mock_op(signer.public_jwk)
        assert (
            await aio_tv.validate_token(signer.token("RS256"), _config(), ISSUER)
            == CLAIMS
        )

        with pytest.raises(KeyAlgorithmMismatchException) as exc_info:
            await aio_tv.validate_token(signer.token("PS256"), _config(), ISSUER)

        assert exc_info.value.details == _MISMATCH_DETAILS

    @pytest.mark.asyncio
    @respx.mock
    async def test_token_verified_after_key_rotation_binds_the_key(self, signer):
        jwks_route = _mock_op_rotating(_Signer().public_jwk, signer.public_jwk)
        assert (
            await aio_tv.validate_token(signer.token("RS256"), _config(), ISSUER)
            == CLAIMS
        )

        with pytest.raises(KeyAlgorithmMismatchException) as exc_info:
            await aio_tv.validate_token(signer.token("PS256"), _config(), ISSUER)

        assert exc_info.value.details == _MISMATCH_DETAILS
        assert jwks_route.call_count == len(["stale fetch", "rotation refetch"])

    @pytest.mark.asyncio
    @respx.mock
    async def test_clearing_the_cache_resets_the_binding(self, signer):
        _mock_op(signer.public_jwk)
        await aio_tv.validate_token(signer.token("RS256"), _config(), ISSUER)
        await aio_tv.clear_jwks_cache()

        assert (
            await aio_tv.validate_token(signer.token("PS256"), _config(), ISSUER)
            == CLAIMS
        )

    @pytest.mark.asyncio
    @respx.mock
    async def test_refetched_key_set_has_no_binding(self, signer):
        _mock_op(signer.public_jwk)
        await aio_tv.validate_token(signer.token("RS256"), _config(), ISSUER)
        await aio_tv._refresh_jwks(JWKS_URL)

        assert (
            await aio_tv.validate_token(signer.token("PS256"), _config(), ISSUER)
            == CLAIMS
        )

    @pytest.mark.asyncio
    @respx.mock
    async def test_rejected_token_does_not_bind(self, signer):
        _mock_op(signer.public_jwk)
        expired = {**CLAIMS, "exp": int(time.time()) - 3600}
        with pytest.raises(TokenExpiredException):
            await aio_tv.validate_token(
                signer.token("PS256", expired), _config(), ISSUER
            )

        assert (
            await aio_tv.validate_token(signer.token("RS256"), _config(), ISSUER)
            == CLAIMS
        )


RSA_KEY = {"kty": "RSA", "kid": "a", "n": "modulus-a", "e": "AQAB"}
OTHER_RSA_KEY = {"kty": "RSA", "kid": "b", "n": "modulus-b", "e": "AQAB"}


class TestKeyAlgorithmBindings:
    def test_distinct_keys_bind_independently(self):
        bindings = KeyAlgorithmBindings()
        bindings.bind(RSA_KEY, "RS256")
        bindings.bind(OTHER_RSA_KEY, "PS256")

        with pytest.raises(KeyAlgorithmMismatchException) as exc_info:
            bindings.bind(OTHER_RSA_KEY, "RS256")

        assert exc_info.value.details == {
            "kid": "b",
            "key_alg": "PS256",
            "jwt_alg": "RS256",
        }

    def test_mismatch_is_a_header_error_naming_both_algorithms(self):
        bindings = KeyAlgorithmBindings()
        bindings.bind(RSA_KEY, "RS256")

        with pytest.raises(KeyAlgorithmMismatchException) as exc_info:
            bindings.bind(RSA_KEY, "PS256")

        assert exc_info.value.message == (
            "Key is bound to algorithm 'RS256' by an earlier token; "
            "JWT algorithm is 'PS256'"
        )
        assert exc_info.value.token_part == "header"

    def test_same_material_under_another_kid_is_the_same_key(self):
        bindings = KeyAlgorithmBindings()
        bindings.bind(RSA_KEY, "RS256")

        with pytest.raises(KeyAlgorithmMismatchException):
            bindings.bind({**RSA_KEY, "kid": "renamed"}, "PS256")

    def test_certificate_metadata_does_not_split_a_key(self):
        bindings = KeyAlgorithmBindings()
        bindings.bind({**RSA_KEY, "x5t": "thumbprint-1"}, "RS256")

        with pytest.raises(KeyAlgorithmMismatchException):
            bindings.bind({**RSA_KEY, "kid": "alias", "x5t": "thumbprint-2"}, "PS256")

    def test_key_declaring_alg_is_left_to_the_declared_check(self):
        bindings = KeyAlgorithmBindings()
        declared = {**RSA_KEY, "alg": "RS256"}
        bindings.bind(declared, "RS256")
        bindings.bind(RSA_KEY, "PS256")

    def test_concurrent_first_use_binds_exactly_one_algorithm(self):
        bindings = KeyAlgorithmBindings()
        workers = 16
        start = threading.Barrier(workers)

        def attempt(alg: str) -> str | None:
            start.wait()
            try:
                bindings.bind(RSA_KEY, alg)
            except KeyAlgorithmMismatchException:
                return None
            return alg

        algs = ["RS256", "PS256"] * (workers // 2)
        with ThreadPoolExecutor(max_workers=workers) as pool:
            accepted = {alg for alg in pool.map(attempt, algs) if alg is not None}

        assert accepted in ({"RS256"}, {"PS256"})
