"""MAC-signed ID Tokens: the client secret as the HMAC key.

OIDC Core 1.0 §3.1.3.7 step 8 and §10.1: an ID Token signed with a MAC-based
algorithm (HS256/HS384/HS512) is verified with the octets of the UTF-8
representation of the ``client_secret``. RFC 7518 §3.2: the key MUST be at
least as long as the hash output. The path is opt in, bound to the algorithm
the client registered (Dynamic Client Registration §2
``id_token_signed_response_alg``), and never consults the OP's JWK Set, so a
public key is never used as an HMAC secret (RFC 8725 §2.1, §3.1).
"""

from __future__ import annotations

import base64
from dataclasses import replace
import time

import httpx
import jwt as pyjwt
import pytest
import respx

from py_identity_model import ClientSecretKey
from py_identity_model.aio.id_token import validate_id_token as aio_validate_id_token
from py_identity_model.aio.token_validation import (
    clear_discovery_cache as aio_clear_discovery_cache,
)
from py_identity_model.core.client_secret_key import client_secret_validation_config
from py_identity_model.core.models import TokenValidationConfig
from py_identity_model.core.validators import TOKEN_ISSUERS_WITHOUT_DISCOVERY_MESSAGE
from py_identity_model.exceptions import (
    ConfigurationException,
    IdTokenValidationException,
    InvalidArgumentError,
    InvalidArgumentKind,
    InvalidIssuerException,
    SignatureVerificationException,
    TokenValidationErrorKind,
    TokenValidationException,
    WeakClientSecretError,
)
from py_identity_model.sync.id_token import validate_id_token
from py_identity_model.sync.token_validation import clear_discovery_cache

from ..constants import DISCO_URL, ISSUER
from ..token_validation_helpers import (
    DISCO_RESPONSE_WITH_JWKS,
    generate_rsa_keypair,
    sign_jwt,
)


_AUDIENCE = "client-123"
# 32 octets: exactly the HS256 floor (RFC 7518 §3.2).
_SECRET_256 = "s" * 32
# 48 and 64 octets: the HS384 and HS512 floors.
_SECRET_384 = "t" * 48
_SECRET_512 = "u" * 64
# The default conformance secret: 21 octets = 168 bits, under every floor.
_SHORT_SECRET = "conformance-rp-secret"


def _claims(**overrides) -> dict:
    now = int(time.time())
    return {
        "iss": ISSUER,
        "aud": _AUDIENCE,
        "sub": "user-1",
        "iat": now,
        "exp": now + 3600,
        **overrides,
    }


def _mac_token(secret: str, alg: str = "HS256", **claim_overrides) -> str:
    return pyjwt.encode(
        _claims(**claim_overrides), secret.encode("utf-8"), algorithm=alg
    )


def _config(**overrides) -> TokenValidationConfig:
    return TokenValidationConfig(
        perform_disco=True, audience=_AUDIENCE, issuer=ISSUER, **overrides
    )


def _mock_discovery_only() -> respx.Route:
    """Discovery is served; the JWK Set is not, so a JWKS fetch would fail."""
    respx.get(DISCO_URL).mock(
        return_value=httpx.Response(200, json=DISCO_RESPONSE_WITH_JWKS)
    )
    return respx.get(DISCO_RESPONSE_WITH_JWKS["jwks_uri"]).mock(
        return_value=httpx.Response(500)
    )


class TestClientSecretKey:
    @pytest.mark.parametrize(
        ("algorithm", "secret"),
        [("HS256", _SECRET_256), ("HS384", _SECRET_384), ("HS512", _SECRET_512)],
    )
    def test_secret_at_the_floor_is_accepted(self, algorithm: str, secret: str):
        key = ClientSecretKey(secret, algorithm)
        assert key.jwk() == {
            "kty": "oct",
            "k": base64.urlsafe_b64encode(secret.encode("utf-8"))
            .rstrip(b"=")
            .decode("ascii"),
            "alg": algorithm,
        }

    @pytest.mark.parametrize(
        ("algorithm", "secret", "bits", "min_bits"),
        [
            ("HS256", _SHORT_SECRET, 168, 256),
            ("HS256", "s" * 31, 248, 256),
            ("HS384", _SECRET_256, 256, 384),
            ("HS512", _SECRET_384, 384, 512),
        ],
    )
    def test_secret_under_the_floor_is_refused(
        self, algorithm: str, secret: str, bits: int, min_bits: int
    ):
        with pytest.raises(WeakClientSecretError) as exc_info:
            ClientSecretKey(secret, algorithm)
        err = exc_info.value
        assert (err.argument, err.kind, err.algorithm, err.bits, err.min_bits) == (
            "client_secret",
            InvalidArgumentKind.INVALID_VALUE,
            algorithm,
            bits,
            min_bits,
        )

    def test_floor_counts_utf8_octets_not_characters(self):
        # 16 two-octet characters = 32 octets = 256 bits.
        secret = "é" * 16
        key = ClientSecretKey(secret, "HS256")
        assert base64.urlsafe_b64decode(key.jwk()["k"] + "=" * 3) == secret.encode(
            "utf-8"
        )

    @pytest.mark.parametrize("algorithm", ["RS256", "ES256", "none", "hs256", ""])
    def test_non_mac_algorithm_is_refused(self, algorithm: str):
        with pytest.raises(InvalidArgumentError) as exc_info:
            ClientSecretKey(_SECRET_512, algorithm)
        assert (exc_info.value.argument, exc_info.value.kind) == (
            "algorithm",
            InvalidArgumentKind.INVALID_VALUE,
        )

    @pytest.mark.parametrize(
        ("secret", "kind"),
        [
            ("", InvalidArgumentKind.MISSING),
            (None, InvalidArgumentKind.INVALID_TYPE),
            (b"s" * 32, InvalidArgumentKind.INVALID_TYPE),
            # A lone surrogate has no UTF-8 octets, so it cannot be a key.
            ("\ud800" * 32, InvalidArgumentKind.INVALID_VALUE),
        ],
        ids=["empty", "none", "bytes", "lone-surrogates"],
    )
    def test_secret_must_be_a_non_empty_utf8_string(self, secret: object, kind):
        with pytest.raises(InvalidArgumentError) as exc_info:
            ClientSecretKey(secret, "HS256")  # type: ignore[arg-type]
        assert (exc_info.value.argument, exc_info.value.kind) == ("client_secret", kind)

    def test_repr_never_shows_the_secret(self):
        key = ClientSecretKey(_SECRET_256, "HS256")
        assert _SECRET_256 not in repr(key)
        assert _SECRET_256 not in str(key)


class TestClientSecretValidationConfig:
    def test_pins_the_registered_alg_and_the_oct_key(self):
        key = ClientSecretKey(_SECRET_256, "HS256")
        resolved = client_secret_validation_config(
            _config(token_issuers=["https://other.example.com", ISSUER]), key, ISSUER
        )
        assert resolved == replace(
            _config(),
            perform_disco=False,
            key=key.jwk(),
            algorithms=["HS256"],
            issuer=ISSUER,
        )

    def test_repr_never_shows_the_key(self):
        key = ClientSecretKey(_SECRET_256, "HS256")
        resolved = client_secret_validation_config(_config(), key, ISSUER)
        assert key.jwk()["k"] not in repr(resolved)

    def test_algorithms_listing_the_registered_alg_are_narrowed_to_it(self):
        key = ClientSecretKey(_SECRET_256, "HS256")
        resolved = client_secret_validation_config(
            _config(algorithms=["RS256", "HS256"]), key, ISSUER
        )
        assert resolved.algorithms == ["HS256"]

    def test_algorithms_without_the_registered_alg_conflict(self):
        key = ClientSecretKey(_SECRET_256, "HS256")
        with pytest.raises(InvalidArgumentError) as exc_info:
            client_secret_validation_config(_config(algorithms=["RS256"]), key, ISSUER)
        assert (exc_info.value.argument, exc_info.value.kind) == (
            "client_secret_key",
            InvalidArgumentKind.CONFLICT,
        )

    def test_a_configured_key_conflicts(self):
        key = ClientSecretKey(_SECRET_256, "HS256")
        with pytest.raises(InvalidArgumentError) as exc_info:
            client_secret_validation_config(
                replace(_config(), perform_disco=False, key=key.jwk()), key, ISSUER
            )
        assert (exc_info.value.argument, exc_info.value.kind) == (
            "client_secret_key",
            InvalidArgumentKind.CONFLICT,
        )


class TestValidateIdTokenWithClientSecret:
    @pytest.fixture(autouse=True)
    def _clear_caches(self):
        clear_discovery_cache()
        yield
        clear_discovery_cache()

    @pytest.mark.parametrize(
        ("algorithm", "secret"),
        [("HS256", _SECRET_256), ("HS384", _SECRET_384), ("HS512", _SECRET_512)],
    )
    @respx.mock
    def test_mac_signed_id_token_validates(self, algorithm: str, secret: str):
        jwks_route = _mock_discovery_only()
        token = _mac_token(secret, algorithm)
        claims = validate_id_token(
            token,
            _config(),
            issuer=ISSUER,
            nonce=None,
            client_secret_key=ClientSecretKey(secret, algorithm),
        )
        assert claims == pyjwt.decode(token, options={"verify_signature": False})
        assert not jwks_route.called

    @respx.mock
    def test_broken_mac_is_a_signature_failure(self):
        _mock_discovery_only()
        header, payload, signature = _mac_token(_SECRET_256).split(".")
        flipped = ("A" if signature[0] != "A" else "B") + signature[1:]
        with pytest.raises(SignatureVerificationException) as exc_info:
            validate_id_token(
                f"{header}.{payload}.{flipped}",
                _config(),
                issuer=ISSUER,
                nonce=None,
                client_secret_key=ClientSecretKey(_SECRET_256, "HS256"),
            )
        assert exc_info.value.validation_kind is TokenValidationErrorKind.SIGNATURE

    @respx.mock
    def test_token_macd_with_another_secret_is_a_signature_failure(self):
        _mock_discovery_only()
        with pytest.raises(SignatureVerificationException):
            validate_id_token(
                _mac_token("x" * 32),
                _config(),
                issuer=ISSUER,
                nonce=None,
                client_secret_key=ClientSecretKey(_SECRET_256, "HS256"),
            )

    @respx.mock
    def test_another_mac_alg_than_the_registered_one_is_refused(self):
        _mock_discovery_only()
        with pytest.raises(TokenValidationException) as exc_info:
            validate_id_token(
                _mac_token(_SECRET_512, "HS512"),
                _config(),
                issuer=ISSUER,
                nonce=None,
                client_secret_key=ClientSecretKey(_SECRET_512, "HS256"),
            )
        assert exc_info.value.validation_kind is TokenValidationErrorKind.ALGORITHM

    @respx.mock
    def test_asymmetric_token_is_refused_when_mac_registered(self):
        # The registered alg is the only one accepted: the OP's RS256 key set
        # is never consulted on this path.
        jwks_route = _mock_discovery_only()
        _, private_pem = generate_rsa_keypair()
        token = sign_jwt(private_pem, _claims())
        with pytest.raises(TokenValidationException) as exc_info:
            validate_id_token(
                token,
                _config(),
                issuer=ISSUER,
                nonce=None,
                client_secret_key=ClientSecretKey(_SECRET_256, "HS256"),
            )
        assert exc_info.value.validation_kind is TokenValidationErrorKind.ALGORITHM
        assert not jwks_route.called

    @respx.mock
    def test_without_the_opt_in_a_mac_token_never_reaches_the_signature(self):
        # Unchanged behaviour: the OP's RSA key is refused for an HS256 header
        # (RFC 8725 §2.1), so a public key never becomes an HMAC secret.
        respx.get(DISCO_URL).mock(
            return_value=httpx.Response(200, json=DISCO_RESPONSE_WITH_JWKS)
        )
        rsa_jwk, _ = generate_rsa_keypair()
        respx.get(DISCO_RESPONSE_WITH_JWKS["jwks_uri"]).mock(
            return_value=httpx.Response(200, json={"keys": [rsa_jwk]})
        )
        with pytest.raises(TokenValidationException) as exc_info:
            validate_id_token(
                _mac_token(_SECRET_256), _config(), issuer=ISSUER, nonce=None
            )
        assert exc_info.value.validation_kind is TokenValidationErrorKind.KEY_SELECTION

    @respx.mock
    def test_issuer_comes_from_discovery(self):
        _mock_discovery_only()
        with pytest.raises(InvalidIssuerException):
            validate_id_token(
                _mac_token(_SECRET_256, iss="https://attacker.example.com"),
                _config(),
                issuer=ISSUER,
                nonce=None,
                client_secret_key=ClientSecretKey(_SECRET_256, "HS256"),
            )

    @respx.mock
    def test_allowed_issuers_still_apply(self):
        _mock_discovery_only()
        with pytest.raises(InvalidIssuerException):
            validate_id_token(
                _mac_token(_SECRET_256),
                _config(allowed_issuers=["https://only.example.com"]),
                issuer=ISSUER,
                nonce=None,
                client_secret_key=ClientSecretKey(_SECRET_256, "HS256"),
            )

    def test_manual_mode_uses_the_configured_issuer(self):
        token = _mac_token(_SECRET_256)
        claims = validate_id_token(
            token,
            TokenValidationConfig(
                perform_disco=False, audience=_AUDIENCE, issuer=ISSUER
            ),
            nonce=None,
            client_secret_key=ClientSecretKey(_SECRET_256, "HS256"),
        )
        assert claims["sub"] == "user-1"

    @respx.mock
    def test_id_token_profile_rules_still_run(self):
        _mock_discovery_only()
        with pytest.raises(TokenValidationException):
            validate_id_token(
                _mac_token(_SECRET_256),
                _config(),
                issuer=ISSUER,
                nonce="expected-nonce",
                client_secret_key=ClientSecretKey(_SECRET_256, "HS256"),
            )

    @pytest.mark.parametrize("perform_disco", [True, False])
    @respx.mock
    def test_a_raw_secret_is_refused_before_any_request(self, perform_disco: bool):
        _mock_discovery_only()
        with pytest.raises(InvalidArgumentError) as exc_info:
            validate_id_token(
                _mac_token(_SECRET_256),
                replace(_config(), perform_disco=perform_disco),
                issuer=ISSUER,
                nonce=None,
                client_secret_key=_SECRET_256,  # type: ignore[arg-type]
            )
        assert (exc_info.value.argument, exc_info.value.kind) == (
            "client_secret_key",
            InvalidArgumentKind.INVALID_TYPE,
        )
        assert _SECRET_256 not in str(exc_info.value)
        assert not respx.calls.called

    def test_manual_mode_refuses_token_issuers(self):
        # The same configuration error a manual config with a ``key`` raises.
        with pytest.raises(ConfigurationException) as exc_info:
            validate_id_token(
                _mac_token(_SECRET_256),
                replace(_config(token_issuers=[ISSUER]), perform_disco=False),
                nonce=None,
                client_secret_key=ClientSecretKey(_SECRET_256, "HS256"),
            )
        assert exc_info.value.message == TOKEN_ISSUERS_WITHOUT_DISCOVERY_MESSAGE


class TestAsyncValidateIdTokenWithClientSecret:
    @pytest.fixture(autouse=True)
    async def _clear_caches(self):
        await aio_clear_discovery_cache()
        yield
        await aio_clear_discovery_cache()

    @pytest.mark.asyncio
    @respx.mock
    async def test_mac_signed_id_token_validates(self):
        jwks_route = _mock_discovery_only()
        token = _mac_token(_SECRET_256)
        claims = await aio_validate_id_token(
            token,
            _config(),
            issuer=ISSUER,
            nonce=None,
            client_secret_key=ClientSecretKey(_SECRET_256, "HS256"),
        )
        assert claims == pyjwt.decode(token, options={"verify_signature": False})
        assert not jwks_route.called

    @pytest.mark.asyncio
    @respx.mock
    async def test_broken_mac_is_a_signature_failure(self):
        _mock_discovery_only()
        with pytest.raises(SignatureVerificationException):
            await aio_validate_id_token(
                _mac_token("x" * 32),
                _config(),
                issuer=ISSUER,
                nonce=None,
                client_secret_key=ClientSecretKey(_SECRET_256, "HS256"),
            )

    @pytest.mark.asyncio
    @respx.mock
    async def test_asymmetric_token_is_refused_when_mac_registered(self):
        _mock_discovery_only()
        _, private_pem = generate_rsa_keypair()
        with pytest.raises(TokenValidationException) as exc_info:
            await aio_validate_id_token(
                sign_jwt(private_pem, _claims()),
                _config(),
                issuer=ISSUER,
                nonce=None,
                client_secret_key=ClientSecretKey(_SECRET_256, "HS256"),
            )
        assert exc_info.value.validation_kind is TokenValidationErrorKind.ALGORITHM

    @pytest.mark.asyncio
    @respx.mock
    async def test_allowed_issuers_still_apply(self):
        _mock_discovery_only()
        with pytest.raises(InvalidIssuerException):
            await aio_validate_id_token(
                _mac_token(_SECRET_256),
                _config(allowed_issuers=["https://only.example.com"]),
                issuer=ISSUER,
                nonce=None,
                client_secret_key=ClientSecretKey(_SECRET_256, "HS256"),
            )

    @pytest.mark.asyncio
    async def test_manual_mode_uses_the_configured_issuer(self):
        config = TokenValidationConfig(
            perform_disco=False, audience=_AUDIENCE, issuer=ISSUER
        )
        key = ClientSecretKey(_SECRET_256, "HS256")
        token = _mac_token(_SECRET_256)
        claims = await aio_validate_id_token(
            token, config, nonce=None, client_secret_key=key
        )
        assert claims == pyjwt.decode(token, options={"verify_signature": False})
        with pytest.raises(InvalidIssuerException):
            await aio_validate_id_token(
                _mac_token(_SECRET_256, iss="https://attacker.example.com"),
                config,
                nonce=None,
                client_secret_key=key,
            )

    @pytest.mark.asyncio
    @pytest.mark.parametrize("perform_disco", [True, False])
    @respx.mock
    async def test_a_raw_secret_is_refused_before_any_request(
        self, perform_disco: bool
    ):
        _mock_discovery_only()
        with pytest.raises(InvalidArgumentError) as exc_info:
            await aio_validate_id_token(
                _mac_token(_SECRET_256),
                replace(_config(), perform_disco=perform_disco),
                issuer=ISSUER,
                nonce=None,
                client_secret_key=_SECRET_256,  # type: ignore[arg-type]
            )
        assert (exc_info.value.argument, exc_info.value.kind) == (
            "client_secret_key",
            InvalidArgumentKind.INVALID_TYPE,
        )
        assert _SECRET_256 not in str(exc_info.value)
        assert not respx.calls.called

    @pytest.mark.asyncio
    async def test_manual_mode_refuses_token_issuers(self):
        # The same configuration error a manual config with a ``key`` raises.
        with pytest.raises(ConfigurationException) as exc_info:
            await aio_validate_id_token(
                _mac_token(_SECRET_256),
                replace(_config(token_issuers=[ISSUER]), perform_disco=False),
                nonce=None,
                client_secret_key=ClientSecretKey(_SECRET_256, "HS256"),
            )
        assert exc_info.value.message == TOKEN_ISSUERS_WITHOUT_DISCOVERY_MESSAGE


async def _validate_with(*, use_aio: bool, token: str, config: TokenValidationConfig):
    """Validate *token* with the client secret through the sync or aio API."""
    key = ClientSecretKey(_SECRET_256, "HS256")
    if use_aio:
        return await aio_validate_id_token(
            token, config, issuer=ISSUER, nonce=None, client_secret_key=key
        )
    return validate_id_token(
        token, config, issuer=ISSUER, nonce=None, client_secret_key=key
    )


_LOGOUT_EVENTS = {"http://schemas.openid.net/event/backchannel-logout": {}}


class TestAnotherKindOfJwtIsRefusedWithTheClientSecret:
    """RFC 8725 §3.12 applies whichever key verified the token (IDT-021, IDT-022)."""

    @pytest.fixture(autouse=True)
    async def _clear_caches(self):
        clear_discovery_cache()
        await aio_clear_discovery_cache()
        yield
        clear_discovery_cache()
        await aio_clear_discovery_cache()

    @pytest.mark.asyncio
    @pytest.mark.parametrize("use_aio", [False, True], ids=["sync", "aio"])
    @pytest.mark.parametrize("perform_disco", [True, False], ids=["disco", "manual"])
    @respx.mock
    async def test_logout_token_never_reaches_the_claims_validator(
        self, use_aio: bool, perform_disco: bool
    ):
        _mock_discovery_only()
        seen: list[dict] = []
        config = replace(
            _config(claims_validator=seen.append), perform_disco=perform_disco
        )
        token = _mac_token(_SECRET_256, events=_LOGOUT_EVENTS)
        with pytest.raises(IdTokenValidationException) as exc_info:
            await _validate_with(use_aio=use_aio, token=token, config=config)
        assert exc_info.value.validation_kind is TokenValidationErrorKind.TOKEN_TYPE
        assert seen == []

    @pytest.mark.asyncio
    @pytest.mark.parametrize("use_aio", [False, True], ids=["sync", "aio"])
    @respx.mock
    async def test_access_token_typ_is_refused_before_any_request(self, use_aio: bool):
        _mock_discovery_only()
        token = pyjwt.encode(
            _claims(),
            _SECRET_256.encode("utf-8"),
            algorithm="HS256",
            headers={"typ": "at+jwt"},
        )
        with pytest.raises(IdTokenValidationException) as exc_info:
            await _validate_with(use_aio=use_aio, token=token, config=_config())
        assert exc_info.value.validation_kind is TokenValidationErrorKind.TOKEN_TYPE
        assert not respx.calls.called

    @pytest.mark.asyncio
    @pytest.mark.parametrize("use_aio", [False, True], ids=["sync", "aio"])
    @respx.mock
    async def test_the_kind_check_switch_covers_the_client_secret(self, use_aio: bool):
        _mock_discovery_only()
        token = _mac_token(_SECRET_256, events=_LOGOUT_EVENTS)
        claims = await _validate_with(
            use_aio=use_aio, token=token, config=_config(check_token_kind=False)
        )
        assert claims == pyjwt.decode(token, options={"verify_signature": False})


class TestConflictingConfigIsRefusedBeforeAnyRequest:
    """A config that contradicts the client secret fails before discovery."""

    @pytest.mark.asyncio
    @pytest.mark.parametrize("use_aio", [False, True], ids=["sync", "aio"])
    @pytest.mark.parametrize(
        "overrides",
        [{"algorithms": ["RS256"]}, {"key": {"kty": "oct", "k": "c2VjcmV0"}}],
        ids=["algorithms-without-the-registered-one", "configured-key"],
    )
    @respx.mock
    async def test_conflict(self, use_aio: bool, overrides: dict):
        _mock_discovery_only()
        with pytest.raises(InvalidArgumentError) as exc_info:
            await _validate_with(
                use_aio=use_aio,
                token=_mac_token(_SECRET_256),
                config=_config(**overrides),
            )
        assert (exc_info.value.argument, exc_info.value.kind) == (
            "client_secret_key",
            InvalidArgumentKind.CONFLICT,
        )
        assert not respx.calls.called
