"""Refreshed ID Token continuity (OpenID Connect Core 1.0 §12.2).

An ID Token returned by a refresh MUST keep the ``iss``, ``sub`` and ``aud`` of
the ID Token issued at the original authentication, and its ``iat`` MUST
represent the time the new token was issued. A relying party that passes the
original token's claims as ``original_claims`` gets each rule enforced, with a
typed :class:`IdTokenRefreshContinuityError` naming the claim that broke.
"""

from __future__ import annotations

import math
import time

import pytest

from py_identity_model import (
    IdTokenRefreshContinuityError as TopLevelContinuityError,
)
from py_identity_model import RefreshContinuityClaim as TopLevelContinuityClaim
from py_identity_model import check_refresh_continuity as top_level_check
from py_identity_model.aio import check_refresh_continuity as aio_level_check
from py_identity_model.aio.id_token import validate_id_token as aio_validate_id_token
from py_identity_model.core.id_token_logic import (
    RefreshNonce,
    check_refresh_continuity,
    validate_id_token_claims,
)
from py_identity_model.core.models import TokenValidationConfig
from py_identity_model.exceptions import (
    ConfigurationException,
    IdTokenRefreshContinuityError,
    IdTokenValidationException,
    RefreshContinuityClaim,
    TokenValidationErrorKind,
)
from py_identity_model.sync.id_token import validate_id_token

from ..token_validation_helpers import generate_rsa_keypair, sign_jwt


_ISSUER = "https://example.com"
_CLIENT_ID = "client-123"
_NOW = 1_700_000_000.0
_ORIGINAL_IAT = 1_699_999_000


_TOO_BIG_FOR_FLOAT = 10**400
"""A JSON integer no float can hold: not a NumericDate (RFC 7519 §2)."""

_ABSENT = object()
"""An override that leaves the claim out; ``None`` is a JSON ``null`` claim."""


def _original(**overrides) -> dict:
    """The claims of the ID Token from the original authentication."""
    claims = {
        "iss": _ISSUER,
        "sub": "user-1",
        "aud": _CLIENT_ID,
        "iat": _ORIGINAL_IAT,
        "exp": _ORIGINAL_IAT + 3600,
        "auth_time": _ORIGINAL_IAT,
    }
    claims.update(overrides)
    return {k: v for k, v in claims.items() if v is not _ABSENT}


def _refreshed(**overrides) -> dict:
    """A refresh-issued ID Token that keeps every §12.2 continuity rule."""
    claims = {
        "iss": _ISSUER,
        "sub": "user-1",
        "aud": _CLIENT_ID,
        "iat": _ORIGINAL_IAT + 600,
        "exp": _ORIGINAL_IAT + 4200,
        "auth_time": _ORIGINAL_IAT,
    }
    claims.update(overrides)
    return {k: v for k, v in claims.items() if v is not _ABSENT}


def _continuity_error(claim: RefreshContinuityClaim) -> tuple:
    """The observable shape of the error for ``claim``."""
    kind = {
        RefreshContinuityClaim.ISS: TokenValidationErrorKind.ISSUER,
        RefreshContinuityClaim.SUB: TokenValidationErrorKind.SUBJECT,
        RefreshContinuityClaim.AUD: TokenValidationErrorKind.AUDIENCE,
        RefreshContinuityClaim.IAT: TokenValidationErrorKind.ISSUED_AT,
        RefreshContinuityClaim.AUTH_TIME: TokenValidationErrorKind.AUTH_TIME,
    }[claim]
    message = (
        "Refreshed ID token 'iat' is earlier than the original ID token's 'iat' "
        "(OIDC Core §12.2)"
        if claim is RefreshContinuityClaim.IAT
        else "Refreshed ID token 'auth_time' is not the time of the original "
        "authentication (OIDC Core §12.2)"
        if claim is RefreshContinuityClaim.AUTH_TIME
        else f"Refreshed ID token '{claim.value}' differs from the original "
        "ID token's (OIDC Core §12.2)"
    )
    return (claim, kind, message, "payload", {"claim": claim.value})


def _shape(exc: IdTokenRefreshContinuityError) -> tuple:
    return (
        exc.claim,
        exc.validation_kind,
        exc.message,
        exc.token_part,
        exc.details,
    )


class TestCheckRefreshContinuity:
    @pytest.mark.parametrize(
        "refreshed",
        [
            _refreshed(),
            _refreshed(iat=_ORIGINAL_IAT),
            _refreshed(aud=[_CLIENT_ID]),
            _refreshed(auth_time=_ABSENT),
            _refreshed(auth_time=float(_ORIGINAL_IAT)),
        ],
        ids=[
            "later-iat",
            "same-second-iat",
            "aud-as-list",
            "no-auth-time",
            "auth-time-as-float",
        ],
    )
    def test_accepts_a_continuous_token(self, refreshed):
        check_refresh_continuity(refreshed, _original())

    @pytest.mark.parametrize(
        "auth_time",
        [_ABSENT, _ORIGINAL_IAT, _ORIGINAL_IAT - 3600, float(_ORIGINAL_IAT)],
        ids=["absent", "at-original-iat", "before-original-iat", "float"],
    )
    def test_auth_time_bounded_by_original_iat_when_original_has_none(self, auth_time):
        # §12.2: a present ``auth_time`` MUST be the original authentication's
        # time, which cannot be later than the original token's ``iat``. With
        # no original ``auth_time`` to compare, that bound is what is provable.
        check_refresh_continuity(
            _refreshed(auth_time=auth_time), _original(auth_time=_ABSENT)
        )

    @pytest.mark.parametrize(
        "auth_time",
        [_ORIGINAL_IAT + 1, _ORIGINAL_IAT + 600, "1699999000", True, math.nan, None],
        ids=["one-second-after", "after", "string", "bool", "nan", "null"],
    )
    def test_rejects_auth_time_after_original_iat_when_original_has_none(
        self, auth_time
    ):
        with pytest.raises(IdTokenRefreshContinuityError) as exc_info:
            check_refresh_continuity(
                _refreshed(auth_time=auth_time), _original(auth_time=_ABSENT)
            )
        assert _shape(exc_info.value) == _continuity_error(
            RefreshContinuityClaim.AUTH_TIME
        )

    @pytest.mark.parametrize(
        ("refreshed", "claim"),
        [
            (_refreshed(iss=_ISSUER + "1"), RefreshContinuityClaim.ISS),
            (_refreshed(iss=None), RefreshContinuityClaim.ISS),
            (_refreshed(sub="user-11"), RefreshContinuityClaim.SUB),
            (_refreshed(sub=None), RefreshContinuityClaim.SUB),
            (_refreshed(aud="other-client"), RefreshContinuityClaim.AUD),
            (_refreshed(aud=[_CLIENT_ID, "extra"]), RefreshContinuityClaim.AUD),
            (_refreshed(aud=None), RefreshContinuityClaim.AUD),
            (_refreshed(iat=_ORIGINAL_IAT - 1), RefreshContinuityClaim.IAT),
            (_refreshed(iat="1699999999"), RefreshContinuityClaim.IAT),
            (_refreshed(iat=True), RefreshContinuityClaim.IAT),
            (_refreshed(iat=math.nan), RefreshContinuityClaim.IAT),
            (_refreshed(iat=math.inf), RefreshContinuityClaim.IAT),
            (
                _refreshed(auth_time=_ORIGINAL_IAT + 600),
                RefreshContinuityClaim.AUTH_TIME,
            ),
            (_refreshed(auth_time=_ORIGINAL_IAT - 1), RefreshContinuityClaim.AUTH_TIME),
            (_refreshed(auth_time="1699999000"), RefreshContinuityClaim.AUTH_TIME),
            (_refreshed(auth_time=True), RefreshContinuityClaim.AUTH_TIME),
            (_refreshed(auth_time=math.nan), RefreshContinuityClaim.AUTH_TIME),
            (_refreshed(auth_time=None), RefreshContinuityClaim.AUTH_TIME),
            (_refreshed(iat=_TOO_BIG_FOR_FLOAT), RefreshContinuityClaim.IAT),
            (
                _refreshed(auth_time=_TOO_BIG_FOR_FLOAT),
                RefreshContinuityClaim.AUTH_TIME,
            ),
        ],
        ids=[
            "iss-differs",
            "iss-null",
            "sub-differs",
            "sub-null",
            "aud-differs",
            "aud-gains-a-member",
            "aud-null",
            "iat-before-original",
            "iat-string",
            "iat-bool",
            "iat-nan",
            "iat-inf",
            "auth-time-reset-to-now",
            "auth-time-earlier",
            "auth-time-string",
            "auth-time-bool",
            "auth-time-nan",
            "auth-time-null",
            "iat-too-big-for-float",
            "auth-time-too-big-for-float",
        ],
    )
    def test_rejects_with_the_broken_claim(self, refreshed, claim):
        with pytest.raises(IdTokenRefreshContinuityError) as exc_info:
            check_refresh_continuity(refreshed, _original())
        assert _shape(exc_info.value) == _continuity_error(claim)

    def test_error_is_an_id_token_validation_exception(self):
        assert issubclass(IdTokenRefreshContinuityError, IdTokenValidationException)

    def test_iss_is_checked_before_sub(self):
        with pytest.raises(IdTokenRefreshContinuityError) as exc_info:
            check_refresh_continuity(
                _refreshed(iss="https://other.example", sub="someone-else"),
                _original(),
            )
        assert exc_info.value.claim is RefreshContinuityClaim.ISS

    def test_aud_order_does_not_matter(self):
        check_refresh_continuity(
            _refreshed(aud=["b", _CLIENT_ID]), _original(aud=[_CLIENT_ID, "b"])
        )

    @pytest.mark.parametrize(
        "original",
        [
            _original(iss=_ABSENT),
            _original(iss=""),
            _original(sub=_ABSENT),
            _original(sub=""),
            _original(aud=_ABSENT),
            _original(aud=[]),
            _original(aud=[_CLIENT_ID, 7]),
            _original(iat=_ABSENT),
            _original(iat=True),
            _original(iat="1699999000"),
            _original(iat=math.nan),
            _original(iat=math.inf),
            _original(auth_time="1699999000"),
            _original(auth_time=True),
            _original(auth_time=math.nan),
            _original(auth_time=None),
            _original(iat=_TOO_BIG_FOR_FLOAT),
            _original(auth_time=_TOO_BIG_FOR_FLOAT),
        ],
        ids=[
            "no-iss",
            "empty-iss",
            "no-sub",
            "empty-sub",
            "no-aud",
            "empty-aud",
            "non-string-aud",
            "no-iat",
            "bool-iat",
            "string-iat",
            "nan-iat",
            "inf-iat",
            "string-auth-time",
            "bool-auth-time",
            "nan-auth-time",
            "null-auth-time",
            "too-big-iat",
            "too-big-auth-time",
        ],
    )
    def test_original_claims_must_be_a_validated_id_token(self, original):
        with pytest.raises(ConfigurationException) as exc_info:
            check_refresh_continuity(_refreshed(), original)
        assert exc_info.value.message == (
            "original_claims must be the validated claims of the original ID "
            "Token: non-empty string 'iss' and 'sub', a non-empty string or list "
            "of strings 'aud', a numeric 'iat', and a numeric 'auth_time' if "
            "present"
        )

    @pytest.mark.parametrize("original", ["claims", ["iss"], 7])
    def test_original_claims_must_be_a_mapping(self, original):
        with pytest.raises(ConfigurationException):
            check_refresh_continuity(_refreshed(), original)

    def test_public_exports(self):
        assert (
            top_level_check,
            aio_level_check,
            TopLevelContinuityError,
            TopLevelContinuityClaim,
        ) == (
            check_refresh_continuity,
            check_refresh_continuity,
            IdTokenRefreshContinuityError,
            RefreshContinuityClaim,
        )


class TestValidateIdTokenClaimsWithOriginal:
    def _validate(self, claims: dict, original: dict | None) -> None:
        validate_id_token_claims(
            claims,
            "RS256",
            client_id=_CLIENT_ID,
            nonce=None,
            now=_NOW,
            original_claims=original,
        )

    def test_continuous_token_passes(self):
        self._validate(_refreshed(), _original())

    def test_sub_change_rejected(self):
        with pytest.raises(IdTokenRefreshContinuityError) as exc_info:
            self._validate(_refreshed(sub="user-11"), _original())
        assert _shape(exc_info.value) == _continuity_error(RefreshContinuityClaim.SUB)

    def test_auth_time_reset_cannot_satisfy_max_age(self):
        # A refreshed token whose ``auth_time`` claims a fresh login would pass
        # the max_age freshness check; §12.2 continuity rejects it first.
        refreshed = _refreshed(iat=int(_NOW), auth_time=int(_NOW))
        with pytest.raises(IdTokenRefreshContinuityError) as exc_info:
            validate_id_token_claims(
                refreshed,
                "RS256",
                client_id=_CLIENT_ID,
                nonce=None,
                now=_NOW,
                max_age=60,
                original_claims=_original(),
            )
        assert _shape(exc_info.value) == _continuity_error(
            RefreshContinuityClaim.AUTH_TIME
        )

    def test_new_auth_time_cannot_satisfy_max_age_when_original_has_none(self):
        # The original carried no ``auth_time``; a refreshed one claiming a
        # login after the original was issued is rejected before ``max_age``.
        refreshed = _refreshed(iat=int(_NOW), auth_time=int(_NOW))
        with pytest.raises(IdTokenRefreshContinuityError) as exc_info:
            validate_id_token_claims(
                refreshed,
                "RS256",
                client_id=_CLIENT_ID,
                nonce=None,
                now=_NOW,
                max_age=60,
                original_claims=_original(auth_time=_ABSENT),
            )
        assert _shape(exc_info.value) == _continuity_error(
            RefreshContinuityClaim.AUTH_TIME
        )

    @pytest.mark.parametrize(
        "auth_time",
        [math.nan, math.inf, _TOO_BIG_FOR_FLOAT],
        ids=["nan", "inf", "too-big-for-float"],
    )
    def test_max_age_rejects_an_auth_time_that_is_not_a_numeric_date(self, auth_time):
        # §3.1.3.7 step 12: a NaN would compare False and pass the freshness
        # check; an int no float holds would raise OverflowError.
        with pytest.raises(IdTokenValidationException) as exc_info:
            validate_id_token_claims(
                _refreshed(auth_time=auth_time),
                "RS256",
                client_id=_CLIENT_ID,
                nonce=None,
                now=_NOW,
                max_age=60,
            )
        assert (type(exc_info.value), exc_info.value.message) == (
            IdTokenValidationException,
            "ID token missing required numeric 'auth_time' claim for max_age check",
        )

    def test_without_original_no_continuity_rule_runs(self):
        self._validate(_refreshed(sub="user-11"), None)

    def test_missing_sub_keeps_its_profile_error(self):
        # §2: a missing ``sub`` is the profile error, raised before continuity.
        with pytest.raises(IdTokenValidationException) as exc_info:
            self._validate(_refreshed(sub=None), _original())
        assert not isinstance(exc_info.value, IdTokenRefreshContinuityError)
        assert exc_info.value.validation_kind is TokenValidationErrorKind.SUBJECT

    def test_bad_original_fails_before_any_claim_is_read(self):
        # A missing ``exp`` would otherwise raise IdTokenMissingClaimError.
        with pytest.raises(ConfigurationException):
            self._validate(_refreshed(exp=None), _original(sub=_ABSENT))


def _manual_config(key_dict: dict) -> TokenValidationConfig:
    return TokenValidationConfig(
        perform_disco=False, key=key_dict, audience=_CLIENT_ID, issuer=_ISSUER
    )


def _live(**overrides) -> dict:
    """Wall-clock claims so the full ``exp`` validation passes."""
    now = int(time.time())
    claims = {
        "iss": _ISSUER,
        "sub": "user-1",
        "aud": _CLIENT_ID,
        "iat": now,
        "exp": now + 3600,
    }
    claims.update(overrides)
    return claims


@pytest.fixture
def rsa_keypair():
    return generate_rsa_keypair()


class TestWrappers:
    def test_sync_accepts_continuous_token(self, rsa_keypair):
        key_dict, pem = rsa_keypair
        original = _live(iat=int(time.time()) - 600, nonce="n-1")
        token = sign_jwt(pem, _live())
        claims = validate_id_token(
            token,
            _manual_config(key_dict),
            nonce=RefreshNonce("n-1"),
            original_claims=original,
        )
        assert claims["sub"] == original["sub"]

    def test_sync_rejects_sub_change(self, rsa_keypair):
        key_dict, pem = rsa_keypair
        token = sign_jwt(pem, _live(sub="user-11"))
        with pytest.raises(IdTokenRefreshContinuityError) as exc_info:
            validate_id_token(
                token,
                _manual_config(key_dict),
                nonce=None,
                original_claims=_live(iat=int(time.time()) - 600),
            )
        assert _shape(exc_info.value) == _continuity_error(RefreshContinuityClaim.SUB)

    def test_sync_bad_original_raises_before_io(self):
        # The token is not even a JWT: the configuration error comes first.
        config = TokenValidationConfig(perform_disco=True, audience=_CLIENT_ID)
        with pytest.raises(ConfigurationException):
            validate_id_token(
                "not-a-jwt", config, _ISSUER, nonce=None, original_claims={}
            )

    async def test_async_accepts_continuous_token(self, rsa_keypair):
        key_dict, pem = rsa_keypair
        original = _live(iat=int(time.time()) - 600)
        token = sign_jwt(pem, _live())
        claims = await aio_validate_id_token(
            token, _manual_config(key_dict), nonce=None, original_claims=original
        )
        assert claims["sub"] == original["sub"]

    async def test_async_rejects_sub_change(self, rsa_keypair):
        key_dict, pem = rsa_keypair
        token = sign_jwt(pem, _live(sub="user-11"))
        with pytest.raises(IdTokenRefreshContinuityError) as exc_info:
            await aio_validate_id_token(
                token,
                _manual_config(key_dict),
                nonce=None,
                original_claims=_live(iat=int(time.time()) - 600),
            )
        assert _shape(exc_info.value) == _continuity_error(RefreshContinuityClaim.SUB)

    async def test_async_bad_original_raises_before_io(self):
        config = TokenValidationConfig(perform_disco=True, audience=_CLIENT_ID)
        with pytest.raises(ConfigurationException):
            await aio_validate_id_token(
                "not-a-jwt", config, _ISSUER, nonce=None, original_claims={}
            )
