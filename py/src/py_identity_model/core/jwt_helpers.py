"""
JWT helper functions for py-identity-model.

This module contains JWT-related operations used by both sync and async implementations.
"""

from typing import Any

from jwt import PyJWK, PyJWT
from jwt.exceptions import (
    ExpiredSignatureError,
    ImmatureSignatureError,
    InvalidAlgorithmError,
    InvalidAudienceError,
    InvalidIssuedAtError,
    InvalidIssuerError,
    InvalidKeyError,
    InvalidSignatureError,
    InvalidSubjectError,
    InvalidTokenError,
    MissingRequiredClaimError,
    PyJWKError,
)

from ..exceptions import (
    ConfigurationException,
    InvalidAudienceException,
    InvalidIssuerException,
    KeyAlgorithmMismatchException,
    NumericDateClaim,
    NumericDateClaimError,
    SignatureVerificationException,
    TokenExpiredException,
    TokenValidationErrorKind,
    TokenValidationException,
)
from ..logging_config import logger
from .key_strength import enforce_key_strength
from .models import JsonWebKey
from .parsers import check_compact_jws, extract_jwt_header_fields


# Options that MUST NOT be disabled — these are core security checks.
# Setting them to True is allowed (redundant but safe).
_ENFORCED_VERIFICATION_OPTIONS: frozenset[str] = frozenset(
    {
        "verify_signature",
        "verify_exp",
        "verify_nbf",
        "verify_iat",
    }
)


def _reject_disabled(options: dict, key: str, reason: str) -> None:
    if key in options and not options[key]:
        raise ConfigurationException(
            f"Security option '{key}' cannot be disabled{reason}."
        )


def _sanitize_options(
    options: dict | None,
    audience: str | None,
    issuer: str | list[str] | None,
) -> dict | None:
    """Validate caller-supplied PyJWT decode options.

    Prevents callers from disabling core security checks via the options
    pass-through:

    * ``verify_signature``, ``verify_exp``, ``verify_nbf`` and ``verify_iat``
      can never be ``False``.
    * ``verify_aud`` cannot be ``False`` when an ``audience`` is configured,
      and ``verify_iss`` cannot be ``False`` when an ``issuer`` is configured
      or discovered.
    * ``require`` must be a list, tuple or set of claim-name strings. It can
      only add required claims.

    Args:
        options: Caller-supplied decode options, or None.
        audience: The audience the token is checked against, or None.
        issuer: The issuer(s) the token is checked against (configured or
            from discovery), or None.

    Returns:
        The options dict (unmodified) if all values are safe, or None.

    Raises:
        ConfigurationException: If an option would disable a check.
    """
    if options is None:
        return None

    for key in _ENFORCED_VERIFICATION_OPTIONS:
        _reject_disabled(options, key, "; it is always enforced")
    if audience is not None:
        _reject_disabled(options, "verify_aud", " while an audience is configured")
    if issuer is not None:
        _reject_disabled(options, "verify_iss", " while an issuer is configured")

    if "require" in options:
        required = options["require"]
        if not isinstance(required, (list, tuple, set, frozenset)) or not all(
            isinstance(claim, str) for claim in required
        ):
            raise ConfigurationException(
                "Option 'require' must be a list of claim names."
            )

    return options


def _with_required_claims(
    options: dict | None, required_claims: tuple[str, ...]
) -> dict | None:
    """Return *options* with *required_claims* added to its ``require`` list.

    The caller's dict is never mutated; its own ``require`` entries are kept.
    """
    if not required_claims:
        return options
    merged = dict(options or {})
    caller_required = list(merged.get("require", ()))
    merged["require"] = caller_required + [
        claim for claim in required_claims if claim not in caller_required
    ]
    return merged


def _is_json_number(value: object) -> bool:
    # ``bool`` is a subclass of ``int``, but a JSON boolean is not a number.
    return isinstance(value, (int, float)) and not isinstance(value, bool)


class _NumericDatePyJWT(PyJWT):
    """PyJWT that rejects a non-numeric ``exp``/``nbf``/``iat``.

    PyJWT coerces these with ``int()``, so it accepts ``"1700000000"`` and
    reads ``true`` as ``1``. RFC 7519 §4.1.4-§4.1.6 require a JSON number.
    The check runs on the signature-verified payload, before PyJWT's own
    claim validation.
    """

    def _decode_payload(self, decoded: dict[str, Any]) -> dict[str, Any]:
        payload = super()._decode_payload(decoded)
        for claim in NumericDateClaim:
            if claim.value in payload and not _is_json_number(payload[claim.value]):
                raise NumericDateClaimError(claim)
        return payload


_PYJWT = _NumericDatePyJWT()


BLANK_ISSUER_ENTRY_MESSAGE = (
    "issuer list entries must be non-empty strings; an empty or whitespace "
    "entry names no issuer"
)


def reject_blank_issuer_entries(issuer: object) -> None:
    """Reject an issuer list holding an empty, whitespace or non-string entry.

    Such an entry names no issuer, so a list containing one is a
    misconfiguration, never a value to compare ``iss`` against.

    Raises:
        ConfigurationException: If *issuer* is a list with such an entry.
    """
    if isinstance(issuer, list) and any(
        not isinstance(entry, str) or not entry.strip() for entry in issuer
    ):
        raise ConfigurationException(BLANK_ISSUER_ENTRY_MESSAGE)


def _normalize_verification_key(key: dict | JsonWebKey) -> dict:
    """Normalize a verification key into a PyJWK-safe JWK mapping.

    Accepts both the typed :class:`~py_identity_model.core.models.JsonWebKey`
    returned by ``get_jwks`` / ``jwks_from_dict`` and a plain JWK ``dict``. This
    closes the round-trip gap where the typed key handed *out* of ``get_jwks``
    could not be fed back *in* to ``validate_token`` (``TokenValidationConfig.key``),
    which raised ``AttributeError: 'JsonWebKey' object has no attribute 'get'``
    inside PyJWT.

    Members whose value is ``None`` are dropped. PyJWT's ``Algorithm.from_jwk``
    decides public-vs-private by key *name presence* (``"d" in obj``), not value,
    so a public JWK carrying a null-valued private member — e.g.
    ``{"kty": "RSA", "n": ..., "e": ..., "d": None}``, as produced by a naive
    dataclass-to-dict conversion — would be routed into private-key construction
    and raise ``TypeError: Expected a string value``. Stripping ``None`` members
    (the value-based test :meth:`JsonWebKey.has_private_key` already uses) makes
    the conversion safe regardless of how the caller built the mapping. A genuine
    private key is untouched: its private members hold real values, never ``None``.

    Raises:
        ConfigurationException: If ``key`` is neither a ``JsonWebKey`` nor a dict.
    """
    if isinstance(key, JsonWebKey):
        # as_dict() maps Python field names back to RFC 7517 member names and
        # already omits None-valued members.
        return key.as_dict()
    if isinstance(key, dict):
        return {k: v for k, v in key.items() if v is not None}
    raise ConfigurationException(
        f"Verification key must be a JsonWebKey or a JWK dict, got {type(key).__name__}"
    )


def _get_pyjwk(key_data: dict, algorithm: str | None) -> PyJWK:
    """
    Construct a PyJWK from key data.

    Args:
        key_data: JWK mapping (already normalized via
            :func:`_normalize_verification_key`).
        algorithm: Algorithm to use

    Returns:
        PyJWK instance
    """
    return PyJWK(key_data, algorithm)


def _select_key_algorithm(jwt: str, key_data: dict, algorithms: list[str]) -> str:
    """Pick the one algorithm the verification key is used with.

    RFC 8725 §3.1: the caller specifies a set of algorithms, and each key is
    used with exactly one. The key is bound to the token's header ``alg`` when
    that is in *algorithms*, so every algorithm in the set is usable; a key
    that declares ``alg`` must declare that one (RFC 7517 §4.4), and the key
    type must fit it, which key conversion checks. A header ``alg`` outside
    the set is rejected.

    Raises:
        KeyAlgorithmMismatchException: If the key declares an ``alg`` other
            than the token's.
        InvalidAlgorithmError: If the header ``alg`` is not in *algorithms*.
        MalformedTokenException: If *jwt* is not a well-formed compact JWS.
    """
    _kid, header_alg = extract_jwt_header_fields(jwt)
    key_alg = key_data.get("alg")
    if not isinstance(header_alg, str) or header_alg not in algorithms:
        raise InvalidAlgorithmError("The specified alg value is not allowed")
    if key_alg and key_alg != header_alg:
        raise KeyAlgorithmMismatchException(
            f"Key algorithm '{key_alg}' does not match JWT algorithm '{header_alg}'",
            token_part="header",
            details={
                "kid": key_data.get("kid"),
                "key_alg": key_alg,
                "jwt_alg": header_alg,
            },
        )
    return header_alg


def _decode_jwt(  # noqa: PLR0913  # JWT validation requires these params
    jwt: str,
    key_data: dict,
    algorithms: list[str],
    audience: str | None,
    issuer: str | list[str] | None,
    options: dict | None,
    leeway: float | None = None,
) -> dict:
    """
    Internal JWT decoding.

    Args:
        jwt: The JWT token
        key_data: Key dictionary
        algorithms: Allowed algorithms
        audience: Expected audience
        issuer: Expected issuer (string or list for multi-issuer)
        options: Decode options
        leeway: Clock skew tolerance in seconds

    Returns:
        Decoded claims

    Raises:
        MalformedTokenException: If *jwt* is not a well-formed compact JWS.
        WeakKeyException: If the key is under the strength floor for the
            algorithm it is bound to.
    """
    check_compact_jws(jwt)
    key_algorithm = _select_key_algorithm(jwt, key_data, algorithms)

    # RFC 7518 §3.2/§3.3 / FAPI 2.0 SP §5.4.1: refuse a weak key before it is
    # used to verify anything.
    enforce_key_strength(key_data, key_algorithm)

    pyjwk = _get_pyjwk(key_data, key_algorithm)

    kwargs: dict = {
        "audience": audience,
        "algorithms": algorithms,
        "issuer": issuer,
        "options": options,
        "leeway": leeway if leeway is not None else 0,
    }

    return _PYJWT.decode(jwt, pyjwk, **kwargs)


_REQUIRED_CLAIM_KINDS = {
    "iss": TokenValidationErrorKind.ISSUER,
    "aud": TokenValidationErrorKind.AUDIENCE,
    "sub": TokenValidationErrorKind.SUBJECT,
    "exp": TokenValidationErrorKind.EXPIRATION,
    "iat": TokenValidationErrorKind.ISSUED_AT,
}


def _invalid_token_kind(e: InvalidTokenError) -> TokenValidationErrorKind:
    kind = TokenValidationErrorKind.UNCLASSIFIED
    if isinstance(e, MissingRequiredClaimError):
        kind = _REQUIRED_CLAIM_KINDS.get(e.claim, kind)
    elif isinstance(e, InvalidIssuedAtError):
        kind = TokenValidationErrorKind.ISSUED_AT
    elif isinstance(e, ImmatureSignatureError):
        # A future iat/nbf: the token is not yet valid, still the iat family.
        kind = TokenValidationErrorKind.ISSUED_AT
    elif isinstance(e, InvalidSubjectError):
        kind = TokenValidationErrorKind.SUBJECT
    elif isinstance(e, InvalidAlgorithmError):
        kind = TokenValidationErrorKind.ALGORITHM
    return kind


def decode_and_validate_jwt(  # noqa: PLR0913  # RFC 7519 §7.2 validation requires these params
    jwt: str,
    key: dict | JsonWebKey,
    algorithms: list[str],
    audience: str | None,
    issuer: str | list[str] | None,
    options: dict | None,
    leeway: float | None = None,
    subject: str | None = None,
    required_claims: tuple[str, ...] = (),
) -> dict:
    """
    Decode and validate JWT with proper exception handling.

    Args:
        jwt: The JWT token to decode
        key: The public key to use for verification — a :class:`JsonWebKey`
            (as returned by ``get_jwks``) or a plain JWK dict. ``None``-valued
            members are ignored, so a public key is never misread as private.
        algorithms: List of allowed algorithms
        audience: Expected audience
        issuer: Expected issuer (single string or list for multi-tenant)
        options: Additional validation options
        leeway: Clock skew tolerance in seconds for exp/nbf claims
        subject: Expected ``sub`` claim.  Validated after decoding.
        required_claims: Claims the token must carry whatever ``options``
            say, added to any caller ``require`` list (e.g. ``exp`` and ``iat``
            for an RFC 9068 access token).

    Returns:
        Decoded token claims

    Raises:
        MalformedTokenException: If the token is not a well-formed compact JWS
        TokenExpiredException: If token has expired
        InvalidAudienceException: If audience is invalid
        InvalidIssuerException: If issuer is invalid
        SignatureVerificationException: If signature is invalid
        WeakKeyException: If ``key`` is an RSA key under 2048 bits, an EC
            key under 224 bits, or an ``oct`` key shorter than the HS* hash
        TokenValidationException: For other token validation errors
    """
    try:
        # Guard against empty algorithms on direct API calls
        if not algorithms:
            raise ConfigurationException("algorithms must not be empty")

        # Guard against empty issuer list on direct API calls
        if isinstance(issuer, list) and len(issuer) == 0:
            raise ConfigurationException(
                "issuer must not be an empty list; omit or set to None to skip issuer validation"
            )
        reject_blank_issuer_entries(issuer)

        # Sanitize options — block attempts to disable core security checks
        sanitized_options = _with_required_claims(
            _sanitize_options(options, audience, issuer), required_claims
        )

        # Accept a typed JsonWebKey or a plain JWK dict, and drop None-valued
        # members so a public key is never misread as private (see
        # _normalize_verification_key).
        normalized_key = _normalize_verification_key(key)

        decoded = _decode_jwt(
            jwt,
            normalized_key,
            algorithms,
            audience,
            issuer,
            sanitized_options,
            leeway=leeway,
        )

        # Validate subject claim (PyJWT doesn't do this natively)
        if subject is not None and decoded.get("sub") != subject:
            raise TokenValidationException(
                "Invalid subject: token sub does not match expected value",
                validation_kind=TokenValidationErrorKind.SUBJECT,
                token_part="payload",
            )

        return decoded
    except TokenValidationException:
        raise
    except ExpiredSignatureError as e:
        logger.error(f"Token has expired: {e!s}")
        raise TokenExpiredException(
            "Token has expired",
            details={"error": str(e)},
        ) from e
    except InvalidAudienceError as e:
        logger.error(f"Invalid audience: {e!s}")
        raise InvalidAudienceException(
            "Invalid audience",
            details={"error": str(e)},
        ) from e
    except InvalidIssuerError as e:
        logger.error(f"Invalid issuer: {e!s}")
        raise InvalidIssuerException("Invalid issuer", details={"error": str(e)}) from e
    except InvalidSignatureError as e:
        logger.error(f"Invalid signature: {e!s}")
        raise SignatureVerificationException(
            "Invalid signature",
            details={"error": str(e)},
        ) from e
    except (InvalidKeyError, PyJWKError) as e:
        # The key is malformed or does not fit the token's alg (e.g. an RSA
        # key, ES256 header).
        logger.error(f"Key cannot verify the token: {e!s}")
        raise TokenValidationException(
            "Key cannot verify the token",
            validation_kind=TokenValidationErrorKind.KEY_SELECTION,
            token_part="header",
            details={"error": str(e)},
        ) from e
    except InvalidTokenError as e:
        logger.error(f"Invalid token: {e!s}")
        raise TokenValidationException(
            f"Invalid token: {e!s}",
            validation_kind=_invalid_token_kind(e),
            details={"error": str(e)},
        ) from e


__all__ = [
    "decode_and_validate_jwt",
]
