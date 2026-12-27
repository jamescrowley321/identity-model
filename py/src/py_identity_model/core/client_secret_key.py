"""The client secret as the key of a MAC-signed ID Token.

OIDC Core 1.0 §3.1.3.7 step 8 and §10.1: when the client registered a MAC-based
``id_token_signed_response_alg`` (HS256, HS384 or HS512; Dynamic Client
Registration §2), the ID Token is verified with the octets of the UTF-8
representation of its ``client_secret``. RFC 7518 §3.2 requires that key to be
at least as long as the hash output.

The path is opt in and bound to the registered algorithm. HS* never joins
:data:`~.jwt_signing.DEFAULT_ALLOWED_ALGORITHMS`, only the registered algorithm
is accepted, and the OP's JWK Set is never consulted, so a public key is never
used as an HMAC secret (RFC 8725 §2.1, §3.1).
"""

from __future__ import annotations

import dataclasses
from typing import TYPE_CHECKING

from jwt.utils import base64url_encode

from ..exceptions import (
    InvalidArgumentError,
    InvalidArgumentKind,
    WeakClientSecretError,
)
from .key_strength import MIN_HMAC_KEY_BITS


if TYPE_CHECKING:
    from .models import TokenValidationConfig


@dataclasses.dataclass(frozen=True)
class ClientSecretKey:
    """The ``client_secret`` an RP verifies its MAC-signed ID Tokens with.

    Pass it as ``client_secret_key=`` to ``validate_id_token`` when the client
    registered ``id_token_signed_response_alg`` as HS256, HS384 or HS512. The
    secret is left out of ``repr``.

    Attributes:
        client_secret: The client secret. Its UTF-8 octets are the HMAC key
            (OIDC Core §3.1.3.7 step 8).
        algorithm: The registered ``id_token_signed_response_alg``: ``HS256``,
            ``HS384`` or ``HS512``. It is the only algorithm accepted.

    Raises:
        InvalidArgumentError: If ``algorithm`` is not HS256/384/512, or
            ``client_secret`` is not a non-empty string with a UTF-8 form.
        WeakClientSecretError: If the secret is shorter than the algorithm's
            hash output (RFC 7518 §3.2).
    """

    client_secret: str = dataclasses.field(repr=False)
    algorithm: str

    def __post_init__(self) -> None:
        min_bits = (
            MIN_HMAC_KEY_BITS.get(self.algorithm)
            if isinstance(self.algorithm, str)
            else None
        )
        if min_bits is None:
            raise InvalidArgumentError(
                "algorithm",
                InvalidArgumentKind.INVALID_VALUE,
                f"algorithm must be one of {sorted(MIN_HMAC_KEY_BITS)}, "
                f"got {self.algorithm!r}",
            )
        if not isinstance(self.client_secret, str):
            raise InvalidArgumentError(
                "client_secret",
                InvalidArgumentKind.INVALID_TYPE,
                "client_secret must be a string",
            )
        if not self.client_secret:
            raise InvalidArgumentError(
                "client_secret",
                InvalidArgumentKind.MISSING,
                "client_secret must not be empty",
            )
        # Tested, not caught: a UnicodeEncodeError carries the secret, and
        # raising while handling one would chain it to our error.
        if any("\ud800" <= char <= "\udfff" for char in self.client_secret):
            raise InvalidArgumentError(
                "client_secret",
                InvalidArgumentKind.INVALID_VALUE,
                "client_secret must be encodable as UTF-8",
            )
        bits = len(self.client_secret.encode("utf-8")) * 8
        if bits < min_bits:
            raise WeakClientSecretError(self.algorithm, bits, min_bits)

    def jwk(self) -> dict[str, str]:
        """The secret as an ``oct`` JWK (RFC 7518 §6.4) for its algorithm."""
        return {
            "kty": "oct",
            "k": base64url_encode(self.client_secret.encode("utf-8")).decode("ascii"),
            "alg": self.algorithm,
        }


def require_client_secret_key_fits(
    token_validation_config: TokenValidationConfig,
    client_secret_key: ClientSecretKey,
) -> None:
    """Refuse a config that contradicts *client_secret_key*, before any I/O.

    Raises:
        InvalidArgumentError: ``INVALID_TYPE`` if *client_secret_key* is not a
            :class:`ClientSecretKey`; ``CONFLICT`` if the config already
            carries a ``key``, or lists ``algorithms`` without the registered
            one.
    """
    if not isinstance(client_secret_key, ClientSecretKey):
        # Most likely the raw secret, so the message never shows the value.
        raise InvalidArgumentError(
            "client_secret_key",
            InvalidArgumentKind.INVALID_TYPE,
            "client_secret_key must be a ClientSecretKey",
        )
    if token_validation_config.key:
        raise InvalidArgumentError(
            "client_secret_key",
            InvalidArgumentKind.CONFLICT,
            "client_secret_key cannot be combined with TokenValidationConfig.key",
        )
    algorithms = token_validation_config.algorithms
    if algorithms is not None and client_secret_key.algorithm not in algorithms:
        raise InvalidArgumentError(
            "client_secret_key",
            InvalidArgumentKind.CONFLICT,
            f"client_secret_key.algorithm {client_secret_key.algorithm} is not "
            f"in TokenValidationConfig.algorithms {list(algorithms)}",
        )


def client_secret_validation_config(
    token_validation_config: TokenValidationConfig,
    client_secret_key: ClientSecretKey,
    issuer: str | list[str] | None,
) -> TokenValidationConfig:
    """The manual-mode config that verifies an ID Token with *client_secret_key*.

    The key is the secret's ``oct`` JWK and the algorithm list is the
    registered algorithm alone. *issuer* is the issuer ``iss`` must equal: the
    discovery document's in discovery mode, else the configured one.
    In discovery mode ``token_issuers`` is dropped: an ID Token's ``iss`` is
    the OP's issuer (§3.1.3.7 step 2). Without discovery it is kept, so
    ``validate_token_config`` refuses it as it does for any manual config.

    Raises:
        InvalidArgumentError: As :func:`require_client_secret_key_fits`.
    """
    require_client_secret_key_fits(token_validation_config, client_secret_key)
    return dataclasses.replace(
        token_validation_config,
        perform_disco=False,
        key=client_secret_key.jwk(),
        algorithms=[client_secret_key.algorithm],
        issuer=issuer,
        token_issuers=(
            None
            if token_validation_config.perform_disco
            else token_validation_config.token_issuers
        ),
    )


__all__ = [
    "ClientSecretKey",
    "client_secret_validation_config",
    "require_client_secret_key_fits",
]
