"""Asynchronous Back-Channel Logout token validation.

Async counterpart of :mod:`py_identity_model.sync.logout`. Awaits the standard
async JWT validation (``validate_token`` without its access-token
sender-constraint check) then applies the same pure Logout-Token claim rules
from ``core.logout_logic`` — sync/async parity is guaranteed by sharing that
single pure validation function (OpenID Connect Back-Channel Logout 1.0 §2.4).
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from ..core.id_token_logic import require_issuer_without_discovery
from ..core.logout_logic import (
    require_logout_client_id,
    validate_logout_token_claims,
)
from ..core.token_validation_logic import reject_non_logout_token_type
from .token_validation import _validate_jwt_without_binding


if TYPE_CHECKING:
    from collections.abc import Iterable

    from ..core.models import TokenValidationConfig
    from .managed_client import AsyncHTTPClient
    from .validation_cache import AsyncValidationCache


async def validate_logout_token(
    logout_token: str,
    token_validation_config: TokenValidationConfig,
    issuer: str | None = None,
    http_client: AsyncHTTPClient | None = None,
    *,
    trusted_audiences: Iterable[str] | None = None,
    cache: AsyncValidationCache | None = None,
) -> dict:
    """Validate a Back-Channel Logout Token (async) (Back-Channel Logout 1.0 §2.4).

    Runs the standard async JWT validation of ``validate_token`` (signature,
    ``iss``, ``aud``, and ``iat``/``exp`` when present), then enforces the
    Logout-Token-specific rules: required ``events`` member, ``sub``/``sid``
    presence, the ``nonce`` prohibition, and no audience the client does not
    trust (§2.6 step 4, applying OIDC Core §3.1.3.7 step 3).

    The access-token sender-constraint check (RFC 9449 §7, RFC 8705 §3) is not
    run: a Logout Token (Back-Channel Logout §2.6) arrives with no
    presentation, so a ``cnf`` claim in it is not checked.

    Args:
        logout_token: The compact-serialized Logout Token JWT received at the
            RP's ``backchannel_logout_uri``.
        token_validation_config: Validation configuration. ``audience`` should
            be the RP's ``client_id``. Without discovery, ``issuer`` is the
            OP issuer.
        issuer: The OP's issuer identifier (required when ``perform_disco``
            is True), not its discovery document URL. The discovery document's
            ``issuer`` and the token's ``iss`` must both equal it exactly
            (OpenID Connect Discovery 1.0 §4.3).
        http_client: Optional managed async HTTP client (see ``validate_token``).
        trusted_audiences: Additional audiences the client trusts besides
            ``token_validation_config.audience``. Every ``aud`` value MUST be
            the audience or one of these; omitted or empty means the audience
            is the only trusted one.
        cache: Optional :class:`AsyncValidationCache` for the discovery document,
            JWKS and kid-miss cooldown (see ``validate_token``).

    Returns:
        dict: The decoded and validated Logout Token claims.

    Raises:
        TokenValidationException: If standard JWT validation fails (bad
            signature, wrong issuer/audience, expired token).
        LogoutTokenValidationException: If a Logout-Token-specific rule fails,
            or ``typ`` names another JWT kind (RFC 8725 §3.12).
        ConfigurationException: If the configuration is invalid, including
            no ``audience`` (``client_id``), or ``perform_disco=False`` with
            no ``issuer`` (§3.1.3.7 step 2).
    """
    require_logout_client_id(token_validation_config)
    require_issuer_without_discovery(token_validation_config)
    if token_validation_config.check_token_kind:
        reject_non_logout_token_type(logout_token)
    claims, pending = await _validate_jwt_without_binding(
        logout_token,
        token_validation_config,
        issuer=issuer,
        http_client=http_client,
        cache=cache,
    )
    validate_logout_token_claims(
        claims,
        client_id=token_validation_config.audience,
        trusted_audiences=trusted_audiences,
    )
    # RFC 8725 §3.1: bind the key only once every check has passed.
    pending.commit()
    return claims


__all__ = ["validate_logout_token"]
