"""
Shared business logic for UserInfo endpoint operations.

This module contains the common processing logic used by both sync and async
UserInfo implementations, reducing code duplication.
"""

import httpx

from ..logging_config import logger
from ..logging_utils import redact_url
from .dpop import create_dpop_proof
from .error_handlers import handle_userinfo_error
from .models import (
    UserInfoErrorKind,
    UserInfoRequest,
    UserInfoResponse,
    UserInfoTokenPlacement,
)
from .response_processors import parse_userinfo_response


def log_userinfo_request(request: UserInfoRequest) -> None:
    """Log UserInfo request."""
    logger.info(
        f"Requesting UserInfo from {redact_url(request.address)}",
    )


def log_userinfo_status(status_code: int) -> None:
    """Log UserInfo response status code."""
    logger.debug(f"UserInfo request status code: {status_code}")


def prepare_userinfo_headers(
    request: UserInfoRequest, dpop_nonce: str | None = None
) -> dict:
    """
    Prepare the Authorization (and optional DPoP) headers for a UserInfo request.

    A plain access token is sent as ``Authorization: Bearer <token>``. When the
    request carries a ``dpop_key`` the token is sender-constrained (RFC 9449):
    it is presented as ``Authorization: DPoP <token>`` alongside a DPoP proof
    for this resource request. The resource-request proof MUST carry the ``ath``
    access-token hash (unlike the token-endpoint proof, which does not).

    With ``UserInfoTokenPlacement.FORM_BODY`` there is no such header: the token
    is in :func:`prepare_userinfo_form`, and a client MUST NOT send it more than
    one way per request (RFC 6750 §2).

    Args:
        request: The UserInfo request (address, token, and optional dpop_key).
        dpop_nonce: Server-provided DPoP nonce to embed in the proof when a
            prior ``use_dpop_nonce`` challenge was returned (RFC 9449 §8).
            Defaults to the nonce the key remembers for this server
            (:meth:`DPoPKey.nonce_for`, RFC 9449 §8.2).

    Returns:
        Headers dict — ``Authorization: Bearer <token>``, or (when DPoP-bound)
        ``Authorization: DPoP <token>`` plus a ``DPoP`` proof header. Empty
        when the token goes in the form body.
    """
    if request.token_placement is UserInfoTokenPlacement.FORM_BODY:
        return {}

    if request.dpop_key is None:
        return {"Authorization": f"Bearer {request.token}"}

    proof = create_dpop_proof(
        request.dpop_key,
        "GET",
        request.address,
        access_token=request.token,
        nonce=dpop_nonce
        or request.dpop_key.nonce_for(request.address, resource_server=True),
    )
    return {"Authorization": f"DPoP {request.token}", "DPoP": proof}


def prepare_userinfo_form(request: UserInfoRequest) -> dict[str, str] | None:
    """
    Prepare the form body of a UserInfo request (RFC 6750 §2.2).

    Args:
        request: The UserInfo request (token and token_placement).

    Returns:
        ``{"access_token": <token>}`` to send in a form-encoded ``POST``, or
        ``None`` when the token goes in the header and the request is a ``GET``.
    """
    if request.token_placement is UserInfoTokenPlacement.FORM_BODY:
        return {"access_token": request.token}
    return None


def process_userinfo_response(response: httpx.Response) -> UserInfoResponse:
    """
    Process UserInfo response.

    Args:
        response: HTTP response from UserInfo endpoint

    Returns:
        UserInfoResponse with parsed claims, raw JWT, or error
    """
    log_userinfo_status(response.status_code)

    try:
        return parse_userinfo_response(response)
    except Exception as e:
        return handle_userinfo_error(e)


def validate_userinfo_sub(
    response: UserInfoResponse,
    expected_sub: str,
) -> UserInfoResponse:
    """Validate that the UserInfo ``sub`` matches the ID token ``sub``.

    Per OIDC Core 1.0 Section 5.3.2, the ``sub`` claim in the UserInfo
    response MUST exactly match the ``sub`` in the ID token; if they do not
    match, the UserInfo response values MUST NOT be used.

    Args:
        response: A parsed UserInfo response.
        expected_sub: The ``sub`` from the caller's ID token.

    Returns:
        The original response when it is a failure already or its ``sub``
        matches, otherwise an error ``UserInfoResponse``: a different ``sub``
        fails with :attr:`UserInfoErrorKind.SUB_MISMATCH`.  A signed or
        encrypted (``application/jwt``) response fails with
        :attr:`UserInfoErrorKind.UNVERIFIABLE_SUB`, with the JWT on
        ``unverified_jwt``: this client has no keys to verify it, and
        comparing the ``sub`` of an unverified JWT would give false assurance.
    """
    if not response.is_successful:
        return response

    if response.raw is not None:
        return UserInfoResponse(
            is_successful=False,
            error=(
                "UserInfo sub cannot be verified: the response is a signed or "
                "encrypted JWT (application/jwt)"
            ),
            error_kind=UserInfoErrorKind.UNVERIFIABLE_SUB,
            unverified_jwt=response.raw,
        )

    claims = object.__getattribute__(response, "claims")
    if claims is None:
        return UserInfoResponse(
            is_successful=False,
            error="UserInfo response contains no claims to validate sub against",
            error_kind=UserInfoErrorKind.MISSING_SUB,
        )

    actual_sub = claims.get("sub")
    if actual_sub is None:
        return UserInfoResponse(
            is_successful=False,
            error="UserInfo response is missing required 'sub' claim",
            error_kind=UserInfoErrorKind.MISSING_SUB,
        )

    if actual_sub != expected_sub:
        return UserInfoResponse(
            is_successful=False,
            error=(
                f"UserInfo sub mismatch: expected '{expected_sub}', got '{actual_sub}'"
            ),
            error_kind=UserInfoErrorKind.SUB_MISMATCH,
        )

    return response


__all__ = [
    "log_userinfo_request",
    "log_userinfo_status",
    "prepare_userinfo_form",
    "prepare_userinfo_headers",
    "process_userinfo_response",
    "validate_userinfo_sub",
]
