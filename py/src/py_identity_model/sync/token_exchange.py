"""
Token Exchange (synchronous implementation, RFC 8693).
"""

from ..core.models import TokenExchangeRequest, TokenExchangeResponse
from ..core.token_exchange_logic import (
    handle_token_exchange_error,
    log_token_exchange_request,
    prepare_token_exchange_request_data,
    process_token_exchange_response,
)
from .http_client import resolve_http_client, retry_with_backoff
from .managed_client import HTTPClient


@retry_with_backoff()
def _exchange_token(client, url, data, headers, auth=None):
    """Make token exchange request with retry logic."""
    kwargs: dict = {"data": data, "headers": headers}
    if auth is not None:
        kwargs["auth"] = auth
    return client.post(url, **kwargs)


def exchange_token(
    request: TokenExchangeRequest,
    http_client: HTTPClient | None = None,
) -> TokenExchangeResponse:
    """Exchange a token using OAuth 2.0 Token Exchange (RFC 8693).

    Supports both delegation (with ``actor_token``) and impersonation
    (without ``actor_token``) scenarios.

    Args:
        request: Token exchange request with subject token and parameters.
        http_client: Optional managed HTTP client.

    Returns:
        TokenExchangeResponse with exchanged ``token`` and
        ``issued_token_type``. A success response missing ``access_token``,
        ``token_type`` or ``issued_token_type`` (RFC 8693 §2.2.1) fails with
        ``error_kind`` ``TokenErrorKind.INVALID_TOKEN_RESPONSE``.
    """
    log_token_exchange_request(request)

    response = None
    owned_client = None
    try:
        params, headers, auth = prepare_token_exchange_request_data(request)
        client, owned_client = resolve_http_client(request.mtls, http_client)
        response = _exchange_token(client, request.address, params, headers, auth)
        return process_token_exchange_response(response)
    except Exception as e:
        return handle_token_exchange_error(e)
    finally:
        if response is not None:
            response.close()
        if owned_client is not None:
            owned_client.close()


__all__ = [
    "TokenExchangeRequest",
    "TokenExchangeResponse",
    "exchange_token",
]
