"""
Asynchronous HTTP client with connection pooling and retry logic.

This module provides a default async HTTP client with connection pooling and
automatic retry logic for transient failures like rate limiting. The default
client is held per running event loop: httpx pooled connections belong to the
loop that opened them, so one pool shared across loops fails on reuse.

Environment Variables:
    HTTP_RETRY_MAX_ATTEMPTS: Maximum number of retry attempts (default: 3)
    HTTP_RETRY_BASE_DELAY: Base delay in seconds for exponential backoff (default: 1.0)
    HTTP_TIMEOUT: Request timeout in seconds (default: 30.0)
"""

from __future__ import annotations

import asyncio
from functools import wraps
import threading
from typing import TYPE_CHECKING, TypedDict
from weakref import WeakKeyDictionary

import httpx

from ..core.http_utils import (
    calculate_delay,
    check_no_redirect,
    get_retry_config,
    get_timeout,
    resolve_retry_delay,
    should_retry_response,
)
from ..core.mtls import build_mtls_ssl_context
from ..logging_config import logger
from ..ssl_config import get_ssl_verify


if TYPE_CHECKING:
    from ..core.models import MtlsClientAuth
    from .managed_client import AsyncHTTPClient


# Thread lock for async client creation (protects multi-threaded initialization)
_async_client_creation_lock = threading.Lock()


class _AsyncClientState(TypedDict):
    """Module-level mutable state container (avoids `global` statements).

    ``client`` is the default client handed out when no event loop is
    running. Inside a running loop the client comes from
    ``_clients_by_loop`` instead.
    """

    client: httpx.AsyncClient | None


_state: _AsyncClientState = {
    "client": None,
}

# The default client, one per running event loop (#1285). httpx pooled
# connections belong to the loop that opened them: a keep-alive connection
# opened on loop A and reused on loop B fails with "bound to a different event
# loop" (or "Event loop is closed" once A is gone). Keying on the loop, as
# ``aio/token_validation.py`` does for its cache locks (#399), gives each loop
# its own pool. Entries are dropped when their loop is garbage-collected, and
# entries for loops that have been closed are pruned on the next creation,
# because a client that pooled a connection references its loop through the
# socket transport and would otherwise keep its own key alive.
_clients_by_loop: WeakKeyDictionary[asyncio.AbstractEventLoop, httpx.AsyncClient] = (
    WeakKeyDictionary()
)


def _new_default_client() -> httpx.AsyncClient:
    return httpx.AsyncClient(
        verify=get_ssl_verify(),
        timeout=get_timeout(),
        follow_redirects=False,
    )


def _prune_closed_loops() -> None:
    """Forget clients whose loop is closed. Caller holds the creation lock.

    Their connections cannot be closed from here (``aclose`` needs the dead
    loop), so the client is dropped and its sockets go with garbage collection.
    """
    for loop in [loop for loop in _clients_by_loop if loop.is_closed()]:
        _clients_by_loop.pop(loop, None)


def _log_retry(message: str, delay: float, attempt: int, retries: int) -> None:
    """Log a retry attempt warning."""
    logger.warning(f"{message}, retrying in {delay}s (attempt {attempt + 1}/{retries})")


def _get_retry_params(
    max_retries: int | None, base_delay: float | None
) -> tuple[int, float]:
    """
    Get retry parameters from arguments or environment.

    Args:
        max_retries: Explicit max retries or None
        base_delay: Explicit base delay or None

    Returns:
        tuple[int, float]: (retries, delay_base)
    """
    env_max_retries, env_base_delay = get_retry_config()
    retries = max_retries if max_retries is not None else env_max_retries
    delay_base = base_delay if base_delay is not None else env_base_delay
    return retries, delay_base


def retry_with_backoff_async(
    max_retries: int | None = None, base_delay: float | None = None
):
    """
    Decorator to retry async HTTP requests on rate limiting with exponential backoff.

    Args:
        max_retries: Maximum number of retry attempts (default: from HTTP_RETRY_MAX_ATTEMPTS env or 3)
        base_delay: Base delay in seconds for exponential backoff (default: from HTTP_RETRY_BASE_DELAY env or 1.0)

    Returns:
        Decorated async function that retries on 429 and 5xx errors

    Environment Variables:
        HTTP_RETRY_MAX_ATTEMPTS: Default max retries if not specified
        HTTP_RETRY_BASE_DELAY: Default base delay if not specified
    """

    def decorator(func):
        @wraps(func)
        async def wrapper(*args, **kwargs):
            retries, delay_base = _get_retry_params(max_retries, base_delay)
            last_exception: httpx.RequestError | None = None

            for attempt in range(retries + 1):
                try:
                    response = await func(*args, **kwargs)

                    # Check if response needs retry (429 or 5xx with retries remaining)
                    if should_retry_response(response, attempt, retries):
                        delay = resolve_retry_delay(response, delay_base, attempt)
                        _log_retry(
                            f"HTTP {response.status_code}",
                            delay,
                            attempt,
                            retries,
                        )
                        await asyncio.sleep(delay)
                        continue

                    check_no_redirect(response)
                    return response

                except httpx.RequestError as e:
                    last_exception = e
                    if attempt < retries:
                        delay = calculate_delay(delay_base, attempt)
                        _log_retry(f"Request error: {e}", delay, attempt, retries)
                        await asyncio.sleep(delay)
                        continue
                    raise

            # Exhausted all retries - return last response or raise last exception
            if last_exception:
                raise last_exception
            raise RuntimeError("No response received after retries")

        return wrapper

    return decorator


def get_async_http_client() -> httpx.AsyncClient:
    """
    Get the default async HTTP client for the running event loop.

    Returns an httpx.AsyncClient that reuses connections, improving
    performance for multiple HTTP requests. Use @retry_with_backoff_async
    decorator on HTTP calls for automatic retry logic.

    Inside a running event loop, each loop gets its own client: httpx pooled
    connections belong to the loop that opened them, so a client must not be
    shared across loops (#1285). Repeated calls on the same loop return the
    same client. Called with no running loop, it returns one process-wide
    client, as before.

    Returns:
        httpx.AsyncClient: Configured async HTTP client with connection pooling

    Environment Variables:
        HTTP_TIMEOUT: Request timeout in seconds (default: 30.0)

    Note:
        The client uses default limits:
        - max_connections: 100
        - max_keepalive_connections: 20
        - keepalive_expiry: 5.0 seconds

        Thread-safe: Uses a lock to prevent race conditions when creating
        the async client from multiple threads simultaneously.
    """
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        loop = None

    if loop is None:
        # No running loop: one process-wide client, as before #1285.
        if _state["client"] is not None:
            return _state["client"]
        with _async_client_creation_lock:
            if _state["client"] is None:
                _state["client"] = _new_default_client()
            return _state["client"]

    # Fast path: this loop already has an open client
    client = _clients_by_loop.get(loop)
    if client is not None and not client.is_closed:
        return client

    # Slow path: need to create client with lock
    with _async_client_creation_lock:
        # Double-check: another thread might have created it while we waited
        client = _clients_by_loop.get(loop)
        if client is not None and not client.is_closed:
            return client
        _prune_closed_loops()
        client = _new_default_client()
        _clients_by_loop[loop] = client
        return client


def build_mtls_client(mtls: MtlsClientAuth) -> httpx.AsyncClient:
    """Build a short-lived async HTTP client presenting a client certificate.

    Used for RFC 8705 mutual-TLS client authentication: the certificate is
    presented at the TLS layer, so a dedicated client is required (httpx has
    no per-request ``cert=``). The caller **owns** the returned client and
    must ``aclose()`` it once the request completes.

    Args:
        mtls: The mTLS client-authentication configuration.

    Returns:
        A new ``httpx.AsyncClient`` configured with the client certificate.
    """
    return httpx.AsyncClient(
        verify=build_mtls_ssl_context(mtls),
        timeout=get_timeout(),
        follow_redirects=False,
    )


def resolve_async_http_client(
    mtls: MtlsClientAuth | None,
    http_client: AsyncHTTPClient | None,
) -> tuple[httpx.AsyncClient, httpx.AsyncClient | None]:
    """Resolve the async HTTP client to use for a client-authenticating request.

    At most one of *mtls* / *http_client* may be supplied. When *mtls* is
    configured, a short-lived cert-configured client is built (RFC 8705); a
    managed *http_client* is used as-is; otherwise the default client for the
    running event loop is used.

    A managed *http_client* cannot be guaranteed to present the requested
    client certificate at the TLS layer, and the ``prepare_*`` body branch has
    already dropped ``client_secret``/Basic auth for the mTLS case — so
    supplying both would silently emit an unauthenticated request. Reject that
    combination explicitly rather than downgrading.

    Args:
        mtls: The request's mTLS configuration, or ``None``.
        http_client: An optional managed ``AsyncHTTPClient`` wrapper.

    Returns:
        ``(client, owned)`` — *client* is the client to use; *owned* is the
        same object when the caller must ``aclose()`` it afterwards (mTLS),
        else ``None`` for shared/managed clients that must not be closed here.

    Raises:
        ValueError: If both *mtls* and *http_client* are supplied.
    """
    if mtls is not None and http_client is not None:
        raise ValueError(
            "Cannot combine a managed http_client with mtls: a managed client "
            "cannot be guaranteed to present the mTLS client certificate. Pass "
            "one or the other."
        )
    if http_client is not None:
        return http_client.client, None
    if mtls is not None:
        client = build_mtls_client(mtls)
        return client, client
    return get_async_http_client(), None


async def close_async_http_client() -> None:
    """
    Close the running loop's default async HTTP client and forget it.

    This should be called when shutting down the application (on each event
    loop that used the default client) to properly clean up resources. Not
    calling this will leave connections open, but they will be cleaned up when
    the process exits. The next ``get_async_http_client()`` on the loop
    creates a fresh client.

    Safe to call from any event loop and from several at once: each call
    closes the client belonging to its own loop, and leaves other loops'
    clients open. It also closes the process-wide client that
    ``get_async_http_client()`` returns when called outside a running loop,
    if one was created; if that client was used on a different loop, closing
    it can raise that loop's error. A client is detached under a thread lock
    before it is closed, so concurrent calls close it exactly once and no
    asyncio lock is bound to a single loop.

    Each client is closed independently: if one ``aclose()`` fails, the other
    is still closed, and the first error is raised afterwards.
    """
    loop = asyncio.get_running_loop()
    with _async_client_creation_lock:
        clients = [
            client
            for client in (_clients_by_loop.pop(loop, None), _state["client"])
            if client is not None
        ]
        _state["client"] = None
    results = await asyncio.gather(
        *(client.aclose() for client in clients), return_exceptions=True
    )
    for result in results:
        if isinstance(result, BaseException):
            raise result


def _reset_async_http_client() -> None:
    """
    Reset the async HTTP client cache (for testing purposes only).

    This function is intended for use in tests to clear the cached async
    HTTP client instance. It should not be called in production code.

    IMPORTANT: This does NOT close the underlying connections. Callers
    must await close_async_http_client() first to properly release
    sockets and prevent ResourceWarning during garbage collection.
    """
    with _async_client_creation_lock:
        _state["client"] = None
        _clients_by_loop.clear()


__all__ = [
    "build_mtls_client",
    "close_async_http_client",
    "get_async_http_client",
    "resolve_async_http_client",
    "retry_with_backoff_async",
]
