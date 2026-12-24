"""
Asynchronous HTTP client with connection pooling and retry logic.

This module provides the library default async client and automatic retry
logic for transient failures like rate limiting. Timeouts, TLS and retry
settings come from the client's :class:`~py_identity_model.core.config.HTTPConfig`;
the library reads no environment variables.

The library default client (:func:`get_default_async_http_client`) is one
process-wide :class:`AsyncHTTPClient` built from ``HTTPConfig()`` and used by
every entry point called without ``http_client=``. It holds one connection
pool per running event loop, because httpx pooled connections belong to the
loop that opened them (#1285). A forked child gets a new default client rather
than the parent's connections.
"""

from __future__ import annotations

import asyncio
from functools import wraps
import threading
from typing import TYPE_CHECKING, Concatenate, ParamSpec
from weakref import WeakKeyDictionary

import httpx

from ..core.config import HTTPConfig
from ..core.http_utils import (
    calculate_delay,
    check_no_redirect,
    resolve_retry_delay,
    should_retry_response,
)
from ..core.mtls import build_mtls_ssl_context
from ..core.process_local import ProcessLocal
from ..core.trust_scope import owned_trust_scope
from ..logging_config import logger
from .managed_client import AsyncHTTPClient, build_async_httpx_client


if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable

    from ..core.models import MtlsClientAuth


_P = ParamSpec("_P")


class _DefaultAsyncHTTPClient(AsyncHTTPClient):
    """The library default async client.

    Holds one underlying ``httpx.AsyncClient`` per running event loop
    (#1285). httpx pooled connections belong to the loop that opened them: a
    keep-alive connection opened on loop A and reused on loop B fails with
    "bound to a different event loop" (or "Event loop is closed" once A is
    gone). The clients are keyed on the loop in a ``WeakKeyDictionary``, as
    the cache locks are, so an entry goes when its loop is garbage-collected;
    entries for closed loops are also pruned on the next creation, since a
    client that pooled a connection references its loop through the socket
    transport and would otherwise keep its own key alive. Used with no running
    loop, it holds one client, as before.

    Each client is created on first use on its loop (under a thread lock, so
    concurrent first use from several threads builds one). :meth:`close`
    closes the calling loop's client and the next use builds a new one.

    Holds no ``asyncio`` primitive, so it can be closed from any event loop
    (#944): :meth:`close` takes the client out under the thread lock, and
    only the caller that took it closes it.
    """

    def __init__(self, config: HTTPConfig) -> None:
        self._config = config
        self._owned = True
        self._trust_scope = owned_trust_scope(config)
        self._closed = False
        # The client used when no event loop is running.
        self._http: httpx.AsyncClient | None = None
        self._by_loop: WeakKeyDictionary[
            asyncio.AbstractEventLoop, httpx.AsyncClient
        ] = WeakKeyDictionary()
        self._creation_lock = threading.Lock()

    @property
    def client(self) -> httpx.AsyncClient:
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            loop = None

        if loop is None:
            http = self._http
            if http is not None:
                return http
            with self._creation_lock:
                if self._http is None:
                    self._http = build_async_httpx_client(self._config)
                return self._http

        http = self._by_loop.get(loop)
        if http is not None and not http.is_closed:
            return http
        with self._creation_lock:
            http = self._by_loop.get(loop)
            if http is not None and not http.is_closed:
                return http
            self._prune_closed_loops()
            http = build_async_httpx_client(self._config)
            self._by_loop[loop] = http
            return http

    def _prune_closed_loops(self) -> None:
        """Forget clients whose loop is closed. Caller holds the creation lock.

        Their connections cannot be closed from here (``aclose`` needs the
        dead loop), so the client is dropped and its sockets go with garbage
        collection.
        """
        for loop in [loop for loop in self._by_loop if loop.is_closed()]:
            self._by_loop.pop(loop, None)

    async def close(self) -> None:
        """Close the calling loop's client, and the no-loop client if any.

        Other loops' clients stay open. The no-loop client is the one
        ``.client`` returns outside a running loop; if it was used on a
        different loop, closing it can raise that loop's error. Each client is
        closed independently: if one ``aclose()`` fails, the other is still
        closed, and the first error is raised afterwards.
        """
        loop = asyncio.get_running_loop()
        with self._creation_lock:
            clients = [
                http
                for http in (self._by_loop.pop(loop, None), self._http)
                if http is not None
            ]
            self._http = None
        results = await asyncio.gather(
            *(http.aclose() for http in clients), return_exceptions=True
        )
        for result in results:
            if isinstance(result, BaseException):
                raise result

    def forget_connections(self) -> None:
        """Drop the underlying clients without closing them (testing only)."""
        with self._creation_lock:
            self._http = None
            self._by_loop.clear()


_default_client: ProcessLocal[_DefaultAsyncHTTPClient] = ProcessLocal(
    lambda inherited: _DefaultAsyncHTTPClient(
        inherited.config if inherited is not None else HTTPConfig()
    )
)


def _get_default() -> _DefaultAsyncHTTPClient:
    return _default_client.get()


def get_default_async_http_client() -> AsyncHTTPClient:
    """Return the library default async client, built from ``HTTPConfig()``.

    Used by every async entry point called without ``http_client=``. One
    instance per process, with one connection pool per running event loop
    (#1285); a forked child builds its own and never uses the parent's
    connections.
    """
    return _get_default()


def _reset_default_async_http_client(config: HTTPConfig | None = None) -> None:
    """Replace the default client with a fresh one (testing only).

    The new default is built from *config* (``HTTPConfig()`` when ``None``). Does
    NOT close the previous default's connections;
    ``await close_async_http_client()`` first for that.
    """
    _default_client.replace(
        _DefaultAsyncHTTPClient(config if config is not None else HTTPConfig())
    )


def _log_retry(message: str, delay: float, attempt: int, retries: int) -> None:
    """Log a retry attempt warning."""
    logger.warning(f"{message}, retrying in {delay}s (attempt {attempt + 1}/{retries})")


def retry_with_backoff_async(
    max_retries: int | None = None, base_delay: float | None = None
) -> Callable[
    [Callable[Concatenate[httpx.AsyncClient, _P], Awaitable[httpx.Response]]],
    Callable[Concatenate[AsyncHTTPClient, _P], Awaitable[httpx.Response]],
]:
    """
    Decorator to retry async HTTP requests on rate limiting with exponential backoff.

    The decorated function takes an ``httpx.AsyncClient`` first; the wrapper
    takes the managed :class:`AsyncHTTPClient` instead, passes its
    ``httpx.AsyncClient`` through, and reads the retry settings from its config.

    Args:
        max_retries: Maximum number of retry attempts (default: the client's
            ``HTTPConfig.http_retry_max_attempts``). Must not be negative.
        base_delay: Base delay in seconds for exponential backoff (default: the
            client's ``HTTPConfig.http_retry_base_delay``). Must not be negative.

    Returns:
        Decorated async function that retries on 429 and 5xx errors

    Raises:
        ValueError: If *max_retries* or *base_delay* is negative.
    """
    if max_retries is not None and max_retries < 0:
        raise ValueError("max_retries must be at least 0")
    if base_delay is not None and base_delay < 0:
        raise ValueError("base_delay must be at least 0")

    def decorator(
        func: Callable[Concatenate[httpx.AsyncClient, _P], Awaitable[httpx.Response]],
    ) -> Callable[Concatenate[AsyncHTTPClient, _P], Awaitable[httpx.Response]]:
        @wraps(func)
        async def wrapper(
            client: AsyncHTTPClient, *args: _P.args, **kwargs: _P.kwargs
        ) -> httpx.Response:
            config = client.config
            retries = (
                max_retries
                if max_retries is not None
                else config.http_retry_max_attempts
            )
            delay_base = (
                base_delay if base_delay is not None else config.http_retry_base_delay
            )
            last_exception: httpx.RequestError | None = None

            for attempt in range(retries + 1):
                try:
                    response = await func(client.client, *args, **kwargs)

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
    Get the ``httpx.AsyncClient`` of the library default client.

    Inside a running event loop this is that loop's client: each loop gets
    its own connection pool (#1285). With no running loop, one client.

    Inside a running event loop, each loop gets its own client: httpx pooled
    connections belong to the loop that opened them, so a client must not be
    shared across loops (#1285). Repeated calls on the same loop return the
    same client. Called with no running loop, it returns one process-wide
    client, as before.

    Returns:
        httpx.AsyncClient: Connection-pooled client built from ``HTTPConfig()``

    Note:
        The client uses default limits:
        - max_connections: 100
        - max_keepalive_connections: 20
        - keepalive_expiry: 5.0 seconds

        Thread-safe: Uses a lock to prevent race conditions when creating
        the async client from multiple threads simultaneously.
    """
    return _get_default().client


def build_mtls_client(mtls: MtlsClientAuth, config: HTTPConfig) -> httpx.AsyncClient:
    """Build a short-lived async HTTP client presenting a client certificate.

    Used for RFC 8705 mutual-TLS client authentication: the certificate is
    presented at the TLS layer, so a dedicated client is required (httpx has
    no per-request ``cert=``). The caller **owns** the returned client and
    must ``aclose()`` it once the request completes.

    Args:
        mtls: The mTLS client-authentication configuration.
        config: Supplies the timeout and the server CA bundle.

    Returns:
        A new ``httpx.AsyncClient`` configured with the client certificate.
    """
    return httpx.AsyncClient(
        verify=build_mtls_ssl_context(mtls, config),
        timeout=config.http_timeout,
        follow_redirects=False,
    )


_WRAPPED_CLIENT_MTLS_ERROR = (
    "mtls cannot be combined with a wrapped httpx client: its own TLS "
    "settings cannot be carried over to the certificate client. Pass "
    "AsyncHTTPClient(config=HTTPConfig(ca_bundle=...)) instead."
)


def resolve_async_http_client(
    mtls: MtlsClientAuth | None,
    http_client: AsyncHTTPClient | None,
) -> tuple[AsyncHTTPClient, httpx.AsyncClient | None]:
    """Resolve the async HTTP client to use for a client-authenticating request.

    When *mtls* is configured, a short-lived cert-configured client is built
    (RFC 8705) and wrapped with the ``HTTPConfig`` of *http_client* when one is
    given, else of the library default client. The request then goes through
    that cert client, never through *http_client*'s own connection pool,
    which cannot be guaranteed to present the certificate; *http_client*
    supplies only its settings (``ca_bundle``, ``http_timeout``, retries).
    Without *mtls*, *http_client* is used as-is, else the default client.

    Args:
        mtls: The request's mTLS configuration, or ``None``.
        http_client: An optional managed ``AsyncHTTPClient`` wrapper.

    Returns:
        ``(client, owned)`` — *client* is the managed client to use; *owned*
        is the ``httpx.AsyncClient`` the caller must ``aclose()`` afterwards
        (mTLS), else ``None`` for shared/managed clients that must not be
        closed here.

    Raises:
        RuntimeError: If *http_client* has been closed.
        ValueError: If *mtls* is combined with an *http_client* that wraps a
            caller's own httpx client, whose TLS settings would be lost.
    """
    if mtls is None:
        if http_client is not None:
            return http_client, None
        return _get_default(), None
    if http_client is not None:
        http_client.ensure_open()
        if not http_client.owns_client:
            raise ValueError(_WRAPPED_CLIENT_MTLS_ERROR)
        config = http_client.config
    else:
        config = _get_default().config
    owned = build_mtls_client(mtls, config)
    return AsyncHTTPClient(owned, config=config), owned


async def close_async_http_client() -> None:
    """
    Close the default client's ``httpx.AsyncClient`` for the running loop.

    This should be called when shutting down the application (on each event
    loop that used the default client) to properly clean up resources. Not
    calling this will leave connections open, but they will be cleaned up
    when the process exits. The next use builds a new connection pool. Safe
    to call from any event loop; it closes only that loop's client, plus the
    client used outside a running loop, if there is one.
    """
    client = _default_client.peek()
    if client is not None:
        await client.close()


def _reset_async_http_client() -> None:
    """
    Drop the default client's ``httpx.AsyncClient`` (for testing purposes only).

    IMPORTANT: This does NOT close the underlying connections. Callers
    must await close_async_http_client() first to properly release
    sockets and prevent ResourceWarning during garbage collection.
    """
    client = _default_client.peek()
    if client is not None:
        client.forget_connections()


__all__ = [
    "build_mtls_client",
    "close_async_http_client",
    "get_async_http_client",
    "get_default_async_http_client",
    "resolve_async_http_client",
    "retry_with_backoff_async",
]
