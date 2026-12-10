"""
Regression coverage: the default async HTTP client must not share one
connection pool across event loops.

httpx pooled connections belong to the event loop that opened them. Before
the fix, ``get_async_http_client()`` held one ``httpx.AsyncClient`` per
process, so a process that runs async validation on two loops — a web server
loop plus a second loop on a worker thread — could hand loop B a keep-alive
connection opened on loop A. The discovery or JWKS refresh on loop B then
failed and ``validate_token`` raised ``TokenValidationException``.

The tests drive the real httpx pool against a local keep-alive HTTP server
(``respx`` replaces the transport, so it cannot reproduce a pooled-connection
bug), with no external network.
"""

from __future__ import annotations

import asyncio
import gc
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import sys
import threading
import time
from typing import TYPE_CHECKING, Any

import pytest

from py_identity_model.aio import http_client as aio_http
from py_identity_model.aio import token_validation as aio_tv
from py_identity_model.aio.http_client import (
    _reset_async_http_client,
    close_async_http_client,
    get_async_http_client,
)
from py_identity_model.aio.token_validation import (
    clear_discovery_cache,
    clear_jwks_cache,
    validate_token,
)
from py_identity_model.core.models import TokenValidationConfig

from ..token_validation_helpers import generate_rsa_keypair, sign_jwt


if TYPE_CHECKING:
    from collections.abc import Iterator


AUDIENCE = "per-loop-test"


class _OidcHandler(BaseHTTPRequestHandler):
    """Serves discovery + JWKS over HTTP/1.1 keep-alive."""

    protocol_version = "HTTP/1.1"
    issuer: str = ""
    jwks: dict[str, Any] = {}  # noqa: RUF012 — set per server below

    def do_GET(self) -> None:
        if self.path == "/.well-known/openid-configuration":
            body: dict[str, Any] = {
                "issuer": self.issuer,
                "authorization_endpoint": f"{self.issuer}/authorize",
                "token_endpoint": f"{self.issuer}/token",
                "jwks_uri": f"{self.issuer}/jwks",
                "response_types_supported": ["code"],
                "subject_types_supported": ["public"],
                "id_token_signing_alg_values_supported": ["RS256"],
            }
        elif self.path == "/jwks":
            body = self.jwks
        else:
            self.send_error(404)
            return
        payload = json.dumps(body).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        pass


@pytest.fixture
def local_idp() -> Iterator[tuple[str, bytes]]:
    """A loopback OIDC provider; yields ``(issuer, private_key_pem)``."""
    jwk, pem = generate_rsa_keypair()
    server = ThreadingHTTPServer(("127.0.0.1", 0), _OidcHandler)
    server.daemon_threads = True
    issuer = f"http://127.0.0.1:{server.server_address[1]}"
    handler = type(
        "_Handler", (_OidcHandler,), {"issuer": issuer, "jwks": {"keys": [jwk]}}
    )
    server.RequestHandlerClass = handler
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield issuer, pem
    finally:
        server.shutdown()
        server.server_close()


def _token(issuer: str, pem: bytes) -> str:
    now = int(time.time())
    return sign_jwt(
        pem,
        {"iss": issuer, "aud": AUDIENCE, "sub": "u1", "iat": now, "exp": now + 300},
        headers={"kid": "test-key-1"},
    )


def _config() -> TokenValidationConfig:
    return TokenValidationConfig(
        perform_disco=True, audience=AUDIENCE, algorithms=["RS256"]
    )


async def _validate(issuer: str, pem: bytes) -> dict:
    return await validate_token(
        _token(issuer, pem),
        _config(),
        disco_doc_address=f"{issuer}/.well-known/openid-configuration",
    )


class _LoopThread:
    """An event loop running forever on its own thread (e.g. a server loop)."""

    def __init__(self) -> None:
        self.loop = asyncio.new_event_loop()
        self._thread = threading.Thread(target=self.loop.run_forever, daemon=True)
        self._thread.start()

    def run(self, coro: Any, timeout: float = 15.0) -> Any:
        return asyncio.run_coroutine_threadsafe(coro, self.loop).result(timeout)

    def stop(self) -> None:
        self.loop.call_soon_threadsafe(self.loop.stop)
        self._thread.join(5)
        self.loop.close()


def _run_on_new_thread(coro_factory: Any, timeout: float = 15.0) -> Any:
    """``asyncio.run`` a coroutine on a fresh worker thread; re-raise errors."""
    result: dict[str, Any] = {}

    def target() -> None:
        try:
            result["value"] = asyncio.run(coro_factory())
        except BaseException as exc:
            result["error"] = exc

    thread = threading.Thread(target=target)
    thread.start()
    thread.join(timeout)
    assert not thread.is_alive(), "worker-thread loop hung"
    if "error" in result:
        raise result["error"]
    return result["value"]


@pytest.fixture
def quiet_finalizers() -> Iterator[None]:
    """Keep finalizer warnings of orphaned sockets away from pytest.

    A loop closed without closing its client leaves sockets that only garbage
    collection reclaims, each with a ResourceWarning. That is the scenario
    under test, not a defect. Automatic collection can run at any point in the
    test, and pytest turns unraisable warnings into errors
    (``filterwarnings = error``) outside the reach of a per-test filter. So
    the hook is replaced for the whole test, and the leftovers are collected
    before it is restored.
    """
    previous = sys.unraisablehook
    sys.unraisablehook = lambda _unraisable: None
    try:
        yield
        gc.collect()
    finally:
        sys.unraisablehook = previous


async def _clear_caches() -> None:
    await clear_discovery_cache()
    await clear_jwks_cache()


@pytest.fixture
def isolated_default_client() -> Iterator[None]:
    """Start and end with no default client and empty caches.

    These tests run their own loops, so they reset state outside the
    pytest-asyncio loop the autouse conftest fixtures manage.
    """
    _reset_async_http_client()
    aio_tv._disco_cache.clear()
    aio_tv._jwks_cache.clear()
    aio_tv._kid_miss_last_attempt.clear()
    yield
    _reset_async_http_client()
    aio_tv._disco_cache.clear()
    aio_tv._jwks_cache.clear()
    aio_tv._kid_miss_last_attempt.clear()


@pytest.mark.usefixtures("isolated_default_client")
class TestDefaultClientPerLoop:
    def test_refresh_on_second_loop_after_first_loop_pooled(self, local_idp):
        """Loop A validates (opening pooled connections); loop B, on another
        thread, forces a discovery/JWKS refresh and must validate too."""
        issuer, pem = local_idp
        loop_a = _LoopThread()
        try:
            claims_a = loop_a.run(_validate(issuer, pem))
            assert claims_a["sub"] == "u1"

            async def refresh_and_validate() -> dict:
                await _clear_caches()
                return await _validate(issuer, pem)

            claims_b = _run_on_new_thread(refresh_and_validate)
            assert claims_b["sub"] == "u1"

            # Loop A keeps working afterwards.
            loop_a.run(_clear_caches())
            assert loop_a.run(_validate(issuer, pem))["sub"] == "u1"
        finally:
            loop_a.run(close_async_http_client())
            loop_a.stop()

    @pytest.mark.usefixtures("quiet_finalizers")
    def test_refresh_after_first_loop_closed(self, local_idp):
        """A loop that has gone away must not poison the default client, and
        its client is pruned rather than kept alive by its own connections."""
        issuer, pem = local_idp
        loop_a = _LoopThread()
        assert loop_a.run(_validate(issuer, pem))["sub"] == "u1"
        loop_a.stop()
        assert loop_a.loop in aio_http._clients_by_loop

        async def refresh_and_validate() -> dict:
            await _clear_caches()
            try:
                return await _validate(issuer, pem)
            finally:
                await close_async_http_client()

        assert _run_on_new_thread(refresh_and_validate)["sub"] == "u1"
        assert loop_a.loop not in aio_http._clients_by_loop

    def test_each_running_loop_gets_its_own_client(self):
        loop_a, loop_b = _LoopThread(), _LoopThread()

        async def get() -> Any:
            return get_async_http_client()

        try:
            a1, a2 = loop_a.run(get()), loop_a.run(get())
            b1 = loop_b.run(get())
            assert a1 is a2
            assert a1 is not b1
        finally:
            loop_a.run(close_async_http_client())
            loop_b.run(close_async_http_client())
            loop_a.stop()
            loop_b.stop()

    def test_close_only_closes_current_loops_client(self):
        loop_a, loop_b = _LoopThread(), _LoopThread()

        async def get() -> Any:
            return get_async_http_client()

        try:
            a = loop_a.run(get())
            b = loop_b.run(get())
            loop_a.run(close_async_http_client())
            assert a.is_closed
            assert not b.is_closed
            # Closing from a second loop must not raise "bound to a
            # different event loop" (the old module-level asyncio.Lock).
            loop_b.run(close_async_http_client())
            assert b.is_closed
            # A closed loop client is replaced on next use.
            assert loop_a.run(get()) is not a
        finally:
            loop_a.run(close_async_http_client())
            loop_a.stop()
            loop_b.stop()

    def test_close_failure_does_not_leak_the_other_client(self):
        """If one client's aclose() raises, the other is still closed and
        the error still reaches the caller."""
        no_loop_client = get_async_http_client()
        loop = asyncio.new_event_loop()

        async def get() -> Any:
            return get_async_http_client()

        loop_client = loop.run_until_complete(get())

        async def boom() -> None:
            raise RuntimeError("aclose failed")

        loop_client.aclose = boom  # type: ignore[method-assign]
        try:
            with pytest.raises(RuntimeError, match="aclose failed"):
                loop.run_until_complete(close_async_http_client())
            assert no_loop_client.is_closed
            assert loop not in aio_http._clients_by_loop
            assert aio_http._state["client"] is None
        finally:
            loop.close()

    # gc.collect() here can also reap sockets leaked by unrelated tests.
    @pytest.mark.usefixtures("quiet_finalizers")
    def test_client_forgotten_when_loop_is_collected(self):
        loop = asyncio.new_event_loop()

        async def get() -> Any:
            return get_async_http_client()

        loop.run_until_complete(get())
        assert len(aio_http._clients_by_loop) == 1
        loop.close()
        del loop
        gc.collect()
        assert len(aio_http._clients_by_loop) == 0

    def test_no_running_loop_keeps_process_client(self):
        """Outside a running loop the call keeps today's behaviour: one
        process-wide client, the same object on every call."""
        c1 = get_async_http_client()
        c2 = get_async_http_client()
        assert c1 is c2
        assert len(aio_http._clients_by_loop) == 0
