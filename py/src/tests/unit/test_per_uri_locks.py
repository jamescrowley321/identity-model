"""
Proves the cache uses per-URI locks rather than a single global lock that
serializes upstream fetches across unrelated issuers.

Pre-fix: a single ``threading.Lock`` (sync) / ``asyncio.Lock`` (async) was
held *across* the upstream HTTP fetch in ``_get_cached_jwks`` /
``_get_disco_response`` / ``_refresh_jwks``. A request fetching JWKS from
``https://idp-a/jwks`` blocked every other request fetching JWKS from any
*other* address until the first request's network round-trip completed.

In a multi-tenant FastAPI app with multiple issuers and a slow upstream
(or one with a momentary glitch) this serialized the entire process on the
slowest fetch, regardless of which issuer the slowness affected.

Post-fix: the cache uses cache-aside with per-URI lock striping (32
stripes). Fetches for distinct URIs run in parallel; only fetches for the
*same* URI serialize, which is the actual single-flight contract.

The parallelism tests prove it by ordering, not wall-clock time: each
upstream handler waits on a barrier that only releases when both distinct-URI
fetches are in flight at once. A lock shared across URIs makes that
impossible, so a regression fails on the barrier's timeout instead of by
missing a timing budget that a loaded runner can also miss (#1288).
"""

import asyncio
from collections.abc import AsyncIterator, Iterator
from concurrent.futures import ThreadPoolExecutor
import threading
import time

import httpx
import pytest
import respx

from py_identity_model.aio.managed_client import AsyncHTTPClient
from py_identity_model.aio.token_validation import (
    _get_cached_jwks as async_get_cached_jwks,
)
from py_identity_model.aio.token_validation import (
    clear_discovery_cache as async_clear_discovery_cache,
)
from py_identity_model.aio.token_validation import (
    clear_jwks_cache as async_clear_jwks_cache,
)
from py_identity_model.aio.validation_cache import AsyncValidationCache
from py_identity_model.sync.managed_client import HTTPClient
from py_identity_model.sync.token_validation import (
    _get_cached_jwks,
    clear_discovery_cache,
    clear_jwks_cache,
)
from py_identity_model.sync.validation_cache import ValidationCache

from ..token_validation_helpers import generate_rsa_keypair


@pytest.fixture(autouse=True)
async def _clear_caches():
    clear_discovery_cache()
    clear_jwks_cache()
    await async_clear_discovery_cache()
    await async_clear_jwks_cache()
    yield
    clear_discovery_cache()
    clear_jwks_cache()
    await async_clear_discovery_cache()
    await async_clear_jwks_cache()


@pytest.fixture
def sync_client() -> Iterator[HTTPClient]:
    with HTTPClient() as client:
        yield client


@pytest.fixture
async def async_client() -> AsyncIterator[AsyncHTTPClient]:
    async with AsyncHTTPClient() as client:
        yield client


@pytest.fixture
def sync_cache() -> ValidationCache:
    """An injected cache; its JWKS cache and fetch locks are its own."""
    return ValidationCache()


@pytest.fixture
def async_cache() -> AsyncValidationCache:
    return AsyncValidationCache()


@pytest.fixture
def _distinct_lock_per_uri(monkeypatch, sync_cache, async_cache):
    """Force each distinct URI to get its own fetch lock for the duration
    of the test, side-stepping ``PYTHONHASHSEED``-driven stripe collisions.

    Runtime stripe selection is ``hash(uri) % 32``. CPython's randomized
    string hashing means two distinct URIs collide on the same stripe with
    probability ~1/32 ≈ 3.1% per process — enough to flake any parallelism
    test that picks two URIs and asserts they run concurrently. Without
    this fixture, the test depends on luck of the hash seed; with it, the
    test is deterministic.

    Applied at the class level via ``pytestmark`` on every class whose
    tests assert distinct-URI parallelism (see #398). Single-URI tests in
    the same class technically don't need it — the fixture is a no-op for
    them — but applying class-wide guarantees future parallelism tests
    added to the class can't accidentally omit it.

    The runtime concern (production fetches for distinct URIs serializing
    on a stripe collision) is the same root cause but explicitly out of
    scope for #398. A follow-up may bump stripe count or switch to a
    ``WeakValueDictionary`` keyed by URI; this fixture only addresses the
    test-side flake.
    """
    sync_locks: dict[str, threading.Lock] = {}
    aio_locks: dict[str, asyncio.Lock] = {}

    def _sync_per_uri(uri: str) -> threading.Lock:
        if uri not in sync_locks:
            sync_locks[uri] = threading.Lock()
        return sync_locks[uri]

    def _aio_per_uri(uri: str) -> asyncio.Lock:
        if uri not in aio_locks:
            aio_locks[uri] = asyncio.Lock()
        return aio_locks[uri]

    monkeypatch.setattr(sync_cache, "_jwks_fetch_lock", _sync_per_uri)
    monkeypatch.setattr(async_cache, "_jwks_fetch_lock", _aio_per_uri)


# How long a fetch waits inside the upstream handler for its sibling fetch to
# arrive. Per-URI locks let both fetches be in flight together, so the
# rendezvous completes as soon as the second thread is scheduled; the timeout
# only bounds how long a serializing regression takes to fail. It is generous
# so a loaded runner never mistakes slow scheduling for serialization.
RENDEZVOUS_TIMEOUT_SECONDS = 10.0
# Timeout for the negative-direction checks below. A shared lock makes the
# rendezvous impossible regardless of scheduling, so this only sets how long
# those tests take; it does not need to be generous.
SERIALIZED_RENDEZVOUS_TIMEOUT_SECONDS = 0.5
# Per-fetch sleep for the single-flight tests: long enough that the five
# concurrent same-URI requests overlap the first fetch.
FETCH_DELAY_SECONDS = 0.4


def _make_jwks_payload() -> dict:
    key_dict, _ = generate_rsa_keypair()
    return {"keys": [key_dict]}


def _build_slow_handler(payload: dict):
    """Return a respx side_effect that sleeps before responding."""

    def handler(_request: httpx.Request) -> httpx.Response:
        time.sleep(FETCH_DELAY_SECONDS)
        return httpx.Response(200, json=payload)

    return handler


def _build_slow_async_handler(payload: dict):
    async def handler(_request: httpx.Request) -> httpx.Response:
        await asyncio.sleep(FETCH_DELAY_SECONDS)
        return httpx.Response(200, json=payload)

    return handler


def _sync_fetches_overlap(
    timeout: float, client: HTTPClient, cache: ValidationCache
) -> bool:
    """Fetch two distinct URIs from two threads; report whether both were
    inside their upstream fetch at the same time.

    Each upstream handler waits on a shared two-party barrier. The barrier
    only releases when both fetches are in flight at once, which a lock held
    across the fetch for both URIs makes impossible: the first fetch holds
    the lock while it waits, and the second cannot reach its handler until
    the first gives up. The result is an ordering fact, not a wall-clock
    budget, so machine load cannot turn a correct implementation into a
    failure.

    The handler records the outcome rather than raising, because the JWKS
    fetch path converts upstream exceptions into an error response.
    """
    url_a = "https://op-a.example/jwks"
    url_b = "https://op-b.example/jwks"
    rendezvous = threading.Barrier(2, timeout=timeout)
    met: list[bool] = []

    def handler(_request: httpx.Request) -> httpx.Response:
        try:
            rendezvous.wait()
            met.append(True)
        except threading.BrokenBarrierError:
            met.append(False)
        return httpx.Response(200, json=_make_jwks_payload())

    with respx.mock:
        respx.get(url_a).mock(side_effect=handler)
        respx.get(url_b).mock(side_effect=handler)
        with ThreadPoolExecutor(max_workers=2) as pool:
            futures = [
                pool.submit(_get_cached_jwks, url_a, http_client=client, cache=cache),
                pool.submit(_get_cached_jwks, url_b, http_client=client, cache=cache),
            ]
            for f in futures:
                f.result()

    return met == [True, True]


async def _async_fetches_overlap(
    timeout: float, client: AsyncHTTPClient, cache: AsyncValidationCache
) -> bool:
    """Async mirror of :func:`_sync_fetches_overlap`: two distinct-URI
    fetches must both be awaiting inside their upstream handler at once.
    A single ``asyncio.Lock`` held across the await prevents that.
    """
    url_a = "https://op-a.example/jwks"
    url_b = "https://op-b.example/jwks"
    rendezvous = asyncio.Barrier(2)
    met: list[bool] = []

    async def handler(_request: httpx.Request) -> httpx.Response:
        try:
            async with asyncio.timeout(timeout):
                await rendezvous.wait()
            met.append(True)
        except TimeoutError:
            await rendezvous.abort()
            met.append(False)
        except asyncio.BrokenBarrierError:
            met.append(False)
        return httpx.Response(200, json=_make_jwks_payload())

    with respx.mock:
        respx.get(url_a).mock(side_effect=handler)
        respx.get(url_b).mock(side_effect=handler)
        await asyncio.gather(
            async_get_cached_jwks(url_a, http_client=client, cache=cache),
            async_get_cached_jwks(url_b, http_client=client, cache=cache),
        )

    return met == [True, True]


# ============================================================================
# Sync: distinct URIs fetch in parallel (no global serialization)
# ============================================================================


@pytest.mark.usefixtures("_distinct_lock_per_uri")
class TestSyncDistinctUrisParallelizeFetches:
    """Distinct-URI parallelism, sync. Class-level fixture defends every
    test in this class against the ``PYTHONHASHSEED`` flake described in
    #398, including any future tests added below the existing two.
    """

    def test_two_distinct_uris_fetch_in_parallel(self, sync_client, sync_cache):
        assert _sync_fetches_overlap(
            RENDEZVOUS_TIMEOUT_SECONDS, sync_client, sync_cache
        ), (
            "Distinct-URI fetches serialized: the two fetches were never in "
            f"flight together within {RENDEZVOUS_TIMEOUT_SECONDS:.0f}s. The "
            "cache must use per-URI locking, not a single global lock."
        )

    @respx.mock
    def test_same_uri_still_single_flight(self, sync_client, sync_cache):
        """The fix must not regress single-flight semantics: two concurrent
        requests for the *same* URI must coalesce into one upstream fetch."""
        url = "https://op-shared.example/jwks"
        route = respx.get(url).mock(
            side_effect=_build_slow_handler(_make_jwks_payload())
        )

        barrier = threading.Barrier(5)

        def fetch() -> None:
            barrier.wait()
            _get_cached_jwks(url, http_client=sync_client, cache=sync_cache)

        with ThreadPoolExecutor(max_workers=5) as pool:
            futures = [pool.submit(fetch) for _ in range(5)]
            for f in futures:
                f.result()

        # Single-flight: 5 concurrent same-URI requests → 1 upstream fetch.
        assert route.call_count == 1


# ============================================================================
# Async: distinct URIs fetch in parallel
# ============================================================================


@pytest.mark.usefixtures("_distinct_lock_per_uri")
class TestAsyncDistinctUrisParallelizeFetches:
    """Async mirror — see ``TestSyncDistinctUrisParallelizeFetches``."""

    @pytest.mark.asyncio
    async def test_two_distinct_uris_fetch_in_parallel_async(
        self, async_client, async_cache
    ):
        assert await _async_fetches_overlap(
            RENDEZVOUS_TIMEOUT_SECONDS, async_client, async_cache
        ), (
            "Distinct-URI async fetches serialized: the two fetches were "
            f"never in flight together within {RENDEZVOUS_TIMEOUT_SECONDS:.0f}s. "
            "The async cache must use per-URI locks, not a single "
            "asyncio.Lock held across await."
        )

    @pytest.mark.asyncio
    @respx.mock
    async def test_same_uri_still_single_flight_async(self, async_client, async_cache):
        url = "https://op-shared.example/jwks"
        route = respx.get(url).mock(
            side_effect=_build_slow_async_handler(_make_jwks_payload())
        )

        await asyncio.gather(
            *(
                async_get_cached_jwks(url, http_client=async_client, cache=async_cache)
                for _ in range(5)
            )
        )
        assert route.call_count == 1


# ============================================================================
# Pins the methodology: when two URIs share a lock (forced via monkeypatch,
# simulating a global lock or the ``PYTHONHASHSEED`` stripe collision that
# motivated the ``_distinct_lock_per_uri`` fixture), the rendezvous MUST
# fail. Otherwise the parallelism tests above could be silently passing for
# the wrong reason.
#
# These tests do NOT use the fixture: they force every URI to share a
# single lock, which is precisely the regression the tests above guard.
# ============================================================================


class TestSharedLockProducesSerialization:
    """Negative-direction check: confirms the rendezvous methodology detects
    serialization. Without this, a hypothetical regression that made the
    cache silently serialize everything could slip past the parallel
    tests above if they happened to also stop measuring concurrency
    correctly.
    """

    def test_sync_shared_lock_serializes(self, monkeypatch, sync_client, sync_cache):
        shared_lock = threading.Lock()
        monkeypatch.setattr(sync_cache, "_jwks_fetch_lock", lambda _uri: shared_lock)

        assert not _sync_fetches_overlap(
            SERIALIZED_RENDEZVOUS_TIMEOUT_SECONDS, sync_client, sync_cache
        ), (
            "Methodology check failed: two fetches met inside the upstream "
            "handler while a single shared lock should have serialized them."
        )

    @pytest.mark.asyncio
    async def test_async_shared_lock_serializes(
        self, monkeypatch, async_client, async_cache
    ):
        shared_lock = asyncio.Lock()
        monkeypatch.setattr(async_cache, "_jwks_fetch_lock", lambda _uri: shared_lock)

        assert not await _async_fetches_overlap(
            SERIALIZED_RENDEZVOUS_TIMEOUT_SECONDS, async_client, async_cache
        ), (
            "Methodology check failed: two async fetches met inside the "
            "upstream handler while a single shared lock should have "
            "serialized them."
        )
