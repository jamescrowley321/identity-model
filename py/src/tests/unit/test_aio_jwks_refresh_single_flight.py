"""A burst of bad tokens downloads the signing keys once (async validator).

Async twin of ``test_jwks_refresh_single_flight``; see there for what is counted
and why. A burst is 25 calls on one event loop. A refresh that has to land
inside a step with no ``await`` runs on a second loop in another thread, as it
can when one cache serves several loops.
"""

from __future__ import annotations

import asyncio
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import contextlib
import threading
from types import SimpleNamespace
from typing import TYPE_CHECKING

import httpx
import pytest

from py_identity_model import CacheConfig, get_cache_counters
from py_identity_model.aio import token_validation as aio_tv
from py_identity_model.aio.managed_client import AsyncHTTPClient
from py_identity_model.aio.validation_cache import AsyncValidationCache
from py_identity_model.core import jwks_cache
from py_identity_model.core.discovery_policy import DiscoveryPolicy
from py_identity_model.exceptions import (
    KeyNotFoundException,
    SignatureVerificationException,
)

from ..constants import ISSUER
from ..token_validation_helpers import DISCO_RESPONSE_WITH_JWKS, jwks_cache_key
from .test_jwks_refresh_single_flight import (
    BAD_SIGNATURE_TOKEN,
    BOTH_BAD_TOKENS,
    BOTH_ROTATIONS,
    BURST,
    CONFIG,
    DEADLOCK_TIMEOUT,
    DOWNLOADS_PER_ROTATION,
    GOOD_TOKEN,
    JWKS_URL,
    NEW_KID_BAD_SIGNATURE_TOKEN,
    NEW_KID_KEY,
    OLD_KEY,
    OTHER_PEM,
    SAME_KID_KEY,
    START,
    UNKNOWN_KID_TOKEN,
    WITHIN_COOLDOWN,
    SigningKey,
)


if TYPE_CHECKING:
    from collections.abc import AsyncIterator, Awaitable, Callable

    from py_identity_model.core.models import JwksResponse


pytestmark = pytest.mark.unit


# The cancelled download, and the one the first waiter makes in its place.
DOWNLOADS_WITH_ONE_CANCELLED = 2


async def _answer_at_once() -> None:
    pass


class Provider:
    """The sync file's ``Provider`` with an async handler."""

    def __init__(self) -> None:
        self.key = OLD_KEY
        self.failing = False
        self.empty = False
        self.downloads = 0
        self.before_answer: Callable[[], Awaitable[None]] = _answer_at_once

    async def __call__(self, request: httpx.Request) -> httpx.Response:
        if str(request.url) != JWKS_URL:
            return httpx.Response(200, json=DISCO_RESPONSE_WITH_JWKS)
        self.downloads += 1
        await self.before_answer()
        if self.failing:
            return httpx.Response(404)
        keys = [] if self.empty else [self.key.jwk]
        return httpx.Response(200, json={"keys": keys})


class Rig:
    """A provider, a client of it, and a cache; :meth:`warmed` adds the keys."""

    def __init__(self, config: CacheConfig | None = None) -> None:
        self.provider = Provider()
        self.client = self.new_client()
        self.cache = AsyncValidationCache(config=config)
        self.cache_key = jwks_cache_key(JWKS_URL, self.client.trust_scope)

    @classmethod
    @contextlib.asynccontextmanager
    async def warmed(cls, config: CacheConfig | None = None) -> AsyncIterator[Rig]:
        rig = cls(config)
        async with rig.client:
            await rig.validate(GOOD_TOKEN)
            rig.provider.downloads = 0
            yield rig

    def new_client(self) -> AsyncHTTPClient:
        return AsyncHTTPClient(
            httpx.AsyncClient(transport=httpx.MockTransport(self.provider))
        )

    async def validate(self, token: str, client: AsyncHTTPClient | None = None) -> dict:
        return await aio_tv.validate_token(
            token, CONFIG, ISSUER, client or self.client, cache=self.cache
        )

    async def outcome(self, token: str) -> type[Exception] | None:
        """The exception type *token* fails with, or ``None`` if it validates."""
        try:
            await self.validate(token)
        except Exception as exc:
            return type(exc)
        return None

    def cached_response(self) -> JwksResponse:
        return self.cache._jwks[self.cache_key].response

    def read_old_keys(self, monkeypatch: pytest.MonkeyPatch) -> list[bool]:
        """Have each token read the key set cached now, as if it had just missed
        a rotation, while the returned flag is set."""
        enabled = [True]
        old = self.cached_response()
        read_current = aio_tv._get_cached_jwks

        async def read(*args) -> JwksResponse:
            return old if enabled[0] else await read_current(*args)

        monkeypatch.setattr(aio_tv, "_get_cached_jwks", read)
        return enabled

    async def refresh(self) -> tuple[JwksResponse, bool]:
        """Another caller's refresh, stopped before that caller's bookkeeping."""
        return await aio_tv._refresh_jwks(
            JWKS_URL,
            DiscoveryPolicy(),
            self.client,
            self.cache,
            stale_response=self.cached_response(),
        )

    def refresh_on_another_loop(self) -> None:
        """Run :meth:`refresh` to completion while this loop is blocked."""
        with ThreadPoolExecutor(1) as pool:
            pool.submit(asyncio.run, self.refresh()).result(DEADLOCK_TIMEOUT)


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> list[float]:
    """The library reads the one value held here; no jitter.

    Patched per module: the event loop runs on ``time.monotonic()`` too.
    """
    now = [START]
    frozen = SimpleNamespace(monotonic=lambda: now[0])
    monkeypatch.setattr(aio_tv, "time", frozen)
    monkeypatch.setattr(jwks_cache, "time", frozen)
    monkeypatch.setattr(aio_tv, "refresh_jitter", lambda: 0.0, raising=False)
    return now


@pytest.fixture
async def rig() -> AsyncIterator[Rig]:
    async with Rig.warmed() as built:
        yield built


@pytest.fixture
async def clocked_rig(clock: list[float]) -> AsyncIterator[Rig]:
    """A rig warmed at ``START``, with the clock then moved past that instant."""
    async with Rig.warmed() as built:
        clock[0] = START + 10
        yield built


def _signal_fetch_lock_waiters(
    rig: Rig,
    monkeypatch: pytest.MonkeyPatch,
    count: int,
    arrived: asyncio.Event | threading.Event,
) -> None:
    """Set *arrived* once *count* callers have asked for the JWKS fetch lock."""
    fetch_lock = rig.cache._jwks_fetch_lock
    arrivals: list[None] = []

    def counting_fetch_lock(cache_key):
        arrivals.append(None)
        if len(arrivals) >= count:
            arrived.set()
        return fetch_lock(cache_key)

    monkeypatch.setattr(rig.cache, "_jwks_fetch_lock", counting_fetch_lock)


async def _wait(event: asyncio.Event) -> None:
    await asyncio.wait_for(event.wait(), DEADLOCK_TIMEOUT)


async def _burst(rig: Rig, monkeypatch: pytest.MonkeyPatch, token: str) -> Counter:
    """Validate *token* in ``BURST`` concurrent calls and count the outcomes."""
    all_waiting = asyncio.Event()
    _signal_fetch_lock_waiters(rig, monkeypatch, BURST, all_waiting)
    rig.provider.before_answer = lambda: _wait(all_waiting)
    outcomes = await asyncio.gather(*[rig.outcome(token) for _ in range(BURST)])
    assert all_waiting.is_set()
    return Counter(outcomes)


async def _download_times(rig: Rig, clock: list[float], until: float) -> list[float]:
    """Send a bad token every half second; the offsets at which it downloaded."""
    began = clock[0]
    times = []
    for half_seconds in range(int(until * 2) + 1):
        offset = half_seconds / 2
        clock[0] = began + offset
        before = rig.provider.downloads
        assert await rig.outcome(UNKNOWN_KID_TOKEN) is KeyNotFoundException
        if rig.provider.downloads > before:
            times.append(offset)
    return times


class TestAsyncBurst:
    async def test_async_unknown_kid_burst_downloads_once(self, rig, monkeypatch):
        outcomes = await _burst(rig, monkeypatch, UNKNOWN_KID_TOKEN)
        assert rig.provider.downloads == 1
        assert outcomes == {KeyNotFoundException: BURST}

    async def test_async_bad_signature_burst_downloads_once(self, rig, monkeypatch):
        outcomes = await _burst(rig, monkeypatch, BAD_SIGNATURE_TOKEN)
        assert rig.provider.downloads == 1
        assert outcomes == {SignatureVerificationException: BURST}

    async def test_async_unknown_kid_burst_failing_server_downloads_once(
        self, clocked_rig, monkeypatch
    ):
        clocked_rig.provider.failing = True
        outcomes = await _burst(clocked_rig, monkeypatch, UNKNOWN_KID_TOKEN)
        assert clocked_rig.provider.downloads == 1
        assert outcomes == {KeyNotFoundException: BURST}

        assert await clocked_rig.outcome(UNKNOWN_KID_TOKEN) is KeyNotFoundException
        assert clocked_rig.provider.downloads == 1

    async def test_async_bad_signature_burst_failing_server_downloads_once(
        self, clocked_rig, monkeypatch
    ):
        clocked_rig.provider.failing = True
        outcomes = await _burst(clocked_rig, monkeypatch, BAD_SIGNATURE_TOKEN)
        assert clocked_rig.provider.downloads == 1
        assert outcomes == {SignatureVerificationException: BURST}

        late = await clocked_rig.outcome(BAD_SIGNATURE_TOKEN)
        assert late is SignatureVerificationException
        assert clocked_rig.provider.downloads == 1

    @BOTH_BAD_TOKENS
    async def test_async_waiters_share_a_failure_even_with_no_backoff(
        self, monkeypatch, token, refused_with
    ):
        """Nothing but having waited for the failed download holds these back."""
        config = CacheConfig(jwks_refresh_backoff_base=0, jwks_kid_miss_cooldown=0)
        async with Rig.warmed(config) as rig:
            rig.provider.failing = True
            outcomes = await _burst(rig, monkeypatch, token)
        assert rig.provider.downloads == 1
        assert outcomes == {refused_with: BURST}

    async def test_async_unknown_kid_burst_empty_key_set_downloads_once(
        self, clocked_rig, monkeypatch
    ):
        clocked_rig.provider.empty = True
        outcomes = await _burst(clocked_rig, monkeypatch, UNKNOWN_KID_TOKEN)
        assert clocked_rig.provider.downloads == 1
        assert outcomes == {KeyNotFoundException: BURST}

        assert await clocked_rig.outcome(UNKNOWN_KID_TOKEN) is KeyNotFoundException
        assert clocked_rig.provider.downloads == 1

    async def test_async_bad_signature_burst_empty_key_set_downloads_once(
        self, clocked_rig, monkeypatch
    ):
        clocked_rig.provider.empty = True
        outcomes = await _burst(clocked_rig, monkeypatch, BAD_SIGNATURE_TOKEN)
        assert clocked_rig.provider.downloads == 1
        assert outcomes == {SignatureVerificationException: BURST}

        late = await clocked_rig.outcome(BAD_SIGNATURE_TOKEN)
        assert late is SignatureVerificationException
        assert clocked_rig.provider.downloads == 1

    @BOTH_BAD_TOKENS
    async def test_async_empty_key_set_burst_shared_without_backoff(
        self, monkeypatch, token, refused_with
    ):
        config = CacheConfig(jwks_refresh_backoff_base=0, jwks_kid_miss_cooldown=0)
        async with Rig.warmed(config) as rig:
            rig.provider.empty = True
            outcomes = await _burst(rig, monkeypatch, token)
        assert rig.provider.downloads == 1
        assert outcomes == {refused_with: BURST}

    async def test_async_rotation_burst_with_bad_signatures(self, rig, monkeypatch):
        rig.provider.key = NEW_KID_KEY
        outcomes = await _burst(rig, monkeypatch, NEW_KID_BAD_SIGNATURE_TOKEN)
        assert outcomes == {SignatureVerificationException: BURST}
        assert rig.provider.downloads == DOWNLOADS_PER_ROTATION

    async def test_async_rotation_during_burst_new_kid(self, rig, monkeypatch):
        rig.provider.key = NEW_KID_KEY
        outcomes = await _burst(rig, monkeypatch, NEW_KID_KEY.token())
        assert outcomes == {None: BURST}
        assert rig.provider.downloads == 1

    async def test_async_rotation_during_burst_same_kid_new_key(self, rig, monkeypatch):
        rig.provider.key = SAME_KID_KEY
        outcomes = await _burst(rig, monkeypatch, SAME_KID_KEY.token())
        assert outcomes == {None: BURST}
        assert rig.provider.downloads == 1

    @pytest.mark.parametrize("failing", [False, True], ids=["server_up", "failing"])
    @BOTH_BAD_TOKENS
    async def test_async_burst_counts_one_refresh(
        self, clocked_rig, monkeypatch, token, refused_with, failing
    ):
        """``jwks_refreshes`` counts downloads, not the callers that share one."""
        clocked_rig.provider.failing = failing
        before = get_cache_counters().snapshot()["jwks_refreshes"]
        outcomes = await _burst(clocked_rig, monkeypatch, token)
        assert outcomes == {refused_with: BURST}
        assert get_cache_counters().snapshot()["jwks_refreshes"] == before + 1

    @pytest.mark.parametrize("failing", [False, True], ids=["server_up", "failing"])
    @BOTH_BAD_TOKENS
    async def test_async_cancelled_download_is_taken_over_by_one_waiter(
        self, clocked_rig, monkeypatch, token, refused_with, failing
    ):
        rig = clocked_rig
        rig.provider.failing = failing
        downloading, all_waiting = asyncio.Event(), asyncio.Event()
        _signal_fetch_lock_waiters(rig, monkeypatch, BURST, all_waiting)
        failures_at_takeover: list[dict] = []

        async def hang_first_download() -> None:
            if rig.provider.downloads == 1:
                downloading.set()
                await asyncio.Event().wait()
            failures_at_takeover.append(dict(rig.cache._jwks_refresh_failures))

        rig.provider.before_answer = hang_first_download
        first = asyncio.create_task(rig.outcome(token))
        await _wait(downloading)
        waiters = [asyncio.create_task(rig.outcome(token)) for _ in range(BURST - 1)]
        await _wait(all_waiting)
        first.cancel()
        outcomes = await asyncio.wait_for(asyncio.gather(*waiters), DEADLOCK_TIMEOUT)

        with pytest.raises(asyncio.CancelledError):
            await first
        assert Counter(outcomes) == {refused_with: BURST - 1}
        assert rig.provider.downloads == DOWNLOADS_WITH_ONE_CANCELLED
        assert failures_at_takeover == [{}]
        assert not rig.cache._jwks_fetch_lock(rig.cache_key).locked()
        assert not rig.cache._jwks_write_lock().locked()


class TestAsyncBackoff:
    async def test_async_failing_server_is_retried_on_the_backoff_schedule(
        self, clocked_rig, clock
    ):
        clocked_rig.provider.failing = True
        times = await _download_times(clocked_rig, clock, until=17)
        assert times == [0, 1, 3, 7, 12, 17]

    async def test_async_backoff_uses_the_configured_values(self, clock):
        config = CacheConfig(
            jwks_refresh_backoff_base=0.5,
            jwks_refresh_max_retries=1,
            jwks_kid_miss_cooldown=2,
        )
        async with Rig.warmed(config) as rig:
            clock[0] = START + 10
            rig.provider.failing = True
            assert await _download_times(rig, clock, until=2.5) == [0, 0.5, 2.5]

    async def test_async_successful_refresh_resets_the_backoff(
        self, clocked_rig, clock
    ):
        clocked_rig.provider.failing = True
        assert await _download_times(clocked_rig, clock, until=1) == [0, 1]

        # The third download succeeds and starts the 5 second cooldown.
        clock[0] += 2
        clocked_rig.provider.failing = False
        assert await _download_times(clocked_rig, clock, until=0) == [0]

        clock[0] += 5
        clocked_rig.provider.failing = True
        assert await _download_times(clocked_rig, clock, until=1) == [0, 1]

    async def test_async_successful_cold_fetch_resets_the_backoff(
        self, clocked_rig, clock
    ):
        clocked_rig.provider.failing = True
        assert await _download_times(clocked_rig, clock, until=1) == [0, 1]

        # Evicted, so the next good token fetches the keys from cold.
        del clocked_rig.cache._jwks[clocked_rig.cache_key]
        clocked_rig.provider.failing = False
        await clocked_rig.validate(GOOD_TOKEN)

        # Still inside the wait the second failure set.
        clock[0] += 0.5
        clocked_rig.provider.failing = True
        assert await _download_times(clocked_rig, clock, until=1) == [0, 1]

    @BOTH_ROTATIONS
    async def test_async_recovers_after_backoff(self, clocked_rig, clock, new_key):
        clocked_rig.provider.failing = True
        assert await clocked_rig.outcome(new_key.token()) is not None

        clock[0] += 1
        clocked_rig.provider.failing = False
        clocked_rig.provider.key = new_key
        clocked_rig.provider.downloads = 0
        await clocked_rig.validate(new_key.token())
        assert clocked_rig.provider.downloads == 1

    async def test_async_good_token_not_delayed_during_backoff(self, clocked_rig):
        clocked_rig.provider.failing = True
        await clocked_rig.outcome(UNKNOWN_KID_TOKEN)
        clocked_rig.provider.downloads = 0
        await clocked_rig.validate(GOOD_TOKEN)
        assert clocked_rig.provider.downloads == 0

    async def test_async_empty_key_set_follows_the_backoff_schedule(
        self, clocked_rig, clock
    ):
        clocked_rig.provider.empty = True
        times = await _download_times(clocked_rig, clock, until=12)
        assert times == [0, 1, 3, 7, 12]

    async def test_async_empty_then_failed_answers_count_together(
        self, clocked_rig, clock
    ):
        clocked_rig.provider.empty = True
        await clocked_rig.outcome(UNKNOWN_KID_TOKEN)
        clock[0] += 1
        clocked_rig.provider.failing = True
        await clocked_rig.outcome(UNKNOWN_KID_TOKEN)

        failure = clocked_rig.cache._jwks_refresh_failures[clocked_rig.cache_key]
        assert not failure.response.is_successful
        assert (failure.consecutive, clocked_rig.provider.downloads) == (2, 2)

    async def test_async_good_token_validates_while_empty_answers_back_off(
        self, clocked_rig
    ):
        clocked_rig.provider.empty = True
        await clocked_rig.outcome(UNKNOWN_KID_TOKEN)
        assert clocked_rig.cache_key in clocked_rig.cache._jwks_refresh_failures

        clocked_rig.provider.downloads = 0
        await clocked_rig.validate(GOOD_TOKEN)
        assert clocked_rig.provider.downloads == 0

    async def test_async_shared_empty_answer_with_entry_evicted(self, clocked_rig):
        clocked_rig.provider.empty = True
        retained = clocked_rig.cached_response()
        args = (JWKS_URL, DiscoveryPolicy(), clocked_rig.client, clocked_rig.cache)
        # The caller that downloaded, then one that shares its record.
        for _ in range(2):
            response, leave_cooldown = await aio_tv._refresh_jwks(
                *args, stale_response=retained
            )
            assert response is retained
            assert leave_cooldown is True

        del clocked_rig.cache._jwks[clocked_rig.cache_key]
        response, leave_cooldown = await aio_tv._refresh_jwks(
            *args, stale_response=retained
        )
        recorded = clocked_rig.cache._jwks_refresh_failures[clocked_rig.cache_key]
        assert response is recorded.response
        assert response.is_successful
        assert not response.keys
        assert leave_cooldown is True
        assert clocked_rig.provider.downloads == 1

    async def test_async_failure_does_not_hold_back_other_trust_scope(
        self, clocked_rig, clock
    ):
        async with clocked_rig.new_client() as other_client:
            await clocked_rig.validate(GOOD_TOKEN, other_client)
            clock[0] += 1
            clocked_rig.provider.failing = True
            await clocked_rig.outcome(UNKNOWN_KID_TOKEN)

            clocked_rig.provider.downloads = 0
            with pytest.raises(KeyNotFoundException):
                await clocked_rig.validate(UNKNOWN_KID_TOKEN, other_client)
            assert clocked_rig.provider.downloads == 1

    async def test_async_shared_failure_leaves_the_cooldown(self, clocked_rig):
        clocked_rig.provider.failing = True
        failed, leave_cooldown = await clocked_rig.refresh()
        assert leave_cooldown is False

        shared, leave_cooldown = await clocked_rig.refresh()
        assert shared is failed
        assert leave_cooldown is True
        assert clocked_rig.provider.downloads == 1

    async def test_async_scheme_rejected_refresh_is_not_recorded(self, clocked_rig):
        response, _ = await aio_tv._refresh_jwks(
            "http://op.example/jwks",
            DiscoveryPolicy(),
            clocked_rig.client,
            clocked_rig.cache,
        )
        assert not response.is_successful
        assert clocked_rig.cache._jwks_refresh_failures == {}


class TestAsyncRefreshByAnotherCaller:
    async def test_async_token_checked_against_old_keys_uses_new_keys_unknown_kid(
        self, clocked_rig, monkeypatch
    ):
        rig = clocked_rig
        rig.provider.key = NEW_KID_KEY
        read_header = aio_tv.extract_jwt_header_fields

        # Runs after the token's key set is read and before its cooldown gate.
        def refresh_then_read_header(token):
            if rig.provider.downloads == 0:
                rig.refresh_on_another_loop()
            return read_header(token)

        monkeypatch.setattr(
            aio_tv, "extract_jwt_header_fields", refresh_then_read_header
        )
        await rig.validate(NEW_KID_KEY.token())
        assert rig.provider.downloads == 1

    async def test_async_token_checked_against_old_keys_uses_new_keys_bad_signature(
        self, clocked_rig
    ):
        rig = clocked_rig
        token = SAME_KID_KEY.token()
        _, _, disco, checked = await aio_tv._discover_and_resolve_key(
            token, ISSUER, rig.client, DiscoveryPolicy(), rig.cache
        )
        rig.provider.key = SAME_KID_KEY
        await rig.refresh()
        assert JWKS_URL in rig.cache._kid_miss_last_attempt

        claims, _ = await aio_tv._retry_with_refreshed_jwks(
            token, CONFIG, disco, rig.client, rig.cache, stale_response=checked
        )
        assert claims["sub"] == "user"
        assert rig.provider.downloads == 1

    @pytest.mark.parametrize("pause", ["before_stamp", "after_stamp"])
    @BOTH_ROTATIONS
    async def test_async_good_token_at_the_gate_while_a_refresh_stamps(
        self, clocked_rig, monkeypatch, new_key, pause
    ):
        """The sync test with the token on another loop, so the two share no
        ``asyncio`` lock."""
        rig = clocked_rig
        rig.provider.key = new_key
        refreshing_thread = threading.current_thread()
        at_gate, open_gate = threading.Event(), threading.Event()
        # The refresh asks for a fetch lock first, then the token past its gate.
        gate_decided = threading.Event()
        _signal_fetch_lock_waiters(rig, monkeypatch, 2, gate_decided)
        gate = aio_tv._may_refresh_jwks

        def held_gate(*args):
            at_gate.set()
            assert open_gate.wait(DEADLOCK_TIMEOUT)
            return gate(*args)

        def run_gate():
            open_gate.set()
            assert gate_decided.wait(DEADLOCK_TIMEOUT)

        class PausingStamps(dict):
            def __setitem__(self, uri, stamp):
                paused = threading.current_thread() is refreshing_thread
                if paused and pause == "before_stamp":
                    run_gate()
                super().__setitem__(uri, stamp)
                if paused and pause == "after_stamp":
                    run_gate()

        monkeypatch.setattr(aio_tv, "_may_refresh_jwks", held_gate)
        monkeypatch.setattr(rig.cache, "_kid_miss_last_attempt", PausingStamps())
        with ThreadPoolExecutor(1) as pool:
            token = pool.submit(asyncio.run, rig.outcome(new_key.token()))
            token.add_done_callback(lambda _: gate_decided.set())
            assert at_gate.wait(DEADLOCK_TIMEOUT)
            await rig.refresh()
            assert token.result(DEADLOCK_TIMEOUT) is None
        assert rig.provider.downloads == 1

    async def test_async_gate_reads_the_cooldown_before_the_entry(
        self, clocked_rig, clock, monkeypatch
    ):
        """A refresh that lands between the gate's two reads is still seen."""
        rig = clocked_rig
        await rig.refresh()  # starts the cooldown
        clock[0] += 1
        read_cooldown = aio_tv.should_attempt_kid_miss_refresh

        def read_cooldown_then_rotate(*args, **kwargs):
            allowed = read_cooldown(*args, **kwargs)
            rig.provider.key = NEW_KID_KEY
            rig.refresh_on_another_loop()
            return allowed

        monkeypatch.setattr(
            aio_tv, "should_attempt_kid_miss_refresh", read_cooldown_then_rotate
        )
        await rig.validate(NEW_KID_KEY.token())

    @BOTH_ROTATIONS
    async def test_async_good_token_whose_replacement_was_evicted(
        self, clocked_rig, clock, monkeypatch, new_key
    ):
        """The cooldown outlives the entry when another scope caches the keys."""
        rig = clocked_rig
        rig.read_old_keys(monkeypatch)
        rig.provider.key = new_key
        await rig.refresh()
        clock[0] += 1
        del rig.cache._jwks[rig.cache_key]
        assert JWKS_URL in rig.cache._kid_miss_last_attempt

        rig.provider.downloads = 0
        await rig.validate(new_key.token())
        assert rig.provider.downloads == 1

    async def test_async_late_tokens_with_new_kid_and_bad_signature(
        self, clocked_rig, clock, monkeypatch
    ):
        """All read the old keys, then proceed one at a time."""
        rig = clocked_rig
        rig.read_old_keys(monkeypatch)
        rig.provider.key = NEW_KID_KEY
        for _ in range(BURST):
            outcome = await rig.outcome(NEW_KID_BAD_SIGNATURE_TOKEN)
            assert outcome is SignatureVerificationException
            clock[0] += WITHIN_COOLDOWN / BURST
        assert rig.provider.downloads == DOWNLOADS_PER_ROTATION

    @BOTH_ROTATIONS
    async def test_async_late_good_tokens_do_not_clear_the_cooldown(
        self, clocked_rig, clock, monkeypatch, new_key
    ):
        """Rotated tokens that read the old keys, each followed by a bad one."""
        rig = clocked_rig
        reads_old_keys = rig.read_old_keys(monkeypatch)
        rig.provider.key = new_key
        bad_token = SigningKey(new_key.jwk, OTHER_PEM).token()
        for _ in range(BURST):
            reads_old_keys[0] = True
            await rig.validate(new_key.token())
            clock[0] += WITHIN_COOLDOWN / BURST / 2
            reads_old_keys[0] = False
            assert await rig.outcome(bad_token) is SignatureVerificationException
            clock[0] += WITHIN_COOLDOWN / BURST / 2
        assert rig.provider.downloads == DOWNLOADS_PER_ROTATION

    async def test_async_late_bad_signature_token_does_not_download_again(
        self, clocked_rig, clock
    ):
        await clocked_rig.refresh()
        assert JWKS_URL in clocked_rig.cache._kid_miss_last_attempt
        # Past the instant the entry was cached, so only the cooldown holds it back.
        clock[0] += 1

        clocked_rig.provider.downloads = 0
        outcome = await clocked_rig.outcome(BAD_SIGNATURE_TOKEN)
        assert outcome is SignatureVerificationException
        assert clocked_rig.provider.downloads == 0

    async def test_async_evicted_entry_while_waiting_downloads(
        self, clocked_rig, monkeypatch
    ):
        rig = clocked_rig
        fetch_lock = rig.cache._jwks_fetch_lock(rig.cache_key)
        waiting = asyncio.Event()
        _signal_fetch_lock_waiters(rig, monkeypatch, 1, waiting)
        async with fetch_lock:
            refreshed = asyncio.create_task(rig.refresh())
            await _wait(waiting)
            del rig.cache._jwks[rig.cache_key]
        response, _ = await asyncio.wait_for(refreshed, DEADLOCK_TIMEOUT)
        assert response.is_successful
        assert rig.provider.downloads == 1
        assert rig.cache_key in rig.cache._jwks
