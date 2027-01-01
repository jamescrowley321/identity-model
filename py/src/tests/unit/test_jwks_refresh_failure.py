"""Unit tests for the shared decisions behind a failed JWKS refresh.

The sync and async validators keep one :class:`JwksRefreshFailure` per JWKS
cache key. These tests cover how long it holds back the next download, who
shares it, and how it is recorded and cleared. Times are passed in or the clock
is patched, so nothing sleeps.
"""

import pytest

from py_identity_model import CacheConfig
from py_identity_model.aio.token_validation import (
    clear_jwks_cache as aio_clear_jwks_cache,
)
from py_identity_model.aio.validation_cache import AsyncValidationCache
from py_identity_model.core.jwks_cache import (
    JwksCacheEntry,
    JwksRefreshFailure,
    forget_refresh_failure,
    jwks_entry_replaced,
    record_refresh_failure,
    refresh_backoff_delay,
    shared_refresh_failure,
)
from py_identity_model.core.models import JwksResponse
from py_identity_model.sync.token_validation import clear_jwks_cache
from py_identity_model.sync.validation_cache import ValidationCache

from ..token_validation_helpers import jwks_cache_key


pytestmark = pytest.mark.unit


KEY = jwks_cache_key("https://op.example/jwks")
OTHER_KEY = jwks_cache_key("https://other.example/jwks")
NOW = 1000.0
HALF_JITTER = 0.5
# The default base, 1 second, plus half of HALF_JITTER.
JITTERED_FIRST_DELAY = 1.25
SECOND = 2
# The second step, 2 seconds, plus half of HALF_JITTER.
JITTERED_SECOND_DELAY = 2.5


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> list[float]:
    """``time.monotonic()`` returns the one value held here, ``NOW`` at first."""
    now = [NOW]
    monkeypatch.setattr("time.monotonic", lambda: now[0])
    return now


def _failed_response() -> JwksResponse:
    return JwksResponse(is_successful=False, error="unavailable")


def _delays(config: CacheConfig, count: int, jitter: float = 0.0) -> list[float]:
    return [refresh_backoff_delay(n, config, jitter) for n in range(1, count + 1)]


def _failure(retry_at: float) -> JwksRefreshFailure:
    return JwksRefreshFailure(
        response=_failed_response(), consecutive=1, retry_at=retry_at
    )


def test_backoff_doubles_then_uses_cooldown():
    assert _delays(CacheConfig(), 5) == [1.0, 2.0, 4.0, 5.0, 5.0]


def test_backoff_never_drops_below_last_step():
    config = CacheConfig(jwks_refresh_backoff_base=10.0, jwks_kid_miss_cooldown=5.0)
    assert _delays(config, 4) == [10.0, 20.0, 40.0, 40.0]


def test_backoff_is_capped_at_120():
    config = CacheConfig(jwks_refresh_backoff_base=100.0)
    assert _delays(config, 4) == [100.0, 120.0, 120.0, 120.0]


def test_jitter_adds_up_to_half():
    delay = refresh_backoff_delay(1, CacheConfig(), HALF_JITTER)
    assert delay == JITTERED_FIRST_DELAY


def test_zero_max_retries_waits_the_cooldown():
    config = CacheConfig(jwks_refresh_max_retries=0)
    assert _delays(config, 3) == [5.0, 5.0, 5.0]


def test_zero_max_retries_waits_a_cooldown_below_one_second():
    config = CacheConfig(jwks_refresh_max_retries=0, jwks_kid_miss_cooldown=0.5)
    assert _delays(config, 3) == [0.5, 0.5, 0.5]


def test_zero_base_and_zero_cooldown_never_waits():
    config = CacheConfig(jwks_refresh_backoff_base=0.0, jwks_kid_miss_cooldown=0.0)
    assert _delays(config, 5, jitter=0.5) == [0.0] * 5


def test_waiter_shares_failure_even_with_no_backoff():
    # Recorded while this caller waited for the fetch lock.
    failure = _failure(retry_at=NOW)
    assert shared_refresh_failure(failure, None, NOW) is failure.response


def test_attempt_before_retry_at_shares_failure():
    failure = _failure(retry_at=NOW + 1)
    assert shared_refresh_failure(failure, failure, NOW) is failure.response


def test_equal_but_distinct_failure_is_shared():
    # The backoff has passed for both, so only identity tells them apart.
    seen = _failure(retry_at=NOW - 1)
    newer = JwksRefreshFailure(seen.response, seen.consecutive, seen.retry_at)
    assert newer == seen
    assert shared_refresh_failure(newer, seen, NOW) is newer.response


def test_attempt_at_retry_at_downloads():
    failure = _failure(retry_at=NOW)
    assert shared_refresh_failure(failure, failure, NOW) is None


def test_no_failure_downloads():
    assert shared_refresh_failure(None, None, NOW) is None


def test_other_cache_key_is_not_held_back(clock: list[float]):
    failures: dict = {}
    failed = _failed_response()
    record_refresh_failure(failures, KEY, failed, CacheConfig(), 0.0)
    assert shared_refresh_failure(failures[KEY], failures[KEY], clock[0]) is failed
    assert shared_refresh_failure(failures.get(OTHER_KEY), None, NOW) is None


def test_record_counts_consecutive_failures(clock: list[float]):
    failures: dict = {}
    config = CacheConfig()
    first, second = _failed_response(), _failed_response()

    record_refresh_failure(failures, KEY, first, config, 0.0)
    assert failures[KEY] == JwksRefreshFailure(first, 1, NOW + 1.0)

    clock[0] = NOW + 10
    record_refresh_failure(failures, KEY, second, config, HALF_JITTER)
    assert failures[KEY].response is second
    assert failures[KEY].consecutive == SECOND
    assert failures[KEY].retry_at == NOW + 10 + JITTERED_SECOND_DELAY


def test_record_drops_oldest_above_max_entries():
    failures: dict = {}
    config = CacheConfig(cache_max_entries=2)
    third = jwks_cache_key("https://third.example/jwks")

    # KEY is recorded again, so OTHER_KEY is the oldest when the third arrives.
    for cache_key in (KEY, OTHER_KEY, KEY, third):
        record_refresh_failure(failures, cache_key, _failed_response(), config, 0.0)

    assert list(failures) == [KEY, third]


def test_forget_drops_only_that_failure():
    failures = {KEY: _failure(NOW), OTHER_KEY: _failure(NOW)}
    forget_refresh_failure(failures, KEY)
    forget_refresh_failure(failures, KEY)  # nothing recorded: not an error
    assert list(failures) == [OTHER_KEY]


def test_entry_replaced():
    checked, newer = _failed_response(), _failed_response()
    entry = JwksCacheEntry(response=checked, cached_at=NOW)
    assert jwks_entry_replaced(None, checked)  # evicted since
    assert not jwks_entry_replaced(entry, checked)
    assert jwks_entry_replaced(entry, newer)


def test_clear_jwks_cache_forgets_failures():
    cache = ValidationCache()
    cache._jwks_refresh_failures[KEY] = _failure(retry_at=NOW)
    clear_jwks_cache(cache)
    assert cache._jwks_refresh_failures == {}


@pytest.mark.asyncio
async def test_async_clear_jwks_cache_forgets_failures():
    cache = AsyncValidationCache()
    cache._jwks_refresh_failures[KEY] = _failure(retry_at=NOW)
    await aio_clear_jwks_cache(cache)
    assert cache._jwks_refresh_failures == {}
