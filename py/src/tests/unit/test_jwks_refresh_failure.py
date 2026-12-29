"""Unit tests for the shared decisions behind a failed JWKS refresh.

The sync and async validators keep one :class:`JwksRefreshFailure` per ``jwks_uri``. These tests cover how long it holds back the next download, who
shares it, and how it is recorded and cleared. Times are passed in or the clock
is patched, so nothing sleeps. They also cover the two settings, which are read
from the environment once.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from py_identity_model.aio import token_validation as aio_tv
from py_identity_model.core.config import Config, ConfigError, MappingSource
from py_identity_model.core.jwks_cache import (
    DEFAULT_JWKS_REFRESH_BACKOFF_BASE_SECONDS,
    DEFAULT_JWKS_REFRESH_MAX_RETRIES,
    MAX_JWKS_REFRESH_BACKOFF_SECONDS,
    MAX_JWKS_REFRESH_MAX_RETRIES,
    JwksCacheEntry,
    JwksRefreshFailure,
    _reset_env_for_testing,
    forget_refresh_failure,
    get_jwks_refresh_backoff_base,
    get_jwks_refresh_max_retries,
    jwks_entry_replaced,
    record_refresh_failure,
    refresh_backoff_delay,
    shared_refresh_failure,
)
from py_identity_model.core.models import JwksResponse
from py_identity_model.sync import token_validation as sync_tv


if TYPE_CHECKING:
    from collections.abc import Iterator


pytestmark = pytest.mark.unit


KEY = "https://op.example/jwks"
OTHER_KEY = "https://other.example/jwks"
NOW = 1000.0
HALF_JITTER = 0.5
# The default base, 1 second, plus half of HALF_JITTER.
JITTERED_FIRST_DELAY = 1.25
SECOND = 2
# The second step, 2 seconds, plus half of HALF_JITTER.
JITTERED_SECOND_DELAY = 2.5


BACKOFF_BASE = "JWKS_REFRESH_BACKOFF_BASE"
MAX_RETRIES = "JWKS_REFRESH_MAX_RETRIES"
COOLDOWN = "KID_MISS_REFRESH_COOLDOWN"


@pytest.fixture(autouse=True)
def _fresh_settings(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Each test starts from the defaults and leaves nothing remembered."""
    for name in (BACKOFF_BASE, MAX_RETRIES, COOLDOWN, "JWKS_CACHE_MAX_ENTRIES"):
        monkeypatch.delenv(name, raising=False)
    _reset_env_for_testing()
    yield
    _reset_env_for_testing()


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> list[float]:
    """``time.monotonic()`` returns the one value held here, ``NOW`` at first."""
    now = [NOW]
    monkeypatch.setattr("time.monotonic", lambda: now[0])
    return now


def _failed_response() -> JwksResponse:
    return JwksResponse(is_successful=False, error="unavailable")


def _delays(count: int, jitter: float = 0.0) -> list[float]:
    return [refresh_backoff_delay(n, jitter) for n in range(1, count + 1)]


def _failure(retry_at: float) -> JwksRefreshFailure:
    return JwksRefreshFailure(
        response=_failed_response(), consecutive=1, retry_at=retry_at
    )


def test_backoff_doubles_then_uses_cooldown():
    assert _delays(5) == [1.0, 2.0, 4.0, 5.0, 5.0]


def test_backoff_never_drops_below_last_step(monkeypatch):
    monkeypatch.setenv(BACKOFF_BASE, "10.0")
    monkeypatch.setenv(COOLDOWN, "5.0")
    assert _delays(4) == [10.0, 20.0, 40.0, 40.0]


def test_backoff_is_capped_at_120(monkeypatch):
    monkeypatch.setenv(BACKOFF_BASE, "100.0")
    assert _delays(4) == [100.0, 120.0, 120.0, 120.0]


def test_jitter_adds_up_to_half():
    delay = refresh_backoff_delay(1, HALF_JITTER)
    assert delay == JITTERED_FIRST_DELAY


def test_zero_max_retries_waits_the_cooldown(monkeypatch):
    monkeypatch.setenv(MAX_RETRIES, "0")
    assert _delays(3) == [5.0, 5.0, 5.0]


def test_zero_max_retries_waits_a_cooldown_below_one_second(monkeypatch):
    monkeypatch.setenv(MAX_RETRIES, "0")
    monkeypatch.setenv(COOLDOWN, "0.5")
    assert _delays(3) == [0.5, 0.5, 0.5]


def test_zero_base_and_zero_cooldown_never_waits(monkeypatch):
    monkeypatch.setenv(BACKOFF_BASE, "0.0")
    monkeypatch.setenv(COOLDOWN, "0.0")
    assert _delays(5, jitter=0.5) == [0.0] * 5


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
    record_refresh_failure(failures, KEY, failed, 0.0)
    assert shared_refresh_failure(failures[KEY], failures[KEY], clock[0]) is failed
    assert shared_refresh_failure(failures.get(OTHER_KEY), None, NOW) is None


def test_record_counts_consecutive_failures(clock: list[float]):
    failures: dict = {}
    first, second = _failed_response(), _failed_response()

    record_refresh_failure(failures, KEY, first, 0.0)
    assert failures[KEY] == JwksRefreshFailure(first, 1, NOW + 1.0)

    clock[0] = NOW + 10
    record_refresh_failure(failures, KEY, second, HALF_JITTER)
    assert failures[KEY].response is second
    assert failures[KEY].consecutive == SECOND
    assert failures[KEY].retry_at == NOW + 10 + JITTERED_SECOND_DELAY


def test_record_drops_oldest_above_max_entries(monkeypatch):
    failures: dict = {}
    monkeypatch.setenv("JWKS_CACHE_MAX_ENTRIES", "2")
    third = "https://third.example/jwks"

    # KEY is recorded again, so OTHER_KEY is the oldest when the third arrives.
    for cache_key in (KEY, OTHER_KEY, KEY, third):
        record_refresh_failure(failures, cache_key, _failed_response(), 0.0)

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
    sync_tv._jwks_refresh_failures[KEY] = _failure(retry_at=NOW)
    sync_tv.clear_jwks_cache()
    assert sync_tv._jwks_refresh_failures == {}


async def test_async_clear_jwks_cache_forgets_failures():
    aio_tv._jwks_refresh_failures[KEY] = _failure(retry_at=NOW)
    await aio_tv.clear_jwks_cache()
    assert aio_tv._jwks_refresh_failures == {}


def test_settings_default_when_unset():
    assert get_jwks_refresh_backoff_base() == DEFAULT_JWKS_REFRESH_BACKOFF_BASE_SECONDS
    assert get_jwks_refresh_max_retries() == DEFAULT_JWKS_REFRESH_MAX_RETRIES


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("2.5", 2.5),
        ("0", 0.0),
        ("-1", 0.0),
        ("120", MAX_JWKS_REFRESH_BACKOFF_SECONDS),
        ("121", MAX_JWKS_REFRESH_BACKOFF_SECONDS),
        ("", DEFAULT_JWKS_REFRESH_BACKOFF_BASE_SECONDS),
        ("1s", DEFAULT_JWKS_REFRESH_BACKOFF_BASE_SECONDS),
        ("nan", DEFAULT_JWKS_REFRESH_BACKOFF_BASE_SECONDS),
        ("inf", DEFAULT_JWKS_REFRESH_BACKOFF_BASE_SECONDS),
    ],
)
def test_backoff_base_from_environment(monkeypatch, raw, expected):
    monkeypatch.setenv(BACKOFF_BASE, raw)
    assert get_jwks_refresh_backoff_base() == expected


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("5", 5),
        ("0", 0),
        ("-1", 0),
        ("10", MAX_JWKS_REFRESH_MAX_RETRIES),
        ("11", MAX_JWKS_REFRESH_MAX_RETRIES),
        ("", DEFAULT_JWKS_REFRESH_MAX_RETRIES),
        ("many", DEFAULT_JWKS_REFRESH_MAX_RETRIES),
        ("2.5", DEFAULT_JWKS_REFRESH_MAX_RETRIES),
        ("nan", DEFAULT_JWKS_REFRESH_MAX_RETRIES),
    ],
)
def test_max_retries_from_environment(monkeypatch, raw, expected):
    monkeypatch.setenv(MAX_RETRIES, raw)
    assert get_jwks_refresh_max_retries() == expected


@pytest.mark.parametrize(
    ("raw", "warnings"),
    [
        ("5", []),
        (
            "many",
            ["Invalid JWKS_REFRESH_MAX_RETRIES='many'; falling back to default 3"],
        ),
        ("11", ["Clamped JWKS_REFRESH_MAX_RETRIES=11 to [0, 10]"]),
    ],
)
def test_max_retries_warns_when_the_value_is_not_used(
    monkeypatch, caplog, raw, warnings
):
    monkeypatch.setenv(MAX_RETRIES, raw)
    with caplog.at_level("WARNING", logger="py_identity_model"):
        get_jwks_refresh_max_retries()
    assert [record.getMessage() for record in caplog.records] == warnings


def test_settings_are_read_once(monkeypatch):
    before = (get_jwks_refresh_backoff_base(), get_jwks_refresh_max_retries())
    monkeypatch.setenv(BACKOFF_BASE, "7")
    monkeypatch.setenv(MAX_RETRIES, "7")
    assert (get_jwks_refresh_backoff_base(), get_jwks_refresh_max_retries()) == before
    _reset_env_for_testing()
    assert (get_jwks_refresh_backoff_base(), get_jwks_refresh_max_retries()) == (7, 7)


def test_strict_config_reads_the_settings_from_the_environment(monkeypatch):
    monkeypatch.setenv(BACKOFF_BASE, "120")
    monkeypatch.setenv(MAX_RETRIES, "10")
    config = Config.from_env()
    assert config.jwks_refresh_backoff_base == MAX_JWKS_REFRESH_BACKOFF_SECONDS
    assert config.jwks_refresh_max_retries == MAX_JWKS_REFRESH_MAX_RETRIES


@pytest.mark.parametrize(
    ("key", "raw"),
    [
        ("jwks.refresh_backoff_base", "-0.1"),
        ("jwks.refresh_backoff_base", "120.1"),
        ("jwks.refresh_max_retries", "-1"),
        ("jwks.refresh_max_retries", "11"),
        ("jwks.refresh_max_retries", "2.5"),
    ],
)
def test_strict_config_rejects_out_of_range_settings(key, raw):
    with pytest.raises(ConfigError) as refused:
        Config.build(sources=[MappingSource({key: raw})], env=False)
    assert [issue.keys for issue in refused.value.issues] == [(key,)]
