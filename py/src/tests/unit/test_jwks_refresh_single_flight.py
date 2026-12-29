"""A burst of bad tokens downloads the signing keys once (sync validator).

An unknown ``kid`` or a bad signature forces a JWKS download, and an
unauthenticated caller can cause either. These tests count downloads: one per
burst whether the provider answers or fails, then none until the cooldown or
the backoff has passed. They also pin that a good token is not refused because
of someone else's refresh.

Burst tests hold the first download open until every token waits for the fetch
lock, and the other orderings are forced the same way or by calling the steps
directly, so no result depends on how the threads happen to interleave.
"""

from __future__ import annotations

from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import threading
from typing import TYPE_CHECKING, NamedTuple

import httpx
import pytest

from py_identity_model import TokenValidationConfig
from py_identity_model.core.discovery_policy import DiscoveryPolicy
from py_identity_model.core.jwks_cache import _reset_env_for_testing
from py_identity_model.exceptions import (
    SignatureVerificationException,
    TokenValidationException,
)
from py_identity_model.sync import token_validation as sync_tv

from ..constants import DISCO_URL, ISSUER
from ..token_validation_helpers import (
    DISCO_RESPONSE_WITH_JWKS,
    generate_rsa_keypair,
    sign_jwt,
)


if TYPE_CHECKING:
    from collections.abc import Callable, Iterator

    from py_identity_model.core.models import JwksResponse


pytestmark = pytest.mark.unit


JWKS_URL = DISCO_RESPONSE_WITH_JWKS["jwks_uri"]
CONFIG = TokenValidationConfig(perform_disco=True, audience=None, issuer=ISSUER)
BURST = 25
# Bounds a broken test only; no assertion depends on it.
DEADLOCK_TIMEOUT = 30
START = 1000.0
SECOND_KID = "second-key"
# Seconds a test lets pass without leaving the default 5 second cooldown.
WITHIN_COOLDOWN = 4


class SigningKey(NamedTuple):
    jwk: dict
    pem: bytes

    def token(self) -> str:
        return sign_jwt(
            self.pem, {"sub": "user", "iss": ISSUER}, headers={"kid": self.jwk["kid"]}
        )


def _signing_key(kid: str) -> SigningKey:
    jwk, pem = generate_rsa_keypair()
    return SigningKey({**jwk, "kid": kid}, pem)


OLD_KEY = _signing_key("first-key")
# A rotation publishes one of these: under a new kid, or under the old one.
NEW_KID_KEY = _signing_key(SECOND_KID)
SAME_KID_KEY = _signing_key("first-key")
OTHER_PEM = _signing_key("unpublished").pem

# Until a rotation publishes them, these tokens are an unknown kid and a bad
# signature: the two ways a token forces a refresh.
UNKNOWN_KID_TOKEN = NEW_KID_KEY.token()
BAD_SIGNATURE_TOKEN = SAME_KID_KEY.token()
GOOD_TOKEN = OLD_KEY.token()
# Once a rotation publishes the new kid, this token names it but does not verify.
NEW_KID_BAD_SIGNATURE_TOKEN = SigningKey(NEW_KID_KEY.jwk, SAME_KID_KEY.pem).token()

# An absorbed rotation clears the cooldown so that a second one can refresh,
# which leaves the first bad token after it one more download.
DOWNLOADS_PER_ROTATION = 2

BOTH_ROTATIONS = pytest.mark.parametrize(
    "new_key", [NEW_KID_KEY, SAME_KID_KEY], ids=["unknown_kid", "bad_signature"]
)

BOTH_BAD_TOKENS = pytest.mark.parametrize(
    ("token", "refused_with"),
    [
        (UNKNOWN_KID_TOKEN, TokenValidationException),
        (BAD_SIGNATURE_TOKEN, SignatureVerificationException),
    ],
    ids=["unknown_kid", "bad_signature"],
)


class Provider:
    """An OP whose key endpoint counts its requests and can fail with a 404
    or answer with an empty key set.

    The client does not retry a 404, so one failed download is one request.
    """

    def __init__(self) -> None:
        self.key = OLD_KEY
        self.failing = False
        self.empty = False
        self.downloads = 0
        self.before_answer: Callable[[], object] = lambda: None
        self._count_lock = threading.Lock()

    def __call__(self, request: httpx.Request) -> httpx.Response:
        if str(request.url) != JWKS_URL:
            return httpx.Response(200, json=DISCO_RESPONSE_WITH_JWKS)
        with self._count_lock:
            self.downloads += 1
        self.before_answer()
        if self.failing:
            return httpx.Response(404)
        keys = [] if self.empty else [self.key.jwk]
        return httpx.Response(200, json={"keys": keys})


class Rig:
    """A provider behind the default client, with one good token's keys cached."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.provider = Provider()
        self.client = httpx.Client(transport=httpx.MockTransport(self.provider))
        for module in ("discovery", "jwks"):
            monkeypatch.setattr(
                f"py_identity_model.sync.{module}.get_http_client", lambda: self.client
            )
        sync_tv.clear_discovery_cache()
        sync_tv.clear_jwks_cache()
        self.validate(GOOD_TOKEN)
        self.provider.downloads = 0

    def close(self) -> None:
        self.client.close()
        sync_tv.clear_discovery_cache()
        sync_tv.clear_jwks_cache()

    def validate(self, token: str) -> dict:
        return sync_tv.validate_token(token, CONFIG, DISCO_URL)

    def outcome(self, token: str) -> type[Exception] | None:
        """The exception type *token* fails with, or ``None`` if it validates."""
        try:
            self.validate(token)
        except Exception as exc:
            return type(exc)
        return None

    def cached_response(self) -> JwksResponse:
        return sync_tv._jwks_cache[JWKS_URL].response

    def read_old_keys(self, monkeypatch: pytest.MonkeyPatch) -> list[bool]:
        """Have each token read the key set cached now, as if it had just missed
        a rotation, while the returned flag is set."""
        enabled = [True]
        old = self.cached_response()
        read_current = sync_tv._get_cached_jwks
        monkeypatch.setattr(
            sync_tv,
            "_get_cached_jwks",
            lambda *args: old if enabled[0] else read_current(*args),
        )
        return enabled

    def refresh(self) -> JwksResponse:
        """Another caller's refresh, stopped before that caller's bookkeeping."""
        response, _ = sync_tv._refresh_jwks(
            JWKS_URL,
            DiscoveryPolicy(),
            stale_response=self.cached_response(),
        )
        return response


@pytest.fixture(autouse=True)
def _fresh_settings() -> Iterator[None]:
    """Forget the settings read from the environment before and after a test."""
    _reset_env_for_testing()
    yield
    _reset_env_for_testing()


def configure(
    monkeypatch: pytest.MonkeyPatch, *, base: str, cooldown: str, retries: str = "3"
) -> None:
    """Set the refresh settings the way an operator does."""
    monkeypatch.setenv("JWKS_REFRESH_BACKOFF_BASE", base)
    monkeypatch.setenv("JWKS_REFRESH_MAX_RETRIES", retries)
    monkeypatch.setenv("KID_MISS_REFRESH_COOLDOWN", cooldown)
    _reset_env_for_testing()


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> list[float]:
    """``time.monotonic()`` returns the one value held here; no jitter."""
    now = [START]
    monkeypatch.setattr("time.monotonic", lambda: now[0])
    monkeypatch.setattr(sync_tv, "refresh_jitter", lambda: 0.0, raising=False)
    return now


@pytest.fixture
def rig(monkeypatch: pytest.MonkeyPatch) -> Iterator[Rig]:
    built = Rig(monkeypatch)
    yield built
    built.close()


@pytest.fixture
def clocked_rig(clock: list[float], monkeypatch: pytest.MonkeyPatch) -> Iterator[Rig]:
    """A rig warmed at ``START``, with the clock then moved past that instant."""
    built = Rig(monkeypatch)
    clock[0] = START + 10
    yield built
    built.close()


def _signal_fetch_lock_waiters(
    monkeypatch: pytest.MonkeyPatch, count: int
) -> threading.Event:
    """An event set once *count* callers have asked for the JWKS fetch lock."""
    fetch_lock = sync_tv._get_jwks_fetch_lock
    arrived = threading.Event()
    arrivals: list[None] = []

    def counting_fetch_lock(jwks_uri):
        arrivals.append(None)
        if len(arrivals) >= count:
            arrived.set()
        return fetch_lock(jwks_uri)

    monkeypatch.setattr(sync_tv, "_get_jwks_fetch_lock", counting_fetch_lock)
    return arrived


def _burst(rig: Rig, monkeypatch: pytest.MonkeyPatch, token: str) -> Counter:
    """Validate *token* on ``BURST`` threads and count the outcomes."""
    all_waiting = _signal_fetch_lock_waiters(monkeypatch, BURST)
    rig.provider.before_answer = lambda: all_waiting.wait(DEADLOCK_TIMEOUT)
    barrier = threading.Barrier(BURST)

    def validate() -> type[Exception] | None:
        barrier.wait(DEADLOCK_TIMEOUT)
        return rig.outcome(token)

    with ThreadPoolExecutor(BURST) as pool:
        futures = [pool.submit(validate) for _ in range(BURST)]
        outcomes = Counter(future.result() for future in futures)
    assert all_waiting.is_set()
    return outcomes


def _download_times(rig: Rig, clock: list[float], until: float) -> list[float]:
    """Send a bad token every half second; the offsets at which it downloaded."""
    began = clock[0]
    times = []
    for half_seconds in range(int(until * 2) + 1):
        offset = half_seconds / 2
        clock[0] = began + offset
        before = rig.provider.downloads
        assert rig.outcome(UNKNOWN_KID_TOKEN) is TokenValidationException
        if rig.provider.downloads > before:
            times.append(offset)
    return times


class TestBurst:
    def test_unknown_kid_burst_downloads_once(self, rig, monkeypatch):
        outcomes = _burst(rig, monkeypatch, UNKNOWN_KID_TOKEN)
        assert rig.provider.downloads == 1
        assert outcomes == {TokenValidationException: BURST}

    def test_bad_signature_burst_downloads_once(self, rig, monkeypatch):
        outcomes = _burst(rig, monkeypatch, BAD_SIGNATURE_TOKEN)
        assert rig.provider.downloads == 1
        assert outcomes == {SignatureVerificationException: BURST}

    def test_unknown_kid_burst_failing_server_downloads_once(
        self, clocked_rig, monkeypatch
    ):
        clocked_rig.provider.failing = True
        outcomes = _burst(clocked_rig, monkeypatch, UNKNOWN_KID_TOKEN)
        assert clocked_rig.provider.downloads == 1
        assert outcomes == {TokenValidationException: BURST}

        assert clocked_rig.outcome(UNKNOWN_KID_TOKEN) is TokenValidationException
        assert clocked_rig.provider.downloads == 1

    def test_bad_signature_burst_failing_server_downloads_once(
        self, clocked_rig, monkeypatch
    ):
        clocked_rig.provider.failing = True
        outcomes = _burst(clocked_rig, monkeypatch, BAD_SIGNATURE_TOKEN)
        assert clocked_rig.provider.downloads == 1
        assert outcomes == {TokenValidationException: BURST}

        late = clocked_rig.outcome(BAD_SIGNATURE_TOKEN)
        assert late is TokenValidationException
        assert clocked_rig.provider.downloads == 1

    @pytest.mark.parametrize(
        "token",
        [UNKNOWN_KID_TOKEN, BAD_SIGNATURE_TOKEN],
        ids=["unknown_kid", "bad_signature"],
    )
    def test_waiters_share_a_failure_even_with_no_backoff(self, monkeypatch, token):
        """Nothing but having waited for the failed download holds these back."""
        configure(monkeypatch, base="0", cooldown="0")
        rig = Rig(monkeypatch)
        rig.provider.failing = True
        outcomes = _burst(rig, monkeypatch, token)
        rig.close()
        assert rig.provider.downloads == 1
        assert outcomes == {TokenValidationException: BURST}

    def test_unknown_kid_burst_empty_key_set_downloads_once(
        self, clocked_rig, monkeypatch
    ):
        clocked_rig.provider.empty = True
        outcomes = _burst(clocked_rig, monkeypatch, UNKNOWN_KID_TOKEN)
        assert clocked_rig.provider.downloads == 1
        assert outcomes == {TokenValidationException: BURST}

        assert clocked_rig.outcome(UNKNOWN_KID_TOKEN) is TokenValidationException
        assert clocked_rig.provider.downloads == 1

    def test_bad_signature_burst_empty_key_set_downloads_once(
        self, clocked_rig, monkeypatch
    ):
        clocked_rig.provider.empty = True
        outcomes = _burst(clocked_rig, monkeypatch, BAD_SIGNATURE_TOKEN)
        assert clocked_rig.provider.downloads == 1
        assert outcomes == {SignatureVerificationException: BURST}

        late = clocked_rig.outcome(BAD_SIGNATURE_TOKEN)
        assert late is SignatureVerificationException
        assert clocked_rig.provider.downloads == 1

    @BOTH_BAD_TOKENS
    def test_empty_key_set_burst_shared_without_backoff(
        self, monkeypatch, token, refused_with
    ):
        configure(monkeypatch, base="0", cooldown="0")
        rig = Rig(monkeypatch)
        rig.provider.empty = True
        outcomes = _burst(rig, monkeypatch, token)
        rig.close()
        assert rig.provider.downloads == 1
        assert outcomes == {refused_with: BURST}

    def test_rotation_burst_with_bad_signatures(self, rig, monkeypatch):
        rig.provider.key = NEW_KID_KEY
        outcomes = _burst(rig, monkeypatch, NEW_KID_BAD_SIGNATURE_TOKEN)
        assert outcomes == {SignatureVerificationException: BURST}
        assert rig.provider.downloads == DOWNLOADS_PER_ROTATION

    def test_rotation_during_burst_new_kid(self, rig, monkeypatch):
        rig.provider.key = NEW_KID_KEY
        outcomes = _burst(rig, monkeypatch, NEW_KID_KEY.token())
        assert outcomes == {None: BURST}
        assert rig.provider.downloads == 1

    def test_rotation_during_burst_same_kid_new_key(self, rig, monkeypatch):
        rig.provider.key = SAME_KID_KEY
        outcomes = _burst(rig, monkeypatch, SAME_KID_KEY.token())
        assert outcomes == {None: BURST}
        assert rig.provider.downloads == 1


class TestBackoff:
    def test_failing_server_is_retried_on_the_backoff_schedule(
        self, clocked_rig, clock
    ):
        clocked_rig.provider.failing = True
        times = _download_times(clocked_rig, clock, until=17)
        assert times == [0, 1, 3, 7, 12, 17]

    def test_backoff_uses_the_configured_values(self, clock, monkeypatch):
        configure(monkeypatch, base="0.5", cooldown="2", retries="1")
        rig = Rig(monkeypatch)
        clock[0] = START + 10
        rig.provider.failing = True
        assert _download_times(rig, clock, until=2.5) == [0, 0.5, 2.5]
        rig.close()

    def test_successful_refresh_resets_the_backoff(self, clocked_rig, clock):
        clocked_rig.provider.failing = True
        assert _download_times(clocked_rig, clock, until=1) == [0, 1]

        # The third download succeeds and starts the 5 second cooldown.
        clock[0] += 2
        clocked_rig.provider.failing = False
        assert _download_times(clocked_rig, clock, until=0) == [0]

        clock[0] += 5
        clocked_rig.provider.failing = True
        assert _download_times(clocked_rig, clock, until=1) == [0, 1]

    def test_successful_cold_fetch_resets_the_backoff(self, clocked_rig, clock):
        clocked_rig.provider.failing = True
        assert _download_times(clocked_rig, clock, until=1) == [0, 1]

        # Evicted, so the next good token fetches the keys from cold.
        del sync_tv._jwks_cache[JWKS_URL]
        clocked_rig.provider.failing = False
        clocked_rig.validate(GOOD_TOKEN)

        # Still inside the wait the second failure set.
        clock[0] += 0.5
        clocked_rig.provider.failing = True
        assert _download_times(clocked_rig, clock, until=1) == [0, 1]

    @BOTH_ROTATIONS
    def test_recovers_after_backoff(self, clocked_rig, clock, new_key):
        clocked_rig.provider.failing = True
        assert clocked_rig.outcome(new_key.token()) is not None

        clock[0] += 1
        clocked_rig.provider.failing = False
        clocked_rig.provider.key = new_key
        clocked_rig.provider.downloads = 0
        clocked_rig.validate(new_key.token())
        assert clocked_rig.provider.downloads == 1

    def test_good_token_not_delayed_during_backoff(self, clocked_rig):
        clocked_rig.provider.failing = True
        clocked_rig.outcome(UNKNOWN_KID_TOKEN)
        clocked_rig.provider.downloads = 0
        clocked_rig.validate(GOOD_TOKEN)
        assert clocked_rig.provider.downloads == 0

    def test_empty_key_set_follows_the_backoff_schedule(self, clocked_rig, clock):
        clocked_rig.provider.empty = True
        times = _download_times(clocked_rig, clock, until=12)
        assert times == [0, 1, 3, 7, 12]

    def test_empty_then_failed_answers_count_together(self, clocked_rig, clock):
        clocked_rig.provider.empty = True
        clocked_rig.outcome(UNKNOWN_KID_TOKEN)
        clock[0] += 1
        clocked_rig.provider.failing = True
        clocked_rig.outcome(UNKNOWN_KID_TOKEN)

        failure = sync_tv._jwks_refresh_failures[JWKS_URL]
        assert not failure.response.is_successful
        assert (failure.consecutive, clocked_rig.provider.downloads) == (2, 2)

    def test_good_token_validates_while_empty_answers_back_off(self, clocked_rig):
        clocked_rig.provider.empty = True
        clocked_rig.outcome(UNKNOWN_KID_TOKEN)
        assert JWKS_URL in sync_tv._jwks_refresh_failures

        clocked_rig.provider.downloads = 0
        clocked_rig.validate(GOOD_TOKEN)
        assert clocked_rig.provider.downloads == 0

    def test_shared_empty_answer_with_entry_evicted(self, clocked_rig):
        clocked_rig.provider.empty = True
        retained = clocked_rig.cached_response()
        args = (JWKS_URL, DiscoveryPolicy())
        # The caller that downloaded, then one that shares its record.
        for _ in range(2):
            response, leave_cooldown = sync_tv._refresh_jwks(
                *args, stale_response=retained
            )
            assert response is retained
            assert leave_cooldown is True

        del sync_tv._jwks_cache[JWKS_URL]
        response, leave_cooldown = sync_tv._refresh_jwks(*args, stale_response=retained)
        recorded = sync_tv._jwks_refresh_failures[JWKS_URL]
        assert response is recorded.response
        assert response.is_successful
        assert not response.keys
        assert leave_cooldown is True
        assert clocked_rig.provider.downloads == 1

    def test_shared_failure_leaves_the_cooldown(self, clocked_rig):
        clocked_rig.provider.failing = True
        stale = clocked_rig.cached_response()
        args = (JWKS_URL, DiscoveryPolicy())
        failed, leave_cooldown = sync_tv._refresh_jwks(*args, stale_response=stale)
        assert leave_cooldown is False

        shared, leave_cooldown = sync_tv._refresh_jwks(*args, stale_response=stale)
        assert shared is failed
        assert leave_cooldown is True
        assert clocked_rig.provider.downloads == 1

    @pytest.mark.usefixtures("clocked_rig")
    def test_scheme_rejected_refresh_is_not_recorded(self):
        response, _ = sync_tv._refresh_jwks(
            "http://op.example/jwks",
            DiscoveryPolicy(),
        )
        assert not response.is_successful
        assert sync_tv._jwks_refresh_failures == {}


class TestRefreshByAnotherCaller:
    def test_token_checked_against_old_keys_uses_new_keys_unknown_kid(
        self, clocked_rig, monkeypatch
    ):
        rig = clocked_rig
        rig.provider.key = NEW_KID_KEY
        read_header = sync_tv.extract_jwt_header_fields

        # Runs after the token's key set is read and before its cooldown gate.
        def refresh_then_read_header(token):
            if rig.provider.downloads == 0:
                rig.refresh()
            return read_header(token)

        monkeypatch.setattr(
            sync_tv, "extract_jwt_header_fields", refresh_then_read_header
        )
        rig.validate(NEW_KID_KEY.token())
        assert rig.provider.downloads == 1

    def test_token_checked_against_old_keys_uses_new_keys_bad_signature(
        self, clocked_rig
    ):
        rig = clocked_rig
        token = SAME_KID_KEY.token()
        _, _, disco, checked = sync_tv._discover_and_resolve_key(
            token, DISCO_URL, None, DiscoveryPolicy()
        )
        rig.provider.key = SAME_KID_KEY
        rig.refresh()
        assert JWKS_URL in sync_tv._kid_miss_last_attempt

        claims = sync_tv._retry_with_refreshed_jwks(
            token, CONFIG, disco, stale_response=checked
        )
        assert claims["sub"] == "user"
        assert rig.provider.downloads == 1

    @pytest.mark.parametrize("pause", ["before_stamp", "after_stamp"])
    @BOTH_ROTATIONS
    def test_good_token_at_the_gate_while_a_refresh_stamps(
        self, clocked_rig, monkeypatch, new_key, pause
    ):
        """A token checked against the old keys validates, whether its gate runs
        between the refresh's store and its stamp or just after the stamp."""
        rig = clocked_rig
        rig.provider.key = new_key
        main_thread = threading.current_thread()
        at_gate, open_gate = threading.Event(), threading.Event()
        # The refresh asks for the fetch lock first, then the token past its gate.
        gate_decided = _signal_fetch_lock_waiters(monkeypatch, 2)
        gate = sync_tv._may_refresh_jwks

        def held_gate(*args):
            at_gate.set()
            assert open_gate.wait(DEADLOCK_TIMEOUT)
            return gate(*args)

        def run_gate():
            open_gate.set()
            assert gate_decided.wait(DEADLOCK_TIMEOUT)

        class PausingStamps(dict):
            def __setitem__(self, uri, stamp):
                paused = threading.current_thread() is main_thread
                if paused and pause == "before_stamp":
                    run_gate()
                super().__setitem__(uri, stamp)
                if paused and pause == "after_stamp":
                    run_gate()

        monkeypatch.setattr(sync_tv, "_may_refresh_jwks", held_gate)
        monkeypatch.setattr(sync_tv, "_kid_miss_last_attempt", PausingStamps())
        with ThreadPoolExecutor(1) as pool:
            token = pool.submit(rig.outcome, new_key.token())
            token.add_done_callback(lambda _: gate_decided.set())
            assert at_gate.wait(DEADLOCK_TIMEOUT)
            rig.refresh()
            assert token.result(DEADLOCK_TIMEOUT) is None
        assert rig.provider.downloads == 1

    def test_gate_reads_the_cooldown_before_the_entry(
        self, clocked_rig, clock, monkeypatch
    ):
        """A refresh that lands between the gate's two reads is still seen."""
        rig = clocked_rig
        rig.refresh()  # starts the cooldown
        clock[0] += 1
        read_cooldown = sync_tv.should_attempt_kid_miss_refresh

        def read_cooldown_then_rotate(*args, **kwargs):
            allowed = read_cooldown(*args, **kwargs)
            rig.provider.key = NEW_KID_KEY
            rig.refresh()
            return allowed

        monkeypatch.setattr(
            sync_tv, "should_attempt_kid_miss_refresh", read_cooldown_then_rotate
        )
        rig.validate(NEW_KID_KEY.token())

    @BOTH_ROTATIONS
    def test_good_token_whose_replacement_was_evicted(
        self, clocked_rig, clock, monkeypatch, new_key
    ):
        """The gate lets a token through when no key set is cached any more."""
        rig = clocked_rig
        rig.read_old_keys(monkeypatch)
        rig.provider.key = new_key
        rig.refresh()
        clock[0] += 1
        del sync_tv._jwks_cache[JWKS_URL]
        assert JWKS_URL in sync_tv._kid_miss_last_attempt

        rig.provider.downloads = 0
        rig.validate(new_key.token())
        assert rig.provider.downloads == 1

    def test_late_tokens_with_new_kid_and_bad_signature(
        self, clocked_rig, clock, monkeypatch
    ):
        """All read the old keys, then proceed one at a time."""
        rig = clocked_rig
        rig.read_old_keys(monkeypatch)
        rig.provider.key = NEW_KID_KEY
        for _ in range(BURST):
            outcome = rig.outcome(NEW_KID_BAD_SIGNATURE_TOKEN)
            assert outcome is SignatureVerificationException
            clock[0] += WITHIN_COOLDOWN / BURST
        assert rig.provider.downloads == DOWNLOADS_PER_ROTATION

    @BOTH_ROTATIONS
    def test_late_good_tokens_do_not_clear_the_cooldown(
        self, clocked_rig, clock, monkeypatch, new_key
    ):
        """Rotated tokens that read the old keys, each followed by a bad one."""
        rig = clocked_rig
        reads_old_keys = rig.read_old_keys(monkeypatch)
        rig.provider.key = new_key
        bad_token = SigningKey(new_key.jwk, OTHER_PEM).token()
        for _ in range(BURST):
            reads_old_keys[0] = True
            rig.validate(new_key.token())
            clock[0] += WITHIN_COOLDOWN / BURST / 2
            reads_old_keys[0] = False
            assert rig.outcome(bad_token) is SignatureVerificationException
            clock[0] += WITHIN_COOLDOWN / BURST / 2
        assert rig.provider.downloads == DOWNLOADS_PER_ROTATION

    def test_late_bad_signature_token_does_not_download_again(self, clocked_rig, clock):
        clocked_rig.refresh()
        assert JWKS_URL in sync_tv._kid_miss_last_attempt
        # Past the instant the entry was cached, so only the cooldown holds it back.
        clock[0] += 1

        clocked_rig.provider.downloads = 0
        outcome = clocked_rig.outcome(BAD_SIGNATURE_TOKEN)
        assert outcome is SignatureVerificationException
        assert clocked_rig.provider.downloads == 0

    def test_entry_cached_at_the_same_instant_is_shared(self, clocked_rig, clock):
        """Even a caller that names no stale key set takes an entry this new."""
        clocked_rig.refresh()
        assert sync_tv._jwks_cache[JWKS_URL].cached_at == clock[0]

        response, leave_cooldown = sync_tv._refresh_jwks(JWKS_URL)
        assert response is clocked_rig.cached_response()
        assert leave_cooldown is True
        assert clocked_rig.provider.downloads == 1

    def test_evicted_entry_while_waiting_downloads(self, clocked_rig, monkeypatch):
        rig = clocked_rig
        fetch_lock = sync_tv._get_jwks_fetch_lock(JWKS_URL)
        waiting = _signal_fetch_lock_waiters(monkeypatch, 1)
        with ThreadPoolExecutor(1) as pool:
            with fetch_lock:
                refreshed = pool.submit(rig.refresh)
                assert waiting.wait(DEADLOCK_TIMEOUT)
                del sync_tv._jwks_cache[JWKS_URL]
            assert refreshed.result(DEADLOCK_TIMEOUT).is_successful
        assert rig.provider.downloads == 1
        assert JWKS_URL in sync_tv._jwks_cache
