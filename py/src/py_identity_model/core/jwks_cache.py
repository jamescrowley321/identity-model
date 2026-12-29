"""
JWKS and discovery cache TTL configuration and cache entry logic.

This module provides TTL-based caching for JWKS and discovery responses,
supporting automatic cache expiry and forced refresh on key rotation (RFC 7517 §5).

JWKS TTL resolution order:
1. ``Cache-Control: max-age=N`` from the provider's JWKS HTTP response
2. ``CacheConfig.jwks_cache_ttl`` (default: 3600, 1 hour)

Discovery TTL resolution order:
1. ``Cache-Control: max-age=N`` from the provider's discovery HTTP response
2. ``CacheConfig.discovery_cache_ttl`` (default: 3600, 1 hour)

Cache size, the kid-miss cooldown and the refresh backoff also come from the
validation cache's
:class:`~py_identity_model.core.config.CacheConfig`. The backoff applies to
forced refreshes that fail or return an empty key set. Nothing here reads the
environment.

Cached documents are keyed by the fetching client's
:class:`~py_identity_model.core.trust_scope.TrustScope` as well as their
address, so a client never reads a document another client fetched over a
transport it does not trust. The kid-miss cooldown is keyed by ``jwks_uri``
alone and shared by every scope (#945).

The provider's cache header is preferred because providers set ``max-age``
based on their key rotation schedule (e.g., Google uses ``max-age=19800``).
"""

from __future__ import annotations

from dataclasses import dataclass, field
import json
import os
import re
import secrets
import threading
import time
from typing import TYPE_CHECKING

from ..exceptions import KeyAlgorithmMismatchException
from ..logging_config import logger


if TYPE_CHECKING:
    from collections import OrderedDict

    from ..core.config import CacheConfig
    from ..core.models import DiscoveryDocumentResponse, JwksResponse
    from ..core.trust_scope import TrustScope

    # (trust scope, jwks_uri) and (trust scope, address, policy.cache_key()).
    JwksCacheKey = tuple[TrustScope, str]
    DiscoCacheKey = tuple[TrustScope, str, tuple]

# 1 hour: without a provider max-age, a key the provider pulls stops
# validating within the hour (#953). Was 24 hours before 5.0.
DEFAULT_JWKS_CACHE_TTL_SECONDS: float = 3600.0
DEFAULT_DISCO_CACHE_TTL_SECONDS: float = 3600.0  # 1 hour
MIN_CACHE_TTL_SECONDS: float = 60.0
MAX_CACHE_TTL_SECONDS: float = 86400.0

# Cooldown bounds. 0 is permitted as an explicit opt-out for environments that
# accept the DoS amplification risk in exchange for instant rotation. 3600s
# (1h) is a soft ceiling — beyond that, rotation latency exceeds the documented
# expectation that a real key rotation propagates "within one cooldown window."
MIN_KID_MISS_COOLDOWN_SECONDS: float = 0.0
MAX_KID_MISS_COOLDOWN_SECONDS: float = 3600.0

# Minimum gap between forced JWKS refreshes for the *same* jwks_uri when the
# incoming JWT's kid is not in the cached set. Bounds the DoS amplification
# factor an unauthenticated attacker can drive by spamming JWTs with random
# kids: under sustained load at most ⌈window / cooldown⌉ requests reach the
# upstream JWKS endpoint per window. The cached keys remain usable inside the
# window — the cooldown only short-circuits the refresh attempt, not the
# lookup, so legitimate already-cached kids continue to validate normally.
# Mirrors Microsoft IdentityModel's RefreshInterval (default 5 minutes) and
# Auth0's node-jwks-rsa rateLimit (default 10 req/min); 5s is the conservative
# floor between those two — small enough that a real rotation propagates
# within one cooldown window per process.
DEFAULT_KID_MISS_REFRESH_COOLDOWN_SECONDS: float = 5.0

# Backoff between forced JWKS downloads for one cache key while they keep
# failing or returning an empty key set: the wait doubles from the base for up
# to ``jwks_refresh_max_retries`` failures in a row, then settles at the
# longer of the kid-miss cooldown and the last step. No step exceeds the
# maximum.
DEFAULT_JWKS_REFRESH_BACKOFF_BASE_SECONDS: float = 1.0
MIN_JWKS_REFRESH_BACKOFF_BASE_SECONDS: float = 0.0
MAX_JWKS_REFRESH_BACKOFF_SECONDS: float = 120.0
DEFAULT_JWKS_REFRESH_MAX_RETRIES: int = 3
MAX_JWKS_REFRESH_MAX_RETRIES: int = 10

# Caps the number of distinct (trust scope, jwks_uri) or (trust scope,
# disco_address, policy) entries each of a validation cache's two caches holds
# (``CacheConfig.cache_max_entries``).
# Bounds an unbounded-growth attack where attacker-controlled discovery
# addresses (multi-tenant gateways, attacker-supplied issuer headers) accumulate cache entries forever — at
# ~5KB per DiscoveryDocumentResponse, a few thousand unique entries is tens
# of MB of memory leak. Default 64 covers any realistic multi-IdP deployment
# while keeping worst-case memory bounded. Eviction is LRU by access order:
# the cache is an ``OrderedDict`` whose entries are moved to the end on every
# read hit (see ``touch_cache_entry``) and on every write, so the least
# *recently used* entry sorts first and is evicted first. FIFO would let an
# attacker who controls the discovery address (multi-tenant gateway,
# attacker-supplied issuer header) evict a legitimately-hot JWKS entry merely
# by reading distinct addresses in insertion order (issue #397).
DEFAULT_MAX_CACHE_ENTRIES: int = 64

_MAX_AGE_RE = re.compile(r"max-age=(\d+)", re.IGNORECASE)
_NO_STORE_RE = re.compile(r"\bno-store\b", re.IGNORECASE)
_NO_CACHE_RE = re.compile(r"\bno-cache\b", re.IGNORECASE)


# Serializes ALL structural mutation of every validation cache's JWKS and discovery
# ``OrderedDict``s — the read-hit reorder (:func:`touch_cache_entry`), the write
# reinsert/pop (:func:`apply_jwks_cache_outcome` / :func:`apply_disco_cache_outcome`),
# and the eviction scan (:func:`_enforce_size_limit`) — against each other.
#
# A single *process-wide* lock is used deliberately rather than the callers'
# per-domain locks: the sync path guards writes with a per-cache
# ``threading.Lock`` while the async path uses a lock keyed per event loop, and
# one validation cache's dicts are shared by every thread and loop using it. A per-loop async lock
# cannot serialize a mutation on loop A against the eviction scan on loop B (nor
# against a sync thread), so without this lock a read-hit ``move_to_end`` or a
# write reinsert on one loop could race ``next(iter(cache))``/``pop`` on another
# — evicting the wrong (possibly hot) entry or raising ``RuntimeError:
# OrderedDict mutated during iteration``, and a concurrent write ``pop`` could
# turn a read-hit ``move_to_end`` into a ``KeyError``. Holding this lock around
# every structural mutation closes those cross-loop/cross-thread races (#397).
#
# It is reentrant so a write can hold it across its reinsert *and* the nested
# :func:`_enforce_size_limit` call. It is always acquired last (inside any
# caller-held write lock), never wraps I/O, and guards only O(1)/O(overflow)
# dict operations, so it adds no deadlock risk and negligible contention.
class _ForkSafeRLock:
    """A reentrant lock that a forked child gets fresh.

    A parent thread may hold the lock at the moment of the fork; the child
    would inherit it held, with no thread left to release it. The lock is
    replaced in the child after ``os.fork()``. The child's default caches are
    rebuilt too (see ``core.process_local``), so nothing it uses depends on
    the parent's lock.
    """

    def __init__(self) -> None:
        self._lock = threading.RLock()
        if hasattr(os, "register_at_fork"):
            os.register_at_fork(after_in_child=self._reset)

    def _reset(self) -> None:
        self._lock = threading.RLock()

    def __enter__(self) -> bool:
        return self._lock.acquire()

    def __exit__(self, *exc_info: object) -> None:
        self._lock.release()


_CACHE_STRUCTURE_LOCK = _ForkSafeRLock()


def touch_cache_entry(cache: OrderedDict, key: object) -> None:
    """Refresh an entry's LRU recency by moving it to the end (most-recent).

    Called on read cache hits so a fresh lookup counts as "recently used" and
    is therefore evicted last. ``next(iter(cache))`` in :func:`_enforce_size_limit`
    then always points at the *least recently used* entry rather than the
    least recently *inserted* one — the FIFO→LRU switch that closes #397.

    No-op when ``key`` is absent: the entry may have been evicted between the
    lock-free ``.get()`` on the read hot-path and this call, so ``move_to_end``
    would otherwise raise ``KeyError``.

    Self-serializing: the reorder runs under the process-wide
    ``_CACHE_STRUCTURE_LOCK`` so it cannot race :func:`_enforce_size_limit`'s
    eviction iteration on any thread or event loop. Callers therefore need not
    (and should not) hold a write lock solely to call this — that would only add
    contention to the read hot-path.
    """
    with _CACHE_STRUCTURE_LOCK:
        if key in cache:
            cache.move_to_end(key)


def clear_cache_locked(cache: dict) -> None:
    """Empty a shared cache under ``_CACHE_STRUCTURE_LOCK``.

    ``clear_jwks_cache`` / ``clear_discovery_cache`` hold their per-domain write
    lock, but that lock is per-event-loop on the async side while the
    cache is shared by every loop and thread — so it does not serialize the structural ``clear()`` against
    a read-hit :func:`touch_cache_entry` or the eviction scan in
    :func:`_enforce_size_limit` running on another loop/thread. Routing the
    ``clear()`` through this leaf lock keeps the "every structural mutation
    holds the structure lock" invariant intact (#397): a concurrent ``clear()``
    can no longer race ``next(iter(cache))`` (``RuntimeError``) or ``move_to_end``
    (``KeyError``). Sidecar dicts (e.g. the kid-miss cooldown map) are cleared
    separately by the caller — they are never touched under the structure lock.
    """
    with _CACHE_STRUCTURE_LOCK:
        cache.clear()


def _enforce_size_limit(cache: dict, max_size: int) -> list:
    """Evict least-recently-used entries until the cache fits.

    With an ``OrderedDict`` reordered on every read hit (see
    :func:`touch_cache_entry`) and every write, ``next(iter(cache))`` is the
    least recently *used* entry, so this evicts LRU rather than FIFO.

    The eviction scan holds ``_CACHE_STRUCTURE_LOCK`` so it is mutually
    exclusive with concurrent read-hit reorders across all threads and event
    loops — otherwise a ``move_to_end`` on another loop could shift the order
    mid-scan and evict a recently-used entry (#397).

    Returns the list of evicted keys (in eviction order, LRU first) so
    callers can clean up sidecar state keyed by the same identifiers — e.g.,
    the validation cache's kid-miss cooldown map, which would
    otherwise grow unbounded even though the JWKS cache itself is bounded.
    """
    evicted: list = []
    with _CACHE_STRUCTURE_LOCK:
        while len(cache) > max_size:
            oldest_key = next(iter(cache))
            cache.pop(oldest_key)
            evicted.append(oldest_key)
            logger.debug(
                "Cache size %d exceeds max %d; evicted least-recently-used entry",
                len(cache) + 1,
                max_size,
            )
    return evicted


def should_attempt_kid_miss_refresh(
    last_attempts: dict[str, float],
    jwks_uri: str,
    has_cached_keys: bool,
    now: float,
    cooldown: float,
) -> bool:
    """Gate the kid-miss forced refresh to bound DoS amplification.

    Returns True (proceed with refresh) when:
    - We have no cached keys to fall back on (the cache cannot be a cause of
      the kid miss — refusing here would brick token validation), OR
    - The cooldown has elapsed since the last attempted refresh for this URI.

    Returns False (skip refresh, let find_key_by_kid fail naturally) when a
    recent kid-miss refresh for this URI did not produce the requested kid
    and the cached keys are non-empty. The caller will hit the no-matching-kid
    error path with cached keys still usable for already-known kids.

    The state is keyed by ``jwks_uri`` so an attacker spamming kids against
    one OP cannot suppress legitimate refreshes for a different OP.
    ``cooldown`` is the validation cache's ``CacheConfig.jwks_kid_miss_cooldown``; 0
    disables it.
    """
    if not has_cached_keys:
        return True
    last = last_attempts.get(jwks_uri)
    if last is None:
        return True
    return (now - last) >= cooldown


@dataclass(frozen=True)
class JwksRefreshFailure:
    """The last failed JWKS download for one cache key.

    A forced refresh answered with an empty key set counts as failed too; its
    ``response`` is then successful but has no keys.

    ``consecutive`` is 1 for the first failure in a row, and ``retry_at`` is
    the ``time.monotonic()`` value before which no new download is made.
    """

    response: JwksResponse
    consecutive: int
    retry_at: float


def refresh_backoff_delay(
    consecutive: int, config: CacheConfig, jitter: float
) -> float:
    """Seconds to wait after failure number *consecutive* (from 1).

    *jitter* is in ``[0, 1)`` and lengthens the wait by up to half.
    """

    def step(number: int) -> float:
        doubled = config.jwks_refresh_backoff_base * 2 ** (number - 1)
        return min(doubled, MAX_JWKS_REFRESH_BACKOFF_SECONDS)

    retries = config.jwks_refresh_max_retries
    if consecutive <= retries:
        ceiling = step(consecutive)
    else:
        last_step = step(retries) if retries else 0.0
        ceiling = max(config.jwks_kid_miss_cooldown, last_step)
    return ceiling * (1 + 0.5 * jitter)


def refresh_jitter() -> float:
    """A random jitter in ``[0, 1)`` for :func:`record_refresh_failure`."""
    return secrets.SystemRandom().random()


def shared_refresh_failure(
    failure: JwksRefreshFailure | None,
    seen_before_lock: JwksRefreshFailure | None,
    now: float,
) -> JwksResponse | None:
    """The recorded response a caller takes instead of downloading, if any.

    *seen_before_lock* is the record the caller read before waiting for the
    fetch lock. A different record now means a download failed while it
    waited, which it shares however short the backoff is. The two are
    compared by identity, not by clock readings.
    """
    if failure is None:
        return None
    if failure is not seen_before_lock or now < failure.retry_at:
        return failure.response
    return None


def record_refresh_failure(
    failures: dict[JwksCacheKey, JwksRefreshFailure],
    cache_key: JwksCacheKey,
    response: JwksResponse,
    config: CacheConfig,
    jitter: float,
) -> None:
    """Record a failed or empty download for *cache_key*, timed from now.

    Holds at most ``cache_max_entries`` records, dropping the least recently
    recorded. The caller holds its JWKS write lock; the structure lock is
    taken too because the async write lock is per event loop while the
    records are shared by every loop (#397).
    """
    with _CACHE_STRUCTURE_LOCK:
        previous = failures.pop(cache_key, None)
        consecutive = previous.consecutive + 1 if previous else 1
        failures[cache_key] = JwksRefreshFailure(
            response=response,
            consecutive=consecutive,
            retry_at=time.monotonic()
            + refresh_backoff_delay(consecutive, config, jitter),
        )
        while len(failures) > config.cache_max_entries:
            del failures[next(iter(failures))]


def forget_refresh_failure(
    failures: dict[JwksCacheKey, JwksRefreshFailure], cache_key: JwksCacheKey
) -> None:
    """Drop the recorded failure for *cache_key*, if any, after a good download.

    A good download is one that returned keys. Locked as in
    :func:`record_refresh_failure`.
    """
    with _CACHE_STRUCTURE_LOCK:
        failures.pop(cache_key, None)


def jwks_entry_replaced(entry: JwksCacheEntry | None, checked: JwksResponse) -> bool:
    """True when the cached set is no longer the *checked* one.

    A missing entry counts: the checked set, or its replacement, was evicted.
    """
    return entry is None or entry.response is not checked


def is_uncacheable(cache_control: str | None) -> bool:
    """Return True when Cache-Control forbids caching the response.

    Honors RFC 7234 §5.2.2.5 (``no-store``) and §5.2.2.4 (``no-cache``).
    ``no-cache`` requires revalidation before use; the simplest correct
    behavior is to skip caching so the next call re-fetches.

    Used for response types whose contents are per-user or sensitive
    (token responses, discovery documents). For JWKS, see
    :func:`is_uncacheable_for_jwks` — JWKS responses contain public
    signing keys, and strict ``no-cache``/``no-store`` honoring causes
    a self-DoS against the upstream issuer at any meaningful traffic
    level (see issue #396).
    """
    if not cache_control:
        return False
    return bool(
        _NO_STORE_RE.search(cache_control) or _NO_CACHE_RE.search(cache_control)
    )


def is_uncacheable_for_jwks(cache_control: str | None) -> bool:  # noqa: ARG001
    """Return True only when JWKS caching is genuinely forbidden.

    JWKS responses contain *public* signing keys that the issuer
    publishes for every relying party to fetch and reuse. The standard
    Cache-Control directives are interpreted accordingly:

    - ``no-cache`` (RFC 7234 §5.2.2.4): means "revalidate before use,"
      not "do not cache." A strict implementation would issue ETag /
      If-None-Match conditional GETs. As a practical compromise, we
      cache for the resolved TTL (``max-age`` if present, else the
      configured floor). This is the dominant industry behavior — see
      e.g. Auth0, Keycloak, and ``jose`` adapters.

    - ``no-store`` (RFC 7234 §5.2.2.5): means "MUST NOT store." On
      sensitive responses (tokens, user data) this matters. On JWKS —
      public material the issuer publicly advertises — the directive
      provides no confidentiality benefit and creates an operational
      hazard: at 100 token validations / second, strictly honoring
      ``no-store`` produces 100 JWKS fetches / second against the
      issuer, which self-DoSes the upstream and the relying party in
      short order. We deliberately ignore ``no-store`` on JWKS.

    Always returns False today. The function exists as the call site so
    the policy is documented and overridable in one place if a future
    ``max-age=0`` honoring path is added.

    Refs:
        - Issue #396 (security: jwks-cache C-4 — ``no-cache`` providers
          fetch JWKS on every request).
        - Common deployments that send ``no-cache, no-store`` on JWKS
          include Ory Network's free tier and some Descope-style
          configurations.
    """
    return False


def parse_max_age(cache_control: str | None) -> float | None:
    """Extract max-age from a Cache-Control header value.

    Returns:
        The max-age in seconds, or None if not present/parseable.
    """
    if not cache_control:
        return None
    match = _MAX_AGE_RE.search(cache_control)
    if match:
        return float(match.group(1))
    return None


def resolve_ttl(cache_control: str | None, default_ttl: float) -> float:
    """Determine the JWKS cache TTL from HTTP headers or config.

    Priority: Cache-Control max-age (clamped to [60s, 86400s]) >
    ``default_ttl`` (the validation cache's ``CacheConfig.jwks_cache_ttl``).
    """
    max_age = parse_max_age(cache_control)
    if max_age is not None:
        ttl = max(MIN_CACHE_TTL_SECONDS, min(max_age, MAX_CACHE_TTL_SECONDS))
        logger.debug(
            "Using provider Cache-Control max-age=%s (clamped to %.0fs)", max_age, ttl
        )
        return ttl
    return default_ttl


def resolve_disco_ttl(cache_control: str | None, default_ttl: float) -> float:
    """Determine the discovery cache TTL from HTTP headers or config.

    Priority: Cache-Control max-age (clamped to [60s, 86400s]) >
    ``default_ttl`` (the validation cache's ``CacheConfig.discovery_cache_ttl``).
    """
    max_age = parse_max_age(cache_control)
    if max_age is not None:
        ttl = max(MIN_CACHE_TTL_SECONDS, min(max_age, MAX_CACHE_TTL_SECONDS))
        logger.debug(
            "Using provider Cache-Control max-age=%s for discovery (clamped to %.0fs)",
            max_age,
            ttl,
        )
        return ttl
    return default_ttl


# The JWK members that carry public key material (RFC 7518 §6, RFC 8037 §2).
# Names, uses and certificate metadata (kid, x5c, x5t, ...) are left out, so
# two JWKs with the same material are one key.
_KEY_MATERIAL_MEMBERS = ("kty", "crv", "n", "e", "x", "y", "k")


class KeyAlgorithmBindings:
    """The one algorithm each key with no ``alg`` is used with (RFC 8725 §3.1).

    "Each key MUST be used with exactly one algorithm, and this MUST be
    checked when the cryptographic operation is performed." A key that
    declares ``alg`` is held to it when the key is selected. A key that does
    not is bound here to the algorithm of the first token it validates, and
    a later token with another algorithm is refused. One instance belongs to
    one cached JWK Set, so a refetched or cleared set starts unbound. A key is
    identified by its material (``kty``, ``crv``, ``n``, ``e``, ``x``, ``y``,
    ``k``), not its ``kid`` or certificate metadata. Thread-safe.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._algorithms: dict[str, str] = {}

    def bind(self, key: dict, alg: str) -> None:
        """Bind *key* to *alg*, or check it against its earlier binding.

        Call only after a token signed with *alg* has passed every check of
        the entry point that validated it, so a refused token cannot bind a
        key.

        Raises:
            KeyAlgorithmMismatchException: If *key* declares no ``alg`` and is
                already bound to an algorithm other than *alg*.
        """
        if key.get("alg"):
            return
        material = json.dumps({k: key[k] for k in _KEY_MATERIAL_MEMBERS if k in key})
        with self._lock:
            bound = self._algorithms.setdefault(material, alg)
        if bound != alg:
            raise KeyAlgorithmMismatchException(
                f"Key is bound to algorithm '{bound}' by an earlier token; "
                f"JWT algorithm is '{alg}'",
                token_part="header",
                details={"kid": key.get("kid"), "key_alg": bound, "jwt_alg": alg},
            )


@dataclass
class JwksCacheEntry:
    """A cached JWKS response with timestamp and TTL.

    ``key_algorithms`` binds each of its keys with no ``alg`` to one
    algorithm; it lives and dies with the entry.
    """

    response: JwksResponse
    cached_at: float
    ttl: float = DEFAULT_JWKS_CACHE_TTL_SECONDS
    key_algorithms: KeyAlgorithmBindings = field(
        default_factory=KeyAlgorithmBindings, compare=False, repr=False
    )


@dataclass(frozen=True)
class PendingKeyBinding:
    """A key and algorithm to bind once a token has passed every check.

    ``bindings`` is ``None`` when no cached JWK Set supplied the key (manual
    mode, or a set no longer cached), and :meth:`commit` then binds nothing.
    """

    bindings: KeyAlgorithmBindings | None = None
    key: dict | None = None
    alg: str | None = None

    def commit(self) -> None:
        """Bind the key; see :meth:`KeyAlgorithmBindings.bind`.

        Raises:
            KeyAlgorithmMismatchException: If the key is bound to another
                algorithm.
        """
        if self.bindings is not None and self.key is not None and self.alg:
            self.bindings.bind(self.key, self.alg)


def pending_key_binding(
    cache: OrderedDict[JwksCacheKey, JwksCacheEntry],
    cache_key: JwksCacheKey,
    key: dict,
    alg: str,
) -> PendingKeyBinding:
    """The binding of *key* to *alg* in the cached JWK Set at *cache_key*.

    Taken when the signature has verified and committed by the public entry
    point after its last check. A set that is no longer cached (cleared,
    evicted) holds no binding, as a refetched one would not.
    """
    entry = cache.get(cache_key)
    return PendingKeyBinding(
        entry.key_algorithms if entry is not None else None, key, alg
    )


@dataclass
class DiscoCacheEntry:
    """A cached discovery document response with timestamp and TTL."""

    response: DiscoveryDocumentResponse
    cached_at: float
    ttl: float = DEFAULT_DISCO_CACHE_TTL_SECONDS


def is_cache_expired(entry: JwksCacheEntry | DiscoCacheEntry) -> bool:
    """Check if a cache entry has expired using its own TTL.

    Uses ``time.monotonic`` so cache freshness is robust against wall-clock
    back-steps (NTP slew, container clock-skew correction). ``cached_at`` is
    therefore a monotonic timestamp produced by the same clock — never an
    interpretable wall-clock value.

    Args:
        entry: The cache entry to check.

    Returns:
        True if the entry is expired.
    """
    age = time.monotonic() - entry.cached_at
    expired = age >= entry.ttl
    if expired:
        logger.debug("Cache entry expired (age=%.1fs, ttl=%.1fs)", age, entry.ttl)
    return expired


def apply_jwks_cache_outcome(
    cache: dict[JwksCacheKey, JwksCacheEntry],
    cache_key: JwksCacheKey,
    response: JwksResponse,
    now: float,
    config: CacheConfig,
) -> list[JwksCacheKey]:
    """Apply the cache-write/invalidate/retain decision for a JWKS response.

    Decision matrix (order matters):
    - Unsuccessful (network error, 4xx, parse failure): retain any existing
      entry. The last known-good keys remain available while transient errors
      pass. Mirrors the "retain cache on error" pattern from jose4j.
    - Empty ``keys``: retain the existing entry. An empty JWKS is treated as
      a transient upstream blip, never a valid replacement for working keys.
      Checked *before* the uncacheable branch so a malformed ``200 {"keys":
      []}`` paired with ``Cache-Control: no-cache`` does not delete a working
      entry on a transient empty-body blip.
    - ``Cache-Control: no-store`` or ``no-cache`` (via
      :func:`is_uncacheable_for_jwks`): JWKS is public material, so
      caching with the resolved TTL is operationally safe and
      necessary at scale. Today this branch is never taken because
      ``is_uncacheable_for_jwks`` always returns False; it is retained
      as the documented policy hook for future strict-mode opt-ins.
    - Successful, cacheable, non-empty: store with the resolved TTL.

    ``config`` supplies the default TTL (``jwks_cache_ttl``) and the size
    bound (``cache_max_entries``).

    Returns the keys whose entry left the cache (evicted or invalidated). The
    caller (:func:`store_jwks_response`) passes them to
    :func:`uris_left_cache` and drops its per-URI sidecar state — the kid-miss cooldown timestamps — for the URIs no scope
    still caches; it would otherwise grow unboundedly even when the cache
    itself is bounded.
    """
    if not response.is_successful:
        return []
    if not response.keys:
        return []
    if is_uncacheable_for_jwks(response.cache_control):
        with _CACHE_STRUCTURE_LOCK:
            cache.pop(cache_key, None)
        return [cache_key]
    # Pop-and-reinsert so a refreshed URI moves to the most-recently-used end
    # (LRU eviction will not target it next when the cache is under pressure).
    # The whole structural transaction (reinsert + eviction scan) runs under
    # _CACHE_STRUCTURE_LOCK so it is atomic w.r.t. read-hit reorders and the
    # eviction scan on any other thread/event loop (#397).
    with _CACHE_STRUCTURE_LOCK:
        cache.pop(cache_key, None)
        cache[cache_key] = JwksCacheEntry(
            response=response,
            cached_at=now,
            ttl=resolve_ttl(response.cache_control, config.jwks_cache_ttl),
        )
        return _enforce_size_limit(cache, config.cache_max_entries)


def apply_disco_cache_outcome(
    cache: dict[DiscoCacheKey, DiscoCacheEntry],
    cache_key: DiscoCacheKey,
    response: DiscoveryDocumentResponse,
    now: float,
    config: CacheConfig,
) -> None:
    """Apply the cache-write/invalidate/retain decision for a discovery response.

    Mirrors :func:`apply_jwks_cache_outcome` but without the empty-payload
    check, since discovery responses do not have a single "payload" field
    whose emptiness signals a broken response.
    """
    if not response.is_successful:
        return
    if is_uncacheable(response.cache_control):
        with _CACHE_STRUCTURE_LOCK:
            cache.pop(cache_key, None)
        return
    # Structural transaction under _CACHE_STRUCTURE_LOCK — see
    # apply_jwks_cache_outcome for the cross-loop/cross-thread rationale (#397).
    with _CACHE_STRUCTURE_LOCK:
        cache.pop(cache_key, None)
        cache[cache_key] = DiscoCacheEntry(
            response=response,
            cached_at=now,
            ttl=resolve_disco_ttl(response.cache_control, config.discovery_cache_ttl),
        )
        _enforce_size_limit(cache, config.cache_max_entries)


def uris_left_cache(
    cache: dict[JwksCacheKey, JwksCacheEntry], gone: list[JwksCacheKey]
) -> set[str]:
    """Return the ``jwks_uri`` of each *gone* key that no trust scope still caches.

    The kid-miss cooldown is shared by every scope, so it is dropped only once
    no scope holds keys for the URI: evicting one scope's entry must not reset
    the cooldown that another scope's entry is still subject to.
    """
    if not gone:
        return set()
    with _CACHE_STRUCTURE_LOCK:
        still_cached = {jwks_uri for _, jwks_uri in cache}
    return {jwks_uri for _, jwks_uri in gone} - still_cached


def store_jwks_response(
    cache: dict[JwksCacheKey, JwksCacheEntry],
    kid_miss_last_attempt: dict[str, float],
    cache_key: JwksCacheKey,
    response: JwksResponse,
    config: CacheConfig,
) -> None:
    """Apply *response* to the JWKS cache and prune the kid-miss cooldown.

    Runs :func:`apply_jwks_cache_outcome`, then drops the cooldown stamp of
    each URI that no trust scope caches any more. The caller holds its JWKS
    write lock, which also guards *kid_miss_last_attempt*.
    """
    gone = apply_jwks_cache_outcome(
        cache, cache_key, response, time.monotonic(), config
    )
    for jwks_uri in uris_left_cache(cache, gone):
        kid_miss_last_attempt.pop(jwks_uri, None)


__all__ = [
    "DEFAULT_DISCO_CACHE_TTL_SECONDS",
    "DEFAULT_JWKS_CACHE_TTL_SECONDS",
    "DEFAULT_JWKS_REFRESH_BACKOFF_BASE_SECONDS",
    "DEFAULT_JWKS_REFRESH_MAX_RETRIES",
    "DEFAULT_KID_MISS_REFRESH_COOLDOWN_SECONDS",
    "DEFAULT_MAX_CACHE_ENTRIES",
    "MAX_CACHE_TTL_SECONDS",
    "MAX_JWKS_REFRESH_BACKOFF_SECONDS",
    "MAX_JWKS_REFRESH_MAX_RETRIES",
    "MAX_KID_MISS_COOLDOWN_SECONDS",
    "MIN_CACHE_TTL_SECONDS",
    "MIN_JWKS_REFRESH_BACKOFF_BASE_SECONDS",
    "MIN_KID_MISS_COOLDOWN_SECONDS",
    "DiscoCacheEntry",
    "JwksCacheEntry",
    "JwksRefreshFailure",
    "KeyAlgorithmBindings",
    "PendingKeyBinding",
    "apply_disco_cache_outcome",
    "apply_jwks_cache_outcome",
    "clear_cache_locked",
    "forget_refresh_failure",
    "is_cache_expired",
    "is_uncacheable",
    "is_uncacheable_for_jwks",
    "jwks_entry_replaced",
    "parse_max_age",
    "pending_key_binding",
    "record_refresh_failure",
    "refresh_backoff_delay",
    "refresh_jitter",
    "resolve_disco_ttl",
    "resolve_ttl",
    "shared_refresh_failure",
    "should_attempt_kid_miss_refresh",
    "store_jwks_response",
    "touch_cache_entry",
    "uris_left_cache",
]
