"""
Discovery cache, JWKS cache and kid-miss cooldown for sync token validation.

HTTP clients only send requests. The state that token validation keeps
between calls lives on a :class:`ValidationCache`: the discovery documents,
the JWKS, and the time of the last forced JWKS refresh per ``jwks_uri``.
Documents are kept per client trust scope; the cooldown is not.
Pass one to ``validate_token`` (and the ID Token and Logout Token
validators) as ``cache=``; without one, the process-wide default cache
(:func:`get_default_validation_cache`) is used, whatever ``http_client`` is
passed. A client built per request therefore still shares the cooldown
(#945).

The default cache is rebuilt in a forked child, so a pre-fork server's
workers never share one. A cache you build yourself is not: build it after
the fork.
"""

from __future__ import annotations

from collections import OrderedDict
import threading
from typing import TYPE_CHECKING

from ..core.config import CacheConfig, require_config
from ..core.process_local import ProcessLocal


if TYPE_CHECKING:
    from ..core.jwks_cache import (
        DiscoCacheEntry,
        DiscoCacheKey,
        JwksCacheEntry,
        JwksCacheKey,
        JwksRefreshFailure,
    )


# Per-URI fetch locks are striped: two requests for the same address coalesce
# into one upstream fetch, while requests for different addresses rarely share
# a stripe and so do not block each other.
_LOCK_STRIPES = 32


class ValidationCache:
    """Discovery cache, JWKS cache and kid-miss cooldown state.

    The state is private: the only public member is :attr:`config`. Build one,
    pass it as ``cache=``, and let the validators read and write it.

    The discovery cache is keyed by ``(trust scope, address,
    policy.cache_key())``, so a response admitted under a lax policy is never
    served to a caller running a stricter one. The JWKS cache is keyed by
    ``(trust scope, jwks_uri)``. The trust scope is the fetching client's
    :attr:`~py_identity_model.sync.managed_client.HTTPClient.trust_scope`, so
    a client never reads a document fetched over a transport it does not
    trust (for example a wrapped ``httpx.Client(verify=False)``).
    The time of the last forced JWKS refresh is keyed by
    ``jwks_uri`` alone and shared by every client (#945). Both caches are
    ``OrderedDict``s so read hits can refresh LRU recency; eviction targets the
    least recently *used* entry (#397).

    The write locks guard only the brief cache write and eviction and never
    span an upstream fetch; the striped fetch locks give per-URI single-flight.
    The refresh times and failures are guarded by the JWKS write lock.

    Args:
        config: Sets the fallback TTLs (``jwks_cache_ttl``,
            ``discovery_cache_ttl``), the size bound (``cache_max_entries``),
            the cooldown (``jwks_kid_miss_cooldown``) and the backoff after
            failed or empty JWKS refreshes (``jwks_refresh_backoff_base``,
            ``jwks_refresh_max_retries``). ``None`` means ``CacheConfig()``
            defaults.
    """

    def __init__(self, *, config: CacheConfig | None = None) -> None:
        self._config = require_config(config, CacheConfig, "ValidationCache")
        self._disco: OrderedDict[DiscoCacheKey, DiscoCacheEntry] = OrderedDict()
        self._disco_write_lock = threading.Lock()
        self._disco_fetch_locks = [threading.Lock() for _ in range(_LOCK_STRIPES)]
        self._jwks: OrderedDict[JwksCacheKey, JwksCacheEntry] = OrderedDict()
        self._jwks_write_lock = threading.Lock()
        self._jwks_fetch_locks = [threading.Lock() for _ in range(_LOCK_STRIPES)]
        self._kid_miss_last_attempt: dict[str, float] = {}
        self._jwks_refresh_failures: dict[JwksCacheKey, JwksRefreshFailure] = {}

    @property
    def config(self) -> CacheConfig:
        """The settings for this cache's TTLs, size, cooldown and backoff."""
        return self._config

    def _disco_fetch_lock(self, cache_key: DiscoCacheKey) -> threading.Lock:
        return self._disco_fetch_locks[hash(cache_key) % _LOCK_STRIPES]

    def _jwks_fetch_lock(self, cache_key: JwksCacheKey) -> threading.Lock:
        return self._jwks_fetch_locks[hash(cache_key) % _LOCK_STRIPES]


_default_cache: ProcessLocal[ValidationCache] = ProcessLocal(
    lambda inherited: ValidationCache(
        config=inherited.config if inherited is not None else None
    )
)


def get_default_validation_cache() -> ValidationCache:
    """Return the process-wide default cache, built from ``CacheConfig()``.

    Used by every sync validator called without ``cache=``. A forked child
    gets its own.
    """
    return _default_cache.get()


def _reset_default_validation_cache(config: CacheConfig | None = None) -> None:
    """Replace the default cache with an empty one (testing only).

    The new default is built from *config* (``CacheConfig()`` when ``None``).
    """
    _default_cache.replace(ValidationCache(config=config))


__all__ = ["ValidationCache", "get_default_validation_cache"]
