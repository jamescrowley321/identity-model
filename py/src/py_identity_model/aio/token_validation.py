"""
Asynchronous token validation with TTL-based JWKS and discovery caching.

This module provides asynchronous token validation using discovery and JWKS,
with automatic cache expiry and forced JWKS refresh on key rotation. The
caches and the kid-miss cooldown state live on the :class:`AsyncValidationCache`
passed as ``cache=`` (the process-wide default cache when none is passed),
never on the HTTP client. Cached documents are keyed by the client's
:attr:`~py_identity_model.aio.managed_client.AsyncHTTPClient.trust_scope`;
the cooldown is keyed by ``jwks_uri`` alone.
"""

from collections.abc import Callable
import time
from typing import TYPE_CHECKING

from ..core.cache_metrics import get_cache_counters
from ..core.client_secret_key import (
    ClientSecretKey,
    client_secret_validation_config,
)
from ..core.discovery_policy import (
    DiscoveryPolicy,
    _upstream_fetch_attempted,
    discovery_document_url,
    resolve_discovery_policy,
)
from ..core.jwks_cache import (
    PendingKeyBinding,
    apply_disco_cache_outcome,
    clear_cache_locked,
    forget_refresh_failure,
    is_cache_expired,
    jwks_entry_replaced,
    pending_key_binding,
    record_refresh_failure,
    refresh_jitter,
    shared_refresh_failure,
    should_attempt_kid_miss_refresh,
    store_jwks_response,
    touch_cache_entry,
)
from ..core.models import (
    DiscoveryDocumentRequest,
    DiscoveryDocumentResponse,
    JwksRequest,
    JwksResponse,
    TokenValidationConfig,
)
from ..core.parsers import (
    extract_jwt_header_fields,
    find_key_by_kid,
    is_signing_key,
)
from ..core.token_binding import (
    TokenPresentation,
    require_presentation,
)
from ..core.token_validation_logic import (
    build_resolved_config,
    decode_with_config,
    keep_signature_verdict_on_failed_refresh,
    log_validation_start,
    log_validation_success,
    reject_logout_token_as_access_token,
    reject_non_access_token_type,
    validate_async_claims,
    validate_config_for_manual_validation,
    validate_disco_response,
    validate_jwks_response,
    validate_jwks_uri,
)
from ..core.validators import validate_token_config
from ..exceptions import ConfigurationException, SignatureVerificationException
from ..logging_config import logger
from .discovery import get_discovery_document
from .http_client import get_default_async_http_client
from .jwks import get_jwks
from .managed_client import AsyncHTTPClient
from .token_binding import check_token_binding
from .validation_cache import AsyncValidationCache, get_default_async_validation_cache


if TYPE_CHECKING:
    from ..core.jwks_cache import JwksCacheKey


# ============================================================================
# Discovery TTL cache
# ============================================================================


def _resolve_client(http_client: AsyncHTTPClient | None) -> AsyncHTTPClient:
    return http_client if http_client is not None else get_default_async_http_client()


def _resolve_cache(cache: AsyncValidationCache | None) -> AsyncValidationCache:
    return cache if cache is not None else get_default_async_validation_cache()


async def _get_disco_response(
    issuer: str | None,
    policy: DiscoveryPolicy | None = None,
    http_client: AsyncHTTPClient | None = None,
    cache: AsyncValidationCache | None = None,
) -> DiscoveryDocumentResponse:
    """Cached async discovery document fetching with TTL.

    Cache-aside with per-URI single-flight: a fresh cached entry returns
    without acquiring any lock; only the upstream fetch on a cache miss
    is serialized, and only against other requests for the same issuer.

    ``policy`` (default: strict :class:`DiscoveryPolicy`) both governs
    validation of the fetched document and partitions the cache, so callers
    with different policies never share an entry. The client's trust scope
    partitions it too (see the sync ``_get_disco_response``).
    """
    if issuer is None:
        raise ConfigurationException("issuer is required when perform_disco is True")

    client = _resolve_client(http_client)
    cache = _resolve_cache(cache)
    if policy is None:
        policy = DiscoveryPolicy()
    # Validates the issuer before any request (the location changes only the
    # URL's path, not what is valid). The cache is keyed on the issuer, not
    # the URL: https://op and https://op/ share a URL (§4.1) but are different
    # issuers, and a document matches only one of them.
    discovery_document_url(issuer)
    cache_key = (client.trust_scope, issuer, policy.cache_key())
    entry = cache._disco.get(cache_key)
    if entry is not None and not is_cache_expired(entry):
        # Refresh LRU recency — touch_cache_entry serializes the reorder against
        # _enforce_size_limit via the process-wide structure lock. The async
        # write locks are keyed per event loop, so they cannot guard reordering
        # against an eviction on another loop sharing this cache;
        # the process-wide lock inside touch_cache_entry does (#397).
        touch_cache_entry(cache._disco, cache_key)
        get_cache_counters().record_disco_hit()
        return entry.response

    async with cache._disco_fetch_lock(cache_key):
        entry = cache._disco.get(cache_key)
        if entry is not None and not is_cache_expired(entry):
            # Double-checked hit: another coroutine populated the entry while we
            # waited on the fetch lock. This is a genuine cache hit, not a miss —
            # counting it as a miss would inflate the miss rate under concurrent
            # warmup.
            touch_cache_entry(cache._disco, cache_key)
            get_cache_counters().record_disco_hit()
            return entry.response

        response = await get_discovery_document(
            DiscoveryDocumentRequest(issuer=issuer, policy=policy),
            http_client=client,
        )
        # Count the miss whenever an upstream fetch was actually attempted —
        # including a 429/5xx or a connection error (a real round trip whose
        # volume this counter exists to surface during an outage). Only a
        # scheme-rejected address does zero network work and is excluded; see
        # _upstream_fetch_attempted. Gating on response.is_successful instead
        # would silently drop failed fetches and make an upstream outage read as
        # zero upstream volume.
        if _upstream_fetch_attempted(issuer, policy):
            get_cache_counters().record_disco_miss()
        async with cache._disco_write_lock():
            apply_disco_cache_outcome(
                cache._disco, cache_key, response, time.monotonic(), cache.config
            )
        return response


async def clear_discovery_cache(cache: AsyncValidationCache | None = None) -> None:
    """Clear the discovery cache of *cache* (default: the default cache).

    Async so it can acquire the disco-cache write lock before clearing: a
    coroutine mid-flight could otherwise write its result back *after* the
    clear, leaving the "cleared" cache holding an entry. Callers must
    ``await``.

    Acquires the *current loop's* write lock. The cache is shared by
    every loop, so the clear is visible to operations on any loop; in-flight
    writes on a different loop are not coordinated with this clear (#399).
    """
    cache = _resolve_cache(cache)
    async with cache._disco_write_lock():
        clear_cache_locked(cache._disco)


# ============================================================================
# TTL-aware JWKS cache (replaces @alru_cache for JWKS)
# ============================================================================


async def _get_cached_jwks(
    jwks_uri: str,
    policy: DiscoveryPolicy | None = None,
    http_client: AsyncHTTPClient | None = None,
    cache: AsyncValidationCache | None = None,
) -> JwksResponse:
    """Return cached JWKS response if fresh, otherwise fetch and cache.

    Cache-aside with per-URI single-flight (see ``_get_disco_response``).
    """
    client = _resolve_client(http_client)
    cache = _resolve_cache(cache)
    if policy is None:
        policy = DiscoveryPolicy()
    cache_key = (client.trust_scope, jwks_uri)
    entry = cache._jwks.get(cache_key)
    if entry is not None and not is_cache_expired(entry):
        # Refresh LRU recency (see _get_disco_response) — self-serializing via
        # the process-wide structure lock, no per-loop write lock needed.
        touch_cache_entry(cache._jwks, cache_key)
        get_cache_counters().record_jwks_hit()
        return entry.response

    async with cache._jwks_fetch_lock(cache_key):
        entry = cache._jwks.get(cache_key)
        if entry is not None and not is_cache_expired(entry):
            # Double-checked hit populated by a concurrent fetch (see
            # _get_disco_response) — count as a hit, not a miss.
            touch_cache_entry(cache._jwks, cache_key)
            get_cache_counters().record_jwks_hit()
            return entry.response

        # The jwks_uri was already vetted against this policy when the
        # discovery document was processed; thread it through so the
        # pre-flight scheme check inside get_jwks() does not double-reject.
        response = await get_jwks(
            JwksRequest(address=jwks_uri, policy=policy), http_client=client
        )
        # Count the miss whenever an upstream fetch was attempted, including a
        # 429/5xx round trip (fetch volume during an outage is the signal). Only
        # a scheme-rejected URI (e.g. plaintext http:// under the default policy)
        # does zero network work and is excluded; see _upstream_fetch_attempted.
        if _upstream_fetch_attempted(jwks_uri, policy):
            get_cache_counters().record_jwks_miss()
        async with cache._jwks_write_lock():
            if response.is_successful and response.keys:
                forget_refresh_failure(cache._jwks_refresh_failures, cache_key)
            store_jwks_response(
                cache._jwks,
                cache._kid_miss_last_attempt,
                cache_key,
                response,
                cache.config,
            )
        return response


def _may_refresh_jwks(
    cache: AsyncValidationCache, cache_key: "JwksCacheKey", checked: JwksResponse
) -> bool:
    """Whether a token that failed against *checked* may call ``_refresh_jwks``.

    See sync._may_refresh_jwks, including why the cooldown is read first. The
    write lock could not replace that order here: it is per event loop.
    """
    return should_attempt_kid_miss_refresh(
        cache._kid_miss_last_attempt,
        cache_key[1],
        has_cached_keys=bool(checked.keys),
        now=time.monotonic(),
        cooldown=cache.config.jwks_kid_miss_cooldown,
    ) or jwks_entry_replaced(cache._jwks.get(cache_key), checked)


async def _refresh_jwks(
    jwks_uri: str,
    policy: DiscoveryPolicy | None = None,
    http_client: AsyncHTTPClient | None = None,
    cache: AsyncValidationCache | None = None,
    *,
    stale_response: JwksResponse | None = None,
) -> tuple[JwksResponse, bool]:
    """Force re-fetch JWKS and update cache (key rotation).

    Uses the per-URI fetch lock to coalesce concurrent refreshes for the
    same URI while leaving unrelated URIs unblocked. The lock is per event
    loop, so callers on different loops may each download. See
    sync._refresh_jwks for ``stale_response``, ``request_time``, the recorded
    failures and empty answers, and the cooldown stamp.

    A caller cancelled during its download records and stores nothing, and
    the next waiter downloads.

    Returns:
        ``(response, leave_cooldown)``, as in sync._refresh_jwks: only the
        caller that downloaded may set or clear the kid-miss cooldown.
    """
    client = _resolve_client(http_client)
    cache = _resolve_cache(cache)
    if policy is None:
        policy = DiscoveryPolicy()
    cache_key = (client.trust_scope, jwks_uri)
    seen_failure = cache._jwks_refresh_failures.get(cache_key)
    async with cache._jwks_fetch_lock(cache_key):
        request_time = time.monotonic()
        entry = cache._jwks.get(cache_key)
        # A waiter whose stale entry another refresh replaced while it was
        # blocked returns the replacement. The stale entry itself is never
        # returned: only a successful, non-empty fetch replaces an entry.
        if entry is not None and (
            entry.cached_at >= request_time
            or (stale_response is not None and entry.response is not stale_response)
        ):
            return entry.response, True

        shared = shared_refresh_failure(
            cache._jwks_refresh_failures.get(cache_key), seen_failure, request_time
        )
        if shared is not None:
            # An empty answer left the entry in place, so use its keys, as the
            # caller that downloaded did.
            if shared.is_successful and entry is not None and entry.response.keys:
                return entry.response, True
            return shared, True

        logger.info("Forcing JWKS refresh for %s (possible key rotation)", jwks_uri)
        response = await get_jwks(
            JwksRequest(address=jwks_uri, policy=policy), http_client=client
        )
        # Count only the branch that issues the upstream GET, whenever that GET
        # was actually attempted (a 429/5xx re-fetch is still an upstream round
        # trip). The early returns above hand over another caller's result and
        # never reach here; a scheme-rejected refresh does zero network work and
        # is excluded via _upstream_fetch_attempted.
        fetch_attempted = _upstream_fetch_attempted(jwks_uri, policy)
        if fetch_attempted:
            get_cache_counters().record_jwks_refresh()
        # No await inside: a cancelled caller must not leave this half done.
        async with cache._jwks_write_lock():
            if response.is_successful and response.keys:
                forget_refresh_failure(cache._jwks_refresh_failures, cache_key)
            elif fetch_attempted:
                record_refresh_failure(
                    cache._jwks_refresh_failures,
                    cache_key,
                    response,
                    cache.config,
                    refresh_jitter(),
                )
            store_jwks_response(
                cache._jwks,
                cache._kid_miss_last_attempt,
                cache_key,
                response,
                cache.config,
            )
            # After the store, as in sync: gates on other loops take no lock.
            if response.is_successful and response.keys:
                cache._kid_miss_last_attempt[jwks_uri] = time.monotonic()
            if response.is_successful and not response.keys:
                retained = cache._jwks.get(cache_key)
                if retained is not None and retained.response.keys:
                    logger.info(
                        "JWKS refresh for %s returned 200 with empty keys; "
                        "falling back to retained cache entry for in-flight "
                        "validation",
                        jwks_uri,
                    )
                    return retained.response, True
        return response, False


async def clear_jwks_cache(cache: AsyncValidationCache | None = None) -> None:
    """Clear the JWKS cache, kid-miss state and refresh failures of *cache*.

    Clears the default cache's when *cache* is ``None``. Async so it
    can acquire the JWKS-cache write lock before clearing (see
    ``clear_discovery_cache``); the cooldown sidecar is cleared under the same
    lock for the same reason. Callers must ``await``.
    """
    cache = _resolve_cache(cache)
    async with cache._jwks_write_lock():
        clear_cache_locked(cache._jwks)
        cache._kid_miss_last_attempt.clear()
        clear_cache_locked(cache._jwks_refresh_failures)


# ============================================================================
# Token validation
# ============================================================================


async def _discover_and_resolve_key(
    jwt: str,
    issuer: str | None,
    client: AsyncHTTPClient,
    policy: DiscoveryPolicy,
    cache: AsyncValidationCache,
) -> tuple[dict, str, DiscoveryDocumentResponse, JwksResponse]:
    """Fetch discovery + JWKS through *client* into *cache* and resolve the key.

    ``policy`` is the effective :class:`DiscoveryPolicy` resolved from the
    caller's config; it governs validation and partitions the discovery cache.

    Returns (key_dict, alg, disco_response, jwks_response), the last being the
    key set the key was resolved from.
    """
    disco_doc_response = await _get_disco_response(issuer, policy, client, cache)
    validate_disco_response(disco_doc_response)
    jwks_uri = validate_jwks_uri(disco_doc_response)
    jwks_response = await _get_cached_jwks(jwks_uri, policy, client, cache)
    validate_jwks_response(jwks_response)
    kid, jwt_alg = extract_jwt_header_fields(jwt)
    # OP key rotation: if the JWT's kid names no signing key in the cached
    # JWKS (a ``use: enc`` key does not count, RFC 7517 §4.2), the cache
    # is stale. Force a refresh before lookup so rotation is handled without
    # waiting for a signature failure on a key we don't have. The cooldown
    # gate prevents an unauthenticated attacker from amplifying inbound JWT
    # traffic into upstream JWKS fetches by spamming random kids.
    cached_keys = jwks_response.keys or []
    if kid is not None and not any(
        k.kid == kid and is_signing_key(k) for k in cached_keys
    ):
        if _may_refresh_jwks(cache, (client.trust_scope, jwks_uri), jwks_response):
            logger.info(
                "kid %s not present in cached JWKS; refreshing (possible key rotation)",
                kid,
            )
            # See sync._discover_and_resolve_key for the rationale.
            cached_response = jwks_response
            jwks_response, leave_cooldown = await _refresh_jwks(
                jwks_uri, policy, client, cache, stale_response=jwks_response
            )
            if jwks_response.is_successful:
                refreshed_keys = jwks_response.keys or []
                kid_found = any(
                    k.kid == kid and is_signing_key(k) for k in refreshed_keys
                )
                # Another caller's refresh or a retained-cache fallback:
                # the cooldown is not this caller's to change.
                if not leave_cooldown:
                    async with cache._jwks_write_lock():
                        if kid_found:
                            cache._kid_miss_last_attempt.pop(jwks_uri, None)
                        else:
                            cache._kid_miss_last_attempt[jwks_uri] = time.monotonic()
            else:
                # The refresh fetch failed: judge the token on the cached
                # keys (a key miss), not on the outage.
                logger.warning(
                    "JWKS refresh of %s failed: %s", jwks_uri, jwks_response.error
                )
                jwks_response = cached_response
                kid_found = False
            validate_jwks_response(jwks_response)
            if not kid_found:
                logger.warning(
                    "kid %s still absent after JWKS refresh of %s", kid, jwks_uri
                )
        else:
            logger.debug(
                "kid %s not in cached JWKS for %s but refresh cooldown active; "
                "falling through to no-matching-kid error",
                kid,
                jwks_uri,
            )
    key_dict, alg = find_key_by_kid(kid, jwks_response.keys or [], jwt_alg=jwt_alg)
    return key_dict, alg, disco_doc_response, jwks_response


async def _retry_with_refreshed_jwks(
    jwt: str,
    token_validation_config: TokenValidationConfig,
    disco_doc_response: DiscoveryDocumentResponse,
    client: AsyncHTTPClient,
    cache: AsyncValidationCache,
    *,
    stale_response: JwksResponse,
    access_token: bool = False,
) -> tuple[dict, PendingKeyBinding]:
    """Re-fetch JWKS and retry decode once (key rotation recovery).

    See sync._retry_with_refreshed_jwks for the rationale and for
    *stale_response*, the key set the signature failed against. Shares the
    cache's kid-miss cooldown state with the kid-miss path so an attacker
    forging signatures against cached kids can't bypass the cooldown.
    """
    logger.warning("Signature verification failed; retrying with refreshed keys")
    jwks_uri = validate_jwks_uri(disco_doc_response)
    policy = resolve_discovery_policy(
        token_validation_config.discovery_policy,
        token_validation_config.require_https,
    )
    cache_key = (client.trust_scope, jwks_uri)
    if not _may_refresh_jwks(cache, cache_key, stale_response):
        logger.debug(
            "Signature-failure retry suppressed for %s: refresh cooldown active",
            jwks_uri,
        )
        raise SignatureVerificationException(
            "Signature verification failed; refresh cooldown active"
        )

    jwks_response, leave_cooldown = await _refresh_jwks(
        jwks_uri, policy, client, cache, stale_response=stale_response
    )
    # See sync._retry_with_refreshed_jwks — transient failures must not
    # stamp the cooldown.
    keep_signature_verdict_on_failed_refresh(jwks_response)
    validate_jwks_response(jwks_response)

    try:
        kid, jwt_alg = extract_jwt_header_fields(jwt)
        key_dict, alg = find_key_by_kid(kid, jwks_response.keys or [], jwt_alg=jwt_alg)
        resolved_config = build_resolved_config(token_validation_config, key_dict, alg)
        decoded = decode_with_config(
            jwt,
            resolved_config,
            disco_doc_response.issuer,
            accept_token_issuers=access_token,
            access_token=access_token,
        )
        pending = pending_key_binding(cache._jwks, cache_key, key_dict, alg)
    except Exception:
        # Only the caller that downloaded changes the cooldown, here and
        # below. See sync._retry_with_refreshed_jwks.
        if not leave_cooldown:
            async with cache._jwks_write_lock():
                cache._kid_miss_last_attempt[jwks_uri] = time.monotonic()
        raise
    if not leave_cooldown:
        async with cache._jwks_write_lock():
            cache._kid_miss_last_attempt.pop(jwks_uri, None)
    return decoded, pending


async def validate_token(
    jwt: str,
    token_validation_config: TokenValidationConfig,
    issuer: str | None = None,
    http_client: AsyncHTTPClient | None = None,
    *,
    cache: AsyncValidationCache | None = None,
    presentation: TokenPresentation | None = None,
) -> dict:
    """
    Validate a JWT access token (async).

    Use ``validate_id_token`` / ``validate_logout_token`` for ID Tokens and
    Logout Tokens: they skip the sender-constraint check, which applies to
    access tokens only.

    Args:
        jwt: The JWT token to validate
        token_validation_config: Token validation configuration
        issuer: The issuer identifier (required if ``perform_disco`` is True),
            e.g. ``https://example.com``; not the discovery document URL. The
            discovery URL is built from it under the discovery policy's
            ``location``, and the document's ``issuer`` must equal it exactly
            (OpenID Connect Discovery 1.0 §4.3). Not used when
            ``perform_disco`` is False.
        http_client: Optional managed HTTP client. When ``None`` (the default),
            the library default client is used. It sends the discovery and
            JWKS requests; its ``HTTPConfig`` sets the timeout, retries, TLS and
            JWKS size limits.
        cache: Optional :class:`AsyncValidationCache` holding the discovery
            document, the JWKS and the kid-miss cooldown. Its ``CacheConfig`` sets
            their TTLs, size and cooldown. When ``None`` (the default), the
            process-wide default cache is used, whichever client is passed.
        presentation: How the token arrived on the request
            (:class:`TokenPresentation`: scheme, method, URL, ``DPoP`` proof,
            client certificate). A sender-constrained token is checked
            against it after decoding (RFC 9449 §7.1, RFC 8705 §3), and is
            rejected when it is ``None`` (RFC 9449 §7.2). Required when
            ``required_binding`` is not ``NONE``.

    Returns:
        dict: Decoded token claims

    Raises:
        TokenValidationException: If token validation fails, including
            ``DPoPValidationError`` / ``CertificateBindingError`` when the
            sender constraint does not hold, and ``AccessTokenTypeError``
            when the ``typ`` header names another JWT kind (RFC 9701 §8.1).
            A Logout Token is refused by its ``events`` claim too
        ConfigurationException: If configuration is invalid
        RuntimeError: If *http_client* has been closed
    """
    # Fail on a bad config or a missing presentation before any network I/O.
    validate_token_config(token_validation_config)
    require_presentation(token_validation_config, presentation)
    if token_validation_config.check_token_kind:
        reject_non_access_token_type(jwt)
    claims, pending = await _validate_jwt_without_binding(
        jwt,
        token_validation_config,
        issuer,
        http_client,
        cache=cache,
        access_token=True,
        reject_kind=reject_logout_token_as_access_token
        if token_validation_config.check_token_kind
        else None,
    )
    await check_token_binding(claims, jwt, token_validation_config, presentation)
    pending.commit()
    return claims


async def _validate_with_client_secret(  # the discovery inputs plus the key
    jwt: str,
    token_validation_config: TokenValidationConfig,
    client_secret_key: ClientSecretKey,
    issuer: str | None,
    client: AsyncHTTPClient,
    policy: DiscoveryPolicy,
    cache: AsyncValidationCache,
) -> dict:
    """Verify a MAC-signed ID Token with the client secret (OIDC Core §3.1.3.7 step 8).

    Discovery supplies the issuer ``iss`` must equal; the JWK Set is not
    fetched, so no OP key can verify the token (RFC 8725 §3.1).
    """
    disco_doc_response = await _get_disco_response(issuer, policy, client, cache)
    validate_disco_response(disco_doc_response)
    resolved_config = client_secret_validation_config(
        token_validation_config, client_secret_key, disco_doc_response.issuer
    )
    return decode_with_config(jwt, resolved_config)


async def _validate_jwt_without_binding(
    jwt: str,
    token_validation_config: TokenValidationConfig,
    issuer: str | None,
    http_client: AsyncHTTPClient | None,
    *,
    cache: AsyncValidationCache | None,
    access_token: bool = False,
    client_secret_key: ClientSecretKey | None = None,
    reject_kind: Callable[[dict], None] | None = None,
) -> tuple[dict, PendingKeyBinding]:
    """Validate a JWT without checking its sender constraint.

    For ID Tokens (OIDC Core §3.1.3.7) and Logout Tokens (Back-Channel Logout
    §2.6), which arrive with no presentation. An access token must go through
    ``validate_token``, which adds the RFC 9449 §7 / RFC 8705 §3 check.

    *access_token* is ``True`` only from ``validate_token``. The token is then
    an RFC 9068 access token: ``exp`` and ``iat`` are REQUIRED (RFC 9068 §2.2),
    and in discovery mode ``token_issuers``, when set, is the set ``iss`` is
    checked against. ID Tokens and Logout Tokens check their own required
    claims and are always checked against the discovery issuer.

    With *client_secret_key* (an ID Token MAC-signed with the client secret,
    OIDC Core §3.1.3.7 step 8), the JWT is verified with that key and its
    registered algorithm alone; discovery, when on, supplies only the issuer
    and the JWK Set is never fetched.

    *reject_kind* refuses verified claims that belong to another kind of JWT
    (RFC 8725 §3.12). It runs before the caller's ``claims_validator``, which
    must not see such a token.

    Returns the claims and the pending RFC 8725 §3.1 key binding, which the
    public entry point commits after its own last check, so a token any check
    refuses binds nothing.
    """
    if client_secret_key is not None and not token_validation_config.perform_disco:
        # Manual mode: the key and its algorithm make an ordinary manual config.
        token_validation_config = client_secret_validation_config(
            token_validation_config,
            client_secret_key,
            token_validation_config.issuer,
        )
    log_validation_start(jwt, token_validation_config)
    validate_token_config(token_validation_config)

    if token_validation_config.perform_disco:
        policy = resolve_discovery_policy(
            token_validation_config.discovery_policy,
            token_validation_config.require_https,
        )
        client = _resolve_client(http_client)
        # A cache hit never touches client.client, where the closed guard
        # lives, so check here: a closed client must not keep validating.
        client.ensure_open()
        cache = _resolve_cache(cache)
        if client_secret_key is not None:
            decoded_token = await _validate_with_client_secret(
                jwt,
                token_validation_config,
                client_secret_key,
                issuer,
                client,
                policy,
                cache,
            )
            if reject_kind is not None:
                reject_kind(decoded_token)
            await validate_async_claims(decoded_token, token_validation_config)
            log_validation_success(decoded_token)
            return decoded_token, PendingKeyBinding()
        (
            key_dict,
            alg,
            disco_doc_response,
            jwks_response,
        ) = await _discover_and_resolve_key(jwt, issuer, client, policy, cache)
        resolved_config = build_resolved_config(token_validation_config, key_dict, alg)

        try:
            decoded_token = decode_with_config(
                jwt,
                resolved_config,
                disco_doc_response.issuer,
                accept_token_issuers=access_token,
                access_token=access_token,
            )
        except SignatureVerificationException:
            decoded_token, pending = await _retry_with_refreshed_jwks(
                jwt,
                token_validation_config,
                disco_doc_response,
                client,
                cache,
                stale_response=jwks_response,
                access_token=access_token,
            )
        else:
            # RFC 8725 §3.1: one algorithm per key; see KeyAlgorithmBindings.
            pending = pending_key_binding(
                cache._jwks,
                (client.trust_scope, validate_jwks_uri(disco_doc_response)),
                key_dict,
                alg,
            )
    else:
        validate_config_for_manual_validation(token_validation_config)
        decoded_token = decode_with_config(
            jwt, token_validation_config, access_token=access_token
        )
        pending = PendingKeyBinding()

    if reject_kind is not None:
        reject_kind(decoded_token)
    await validate_async_claims(decoded_token, token_validation_config)
    log_validation_success(decoded_token)
    return decoded_token, pending


__all__ = [
    "TokenValidationConfig",
    "clear_discovery_cache",
    "clear_jwks_cache",
    "validate_token",
]
