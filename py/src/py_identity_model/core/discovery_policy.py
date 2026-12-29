"""
Discovery policy and discovery URL derivation for configurable security.

Inspired by Duende IdentityModel's DiscoveryPolicy, this module provides
configurable validation for OpenID Connect discovery operations.

Default policy enforces strict HTTPS with a loopback exception for
development. Use a relaxed policy for testing environments.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
import ipaddress
from urllib.parse import urlparse, urlsplit

from ..exceptions import ConfigurationException, DiscoveryHTTPSRequiredError


_WELL_KNOWN_PATH = "/.well-known/openid-configuration"
_OAUTH_WELL_KNOWN_PATH = "/.well-known/oauth-authorization-server"
_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
_CONTROL_CHARS = frozenset(map(chr, [*range(0x20), 0x7F]))


class DiscoveryLocation(Enum):
    """Where the metadata document for an issuer is fetched from."""

    OPENID_CONFIGURATION = "openid-configuration"
    """OpenID Connect Discovery 1.0 §4.1: the issuer with any terminating ``/``
    removed and ``/.well-known/openid-configuration`` appended."""
    OAUTH_AUTHORIZATION_SERVER = "oauth-authorization-server"
    """RFC 8414 §3.1: ``/.well-known/oauth-authorization-server`` inserted
    between the issuer's host and its path, with any terminating ``/`` of the
    path removed."""


@dataclass(frozen=True, kw_only=True)
class DiscoveryPolicy:
    """Configurable security policy for discovery document validation.

    Controls how strictly the library validates discovery documents
    and their endpoints. The default is strict (production-safe).

    Attributes:
        require_https: Require HTTPS for the discovery endpoint and
            all advertised endpoints. Set ``False`` for development
            against HTTP servers.
        allow_http_on_loopback: Allow HTTP when the host is
            ``localhost``, ``127.0.0.1``, or ``::1``. Only applies
            when ``require_https`` is ``True``.
        validate_issuer: Validate the ``issuer`` field in the
            discovery document.
        validate_endpoints: Validate that advertised endpoint URLs
            are well-formed.
        additional_endpoint_base_addresses: Extra base URLs that
            advertised endpoints are allowed to use (for multi-domain
            or CDN setups).
        authority: Expected authority (scheme + host) for endpoint
            validation. The issuer's authority is always allowed; this adds
            another. When ``None``, only the issuer's authority (plus
            ``additional_endpoint_base_addresses``) is allowed.
        allow_loopback_endpoints: Allow ``mtls_endpoint_aliases`` to target a
            loopback address (``127.0.0.0/8`` / ``::1``) for local development.
            Default ``False`` — a loopback-routed mTLS request is a limited SSRF
            to the client's own host, so it must be opted into. Link-local
            (cloud metadata, ``169.254.0.0/16``) and RFC1918/reserved hosts stay
            blocked regardless of this flag. Distinct from
            ``allow_http_on_loopback`` (which relaxes only the HTTPS scheme
            requirement, not internal-IP routing).
        location: Where the metadata document is fetched from, built from
            the issuer: :attr:`DiscoveryLocation.OPENID_CONFIGURATION` (the
            default) or :attr:`DiscoveryLocation.OAUTH_AUTHORIZATION_SERVER`.
            Either way the document's ``issuer`` must equal the configured
            issuer exactly.
    """

    require_https: bool = True
    allow_http_on_loopback: bool = True
    validate_issuer: bool = True
    validate_endpoints: bool = True
    additional_endpoint_base_addresses: list[str] = field(default_factory=list)
    authority: str | None = None
    allow_loopback_endpoints: bool = False
    location: DiscoveryLocation = DiscoveryLocation.OPENID_CONFIGURATION

    def cache_key(self) -> tuple:
        """A hashable, canonical identity of this policy for cache partitioning.

        The discovery cache keys entries on ``(issuer, policy.cache_key())`` so a
        response admitted under a lax policy is never served to a caller running a
        stricter one — the policy-bypass guard that previously keyed on
        ``require_https`` alone. Every field that influences how a discovery
        document is validated (see ``validate_and_parse_discovery_response``) is
        included, so two policies produce equal keys iff they would validate a
        document identically. ``additional_endpoint_base_addresses`` is frozen to
        a tuple so the whole result is hashable.
        """
        return (
            self.require_https,
            self.allow_http_on_loopback,
            self.validate_issuer,
            self.validate_endpoints,
            tuple(self.additional_endpoint_base_addresses),
            self.authority,
            self.allow_loopback_endpoints,
            self.location,
        )


def is_loopback(host: str) -> bool:
    """Check if a host is a loopback address.

    Recognizes ``localhost``, ``127.0.0.1``, ``::1``, and
    ``127.x.x.x`` addresses. Uses ``ipaddress`` for safe parsing
    so that DNS names like ``127.evil.com`` are not matched.
    """
    if host in _LOOPBACK_HOSTS:
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def discovery_document_url(
    issuer: str,
    location: DiscoveryLocation = DiscoveryLocation.OPENID_CONFIGURATION,
) -> str:
    """The metadata document URL for *issuer* under *location*.

    - :attr:`DiscoveryLocation.OPENID_CONFIGURATION` (OpenID Connect Discovery
      1.0 §4.1): any terminating ``/`` is removed from the issuer and
      ``/.well-known/openid-configuration`` is appended, so
      ``https://example.com/issuer1`` maps to
      ``https://example.com/issuer1/.well-known/openid-configuration``.
    - :attr:`DiscoveryLocation.OAUTH_AUTHORIZATION_SERVER` (RFC 8414 §3.1):
      ``/.well-known/oauth-authorization-server`` is inserted between the host
      and the path, with any terminating ``/`` of the path removed, so
      ``https://example.com/issuer1`` maps to
      ``https://example.com/.well-known/oauth-authorization-server/issuer1``.

    Args:
        issuer: The issuer identifier: an ``http``/``https`` URL with a host
            and no query or fragment.
        location: Which rule builds the URL.

    Returns:
        The metadata document URL.

    Raises:
        ConfigurationException: If *issuer* is empty, is not a valid
            ``http``/``https`` URL with a host, has a query or fragment, or
            is a metadata document URL rather than an issuer.
    """
    if not isinstance(issuer, str) or not issuer:
        raise ConfigurationException("Issuer cannot be empty")

    # urlsplit silently drops leading whitespace and control characters, and
    # tab/CR/LF anywhere; refuse them so the returned URL is what was checked.
    if issuer[0].isspace() or any(c in _CONTROL_CHARS for c in issuer):
        raise ConfigurationException("Issuer is not a valid URL")
    try:
        parsed = urlsplit(issuer)
        hostname = parsed.hostname
    except ValueError:
        raise ConfigurationException("Issuer is not a valid URL") from None
    if parsed.scheme not in ("http", "https"):
        raise ConfigurationException("Issuer must be an HTTP or HTTPS URL")
    if not hostname:
        raise ConfigurationException("Issuer must include a host")
    # "?" and "#" are checked on the string: urlsplit reports an empty query
    # or fragment for a bare "?" or "#".
    if "?" in issuer or "#" in issuer:
        raise ConfigurationException(
            "Issuer must not contain query or fragment components"
        )

    path = parsed.path.rstrip("/")
    if path.endswith((_WELL_KNOWN_PATH, _OAUTH_WELL_KNOWN_PATH)) or path.startswith(
        _OAUTH_WELL_KNOWN_PATH + "/"
    ):
        raise ConfigurationException("Expected an issuer, got a discovery document URL")

    if location is DiscoveryLocation.OAUTH_AUTHORIZATION_SERVER:
        # No query or fragment, so the issuer is "<scheme>://<authority>"
        # followed by exactly parsed.path.
        origin = issuer[: len(issuer) - len(parsed.path)]
        return origin + _OAUTH_WELL_KNOWN_PATH + path
    return issuer.rstrip("/") + _WELL_KNOWN_PATH


def resolve_discovery_policy(
    policy: DiscoveryPolicy | None,
    require_https: bool,
) -> DiscoveryPolicy:
    """Resolve the effective discovery policy for a cached validation call.

    Encodes the single precedence rule shared by the sync and async cached
    ``validate_token`` paths: an explicit ``policy`` governs when provided;
    otherwise fall back to a default policy carrying only the legacy
    ``require_https`` toggle. In :class:`TokenValidationConfig` terms,
    ``discovery_policy`` wins over ``require_https`` — the boolean is the
    narrow, pre-existing knob and the full policy is the general one.
    """
    if policy is not None:
        return policy
    return DiscoveryPolicy(require_https=require_https)


def validate_url_scheme(
    url: str | None,
    policy: DiscoveryPolicy,
) -> None:
    """Validate a URL's scheme against the discovery policy.

    Args:
        url: The URL to validate.
        policy: The discovery policy to apply.

    Raises:
        ConfigurationException: If the URL scheme violates the policy.
    """
    if not url:
        raise ConfigurationException("URL cannot be empty")

    parsed = urlparse(url)

    if not parsed.scheme:
        raise ConfigurationException(f"URL must include a scheme: {url}")

    # Always restrict to HTTP/HTTPS regardless of require_https setting
    # to prevent SSRF via ftp://, file://, gopher://, etc.
    if parsed.scheme not in ("http", "https"):
        raise ConfigurationException(
            f"URL must use HTTP or HTTPS scheme, got: {parsed.scheme}"
        )

    if not policy.require_https:
        return

    if parsed.scheme == "https":
        return

    if parsed.scheme == "http" and policy.allow_http_on_loopback:
        host = parsed.hostname or ""
        if is_loopback(host):
            return

    raise DiscoveryHTTPSRequiredError(
        f"HTTPS is required by discovery policy. "
        f"Got: {url}. Set require_https=False or use a loopback address."
    )


def _upstream_fetch_attempted(address: str, policy: DiscoveryPolicy) -> bool:
    """Return ``True`` when an upstream fetch was actually attempted for *address*.

    *address* is the URL fetched, or for discovery the issuer it is built
    from: both share the scheme and host the check reads.

    ``get_discovery_document`` / ``get_jwks`` short-circuit to an *unsuccessful*
    response **before any network I/O** only when the pre-flight scheme check
    (:func:`validate_url_scheme`) rejects the address. Every other unsuccessful
    outcome — a ``429``/``5xx`` upstream response, a connection error/timeout —
    followed a real network round trip.

    Both users need those round trips *including the failed ones*, so neither
    can gate on ``response.is_successful``. The fetch-volume counters report an
    outage by them, and the refresh backoff holds back the next one. A
    scheme-rejected request did no upstream work and says nothing about the
    provider, so it is neither counted nor held against it. This re-parses the
    same policy the fetch applied, with no side effects.
    """
    try:
        validate_url_scheme(address, policy)
    except ConfigurationException:
        return False
    return True


__all__ = [
    "DiscoveryLocation",
    "DiscoveryPolicy",
    "discovery_document_url",
    "is_loopback",
    "resolve_discovery_policy",
    "validate_url_scheme",
]
