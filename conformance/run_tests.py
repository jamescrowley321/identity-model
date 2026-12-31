#!/usr/bin/env python3
"""OIDF conformance suite test runner.

Automates test plan creation and execution against the OpenID Foundation
conformance suite, driving the RP harness through each test module.
"""

from __future__ import annotations

import argparse
import base64
from dataclasses import dataclass, replace
from email.message import Message
from enum import StrEnum
from html.parser import HTMLParser
import json
import logging
import os
from pathlib import Path
import re
import shutil
import sys
import textwrap
import time
from urllib.parse import urljoin, urlparse
import zipfile

from cryptography.hazmat.primitives.asymmetric import ec
import httpx


logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)-8s %(message)s",
)
logger = logging.getLogger("conformance-runner")

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

SUITE_BASE_URL = "https://localhost.emobix.co.uk:8443"
RP_BASE_URL = "http://localhost:8888"
POLL_INTERVAL = 2  # seconds
MAX_POLL_ATTEMPTS = 60  # 2 minutes max per test

LOCAL_HOSTNAMES = frozenset(
    {
        "localhost",
        "127.0.0.1",
        "::1",
        "localhost.emobix.co.uk",
    }
)


def _is_local_suite(url: str) -> bool:
    """Check if the suite URL points to a local conformance instance."""
    hostname = urlparse(url).hostname or ""
    return hostname in LOCAL_HOSTNAMES


# Plans whose OP calls the RP server-to-server, keyed to the call it makes. A
# hosted suite cannot reach any harness (py, go or rust) at the runner's
# localhost, so these plans need the RP's publicly reachable base URL
# (--rp-public-url). The FAPI 2.0 plans make no such call: the suite reads the
# client keys from the registered jwks and PAR carries the request by value.
# The browser-facing URLs (redirect_uri, post_logout_redirect_uri) stay on
# RP_BASE_URL: the runner itself plays the user agent and follows them.
OP_CALLBACK_PROFILES = {
    "dynamic-rp": (
        "fetches each signed request object from the RP's "
        "/request-object/{id} (the plan forces request_type=request_uri)"
    ),
    "rpinitiated-logout-rp": (
        "POSTs a Logout Token to the RP's /backchannel-logout (the plan stops "
        "unless the client registers a back- or front-channel logout URI)"
    ),
    "backchannel-logout-rp": ("POSTs a Logout Token to the RP's /backchannel-logout"),
}


def effective_rp_public_url(suite_url: str, rp_public_url: str | None) -> str | None:
    """Return the public RP URL to use against ``suite_url``.

    A local suite reaches the harness over the docker network, so a leftover
    public URL must not replace the config's ``backchannel_logout_uri`` there.
    """
    if not rp_public_url or _is_local_suite(suite_url):
        return None
    return rp_public_url


def rp_public_url_problem(
    profile: str, suite_url: str, rp_public_url: str | None
) -> str | None:
    """Return why ``profile`` cannot run against ``suite_url``, or ``None``.

    Only a hosted suite running an OP-callback plan needs a public RP URL; a
    local suite reaches the harness over the docker network.
    """
    if profile not in OP_CALLBACK_PROFILES or _is_local_suite(suite_url):
        return None
    if not rp_public_url:
        return (
            f"{profile} on a hosted suite needs --rp-public-url "
            f"(env CONFORMANCE_RP_PUBLIC_URL): the OP "
            f"{OP_CALLBACK_PROFILES[profile]}, and it cannot reach the harness "
            "at this machine's localhost"
        )
    parsed = urlparse(rp_public_url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return f"--rp-public-url {rp_public_url!r} is not an absolute http(s) URL"
    if parsed.hostname in LOCAL_HOSTNAMES:
        return (
            f"--rp-public-url {rp_public_url!r} is a local address the hosted "
            "suite cannot reach"
        )
    return None


def apply_rp_public_url(
    client_overrides: dict | None, rp_public_url: str | None
) -> dict | None:
    """Point the registered ``backchannel_logout_uri`` at the RP's public URL.

    The committed logout configs register the docker-network address the local
    suite uses; a hosted OP must be given the public one instead.
    """
    if (
        not rp_public_url
        or not client_overrides
        or "backchannel_logout_uri" not in client_overrides
    ):
        return client_overrides
    return {
        **client_overrides,
        "backchannel_logout_uri": f"{rp_public_url.rstrip('/')}/backchannel-logout",
    }


def rebase_rp_urls(client_overrides: dict | None, rp_base_url: str) -> dict | None:
    """Move the config's browser-facing RP URLs onto ``rp_base_url``.

    The committed configs spell them on the default ``RP_BASE_URL``; a harness
    published on another host port (per-worktree port offset) needs them on
    its own origin. Values on any other origin are left alone.
    """
    if not client_overrides:
        return client_overrides
    default = RP_BASE_URL.rstrip("/") + "/"
    target = rp_base_url.rstrip("/") + "/"

    def rebase(value: object) -> object:
        if isinstance(value, str) and value.startswith(default):
            return target + value[len(default) :]
        if isinstance(value, list):
            return [rebase(item) for item in value]
        return value

    return {key: rebase(value) for key, value in client_overrides.items()}


def rp_public_url_unreachable(rp_public_url: str) -> str | None:
    """Return why the harness is not usable at ``rp_public_url``, or ``None``.

    Fetches ``/health`` through the public URL (so it proves the ingress works,
    at least from here) and checks the harness hands the OP that same base in
    ``request_uri``; otherwise a plan would fail module by module much later.
    """
    base = rp_public_url.rstrip("/")
    try:
        response = httpx.get(f"{base}/health", timeout=15.0)
    except (httpx.HTTPError, httpx.InvalidURL) as exc:
        return f"RP harness not reachable at {base}/health: {exc}"
    if response.status_code != 200:
        return f"RP harness at {base}/health answered HTTP {response.status_code}"
    try:
        op_facing = str(response.json().get("op_facing_base_url", ""))
    except (ValueError, AttributeError):
        return f"{base}/health did not return the harness's JSON health body"
    if op_facing != base:
        return (
            f"the harness at {base} hands the OP {op_facing!r} as its base URL; "
            f"start it with RP_INTERNAL_BASE_URL={base}"
        )
    return None


def _parse_content_disposition_filename(disposition: str) -> str | None:
    """Extract the filename from a ``Content-Disposition`` header.

    Uses the stdlib ``email`` parser so quoted, token, and RFC 5987/2231
    extended (``filename*=``) forms are all handled correctly, rather than a
    greedy regex that over-captures multi-parameter headers and ignores
    ``filename*``. Returns ``None`` when no filename is present.
    """
    if not disposition:
        return None
    msg = Message()
    msg["content-disposition"] = disposition
    return msg.get_filename()


# ---------------------------------------------------------------------------
# Data models
# ---------------------------------------------------------------------------


@dataclass
class TestResult:
    """Result of a single conformance test module."""

    test_name: str
    test_id: str
    status: str  # PASSED, WARNING, FAILED, REVIEW, SKIPPED, INTERRUPTED
    log_url: str = ""
    detail: str = ""


class Expectation(StrEnum):
    """What the RP harness must have recorded for a module to pass.

    ``ACCEPT``: the harness completed the flow (result ``status: success``).
    ``REJECT``: the harness refused the flow (result ``status: error``) for one
    of the module's listed reason classes.
    ``NONE``: the module records no harness verdict (a declared-unsupported
    module the runner never drives, or one satisfied by registration alone);
    the suite's verdict stands on its own.
    """

    ACCEPT = "accept"
    REJECT = "reject"
    NONE = "none"


@dataclass(frozen=True)
class ModuleExpectation:
    """One module's entry in the expected-module manifest."""

    expect: Expectation
    reasons: frozenset[str] = frozenset()
    # Non-PASSED suite statuses (SKIPPED / WARNING) this module may end in,
    # each mapped to the reason it is acceptable.
    allowed_statuses: tuple[tuple[str, str], ...] = ()

    def allows(self, status: str) -> bool:
        return any(allowed == status for allowed, _ in self.allowed_statuses)


@dataclass(frozen=True)
class RPEvidence:
    """What the RP harness reported for one module.

    ``recorded`` is the harness's ``/results/{test_id}`` body (``None`` when it
    recorded nothing). ``crashes`` lists RP responses that show the harness
    failed rather than decided: an HTTP 5xx other than its deliberate 502, or a
    transport error talking to it.
    """

    recorded: dict | None
    crashes: tuple[str, ...] = ()
    # What the harness recorded after each earlier flow of a multi-flow
    # module (key rotation), before the last flow overwrote it.
    earlier: tuple[dict | None, ...] = ()


# ---------------------------------------------------------------------------
# Suite API client
# ---------------------------------------------------------------------------


CLIENT_SECRET_BASIC = "client_secret_basic"
# client_auth_type values of the plans whose client has no secret.
SECRETLESS_CLIENT_AUTH_METHODS = frozenset(
    {"private_key_jwt", "tls_client_auth", "self_signed_tls_client_auth"}
)
# Where the RP publishes the jwks the suite checks the client against: the
# assertion key (RFC 7523 §3) or the certificate as x5c (RFC 8705 §2.2). For
# tls_client_auth the config file registers the certificate subject (§2.1).
_REGISTERED_JWKS_PATHS = {
    "private_key_jwt": "/fapi2-jwks",
    "self_signed_tls_client_auth": "/fapi2-mtls-jwks",
}


class FapiClientAuth(StrEnum):
    """How a FAPI 2.0 client authenticates (the suite's ``client_auth_type``)."""

    PRIVATE_KEY_JWT = "private_key_jwt"
    MTLS = "mtls"


class FapiSenderConstraint(StrEnum):
    """What a FAPI 2.0 client's tokens are bound to (``sender_constrain``)."""

    DPOP = "dpop"
    MTLS = "mtls"


class FapiRequestMethod(StrEnum):
    """How the client pushes its request parameters (``fapi_request_method``)."""

    UNSIGNED = "unsigned"
    SIGNED_NON_REPUDIATION = "signed_non_repudiation"


class FapiResponseMode(StrEnum):
    """How the OP returns the authorization response (``fapi_response_mode``)."""

    PLAIN_RESPONSE = "plain_response"
    JARM = "jarm"


class FapiRequestType(StrEnum):
    """What the client asks for access with (``authorization_request_type``)."""

    SIMPLE = "simple"
    RAR = "rar"


# The RFC 9396 type a ``rar`` plan supports and the RP asks for. The suite
# compares only the type (EnsureEffectiveAuthorizationEndpointRequestContainsValidRAR).
AUTHORIZATION_DETAILS_TYPE = "payment_initiation"

FAPI_SECURITY_PROFILE_PLAN = "fapi2-security-profile-final-client-test-plan"
FAPI_MESSAGE_SIGNING_PLAN = "fapi2-message-signing-final-client-test-plan"
FAPI_PLANS = frozenset({FAPI_SECURITY_PROFILE_PLAN, FAPI_MESSAGE_SIGNING_PLAN})


@dataclass(frozen=True)
class FapiClient:
    """The choices a FAPI 2.0 plan variant makes for the client.

    ``signed_request`` and ``jarm`` are Message Signing's; the Security Profile
    uses neither. ``rar`` adds ``authorization_details`` to the request.
    """

    client_auth: FapiClientAuth
    sender_constraint: FapiSenderConstraint
    signed_request: bool = False
    jarm: bool = False
    rar: bool = False

    @property
    def presents_certificate(self) -> bool:
        """Whether the client uses its certificate, for either purpose."""
        return (
            self.client_auth is FapiClientAuth.MTLS
            or self.sender_constraint is FapiSenderConstraint.MTLS
        )


class ConformanceSuiteClient:
    """REST API client for the OIDF conformance suite."""

    def __init__(self, base_url: str, token: str | None = None) -> None:
        self.base_url = base_url.rstrip("/")
        headers: dict[str, str] = {}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        self.client = httpx.Client(
            verify=not _is_local_suite(base_url),
            timeout=30.0,
            headers=headers,
        )

    def create_plan(
        self,
        plan_name: str,
        variant: dict,
        alias: str,
        rp_base_url: str = RP_BASE_URL,
        publish: str = "",
        client_overrides: dict | None = None,
        server_jwks: dict | None = None,
    ) -> dict:
        """Create a test plan.

        ``publish`` controls whether the suite makes the plan's results publicly
        visible on the published-tests list: "" (default) keeps it private,
        "summary" / "everything" publish it. The downloadable plan export is
        available regardless of this setting.

        ``client_overrides`` is the config file's ``client`` block, merged over
        the default client registration. The logout profiles use it to register a
        ``backchannel_logout_uri`` / ``post_logout_redirect_uris`` (without which
        the OP cannot post a Back-Channel Logout Token or accept an RP-Initiated
        Logout redirect); FAPI 2.0 uses it to register the RP's public ``jwks``
        (for ``private_key_jwt`` assertion verification) and set
        ``token_endpoint_auth_method``. For the certified OIDC-client profiles the
        block is just ``{client_id, client_secret}``, so the merge is a no-op.
        A client whose ``client_auth_type`` uses no secret is registered without
        one, so the OP has nothing to accept a secret against.

        ``server_jwks`` supplies the OP's own signing key set — required by the
        FAPI 2.0 client plan's ``LoadServerJWKs`` step (the certified OIDC-client
        plans auto-generate theirs, so they pass ``None``).

        A variant with ``authorization_request_type=rar`` gets the ``resource``
        block that names the supported ``authorization_details`` type.

        Returns the plan response including plan ID and list of test modules.
        """
        # Build the plan configuration
        client_config = {
            "client_id": "conformance-rp",
            "client_secret": "conformance-rp-secret",
            "redirect_uri": f"{rp_base_url}/callback",
        }
        if client_overrides:
            client_config.update(client_overrides)
        if variant.get("client_auth_type") in SECRETLESS_CLIENT_AUTH_METHODS:
            client_config.pop("client_secret", None)
        server_config: dict = {"discoveryUrl": ""}
        if server_jwks:
            server_config["jwks"] = server_jwks
        plan_config = {
            "alias": alias,
            "description": f"py-identity-model conformance: {alias}",
            "publish": publish,
            "server": server_config,
            "client": client_config,
            "client2": {
                "client_id": "conformance-rp-2",
                "client_secret": "conformance-rp-2-secret",
            },
        }
        if variant.get("authorization_request_type") == FapiRequestType.RAR:
            plan_config["resource"] = {
                "authorization_details_types_supported": [AUTHORIZATION_DETAILS_TYPE]
            }

        # Variant is a single JSON-encoded query parameter (per official conformance.py)
        params: dict[str, str] = {"planName": plan_name}
        if variant:
            params["variant"] = json.dumps(variant)

        response = self.client.post(
            f"{self.base_url}/api/plan",
            params=params,
            json=plan_config,
        )
        response.raise_for_status()
        return response.json()

    def create_test_module(self, test_name: str, plan_id: str) -> dict:
        """Create a test module instance within a plan."""
        response = self.client.post(
            f"{self.base_url}/api/runner",
            params={"test": test_name, "plan": plan_id},
        )
        response.raise_for_status()
        return response.json()

    def start_test(self, module_id: str) -> dict:
        """Start a test module and return the response with exposed issuer info."""
        response = self.client.post(
            f"{self.base_url}/api/runner/{module_id}",
        )
        response.raise_for_status()
        return response.json()

    def get_test_info(self, module_id: str) -> dict:
        """Get current status of a test module."""
        response = self.client.get(
            f"{self.base_url}/api/info/{module_id}",
        )
        response.raise_for_status()
        return response.json()

    def get_test_log(self, module_id: str) -> list:
        """Get detailed log entries for a test module."""
        response = self.client.get(
            f"{self.base_url}/api/log/{module_id}",
        )
        response.raise_for_status()
        return response.json()

    def poll_until_done(self, module_id: str) -> dict:
        """Poll a test module until it reaches a terminal state."""
        for _ in range(MAX_POLL_ATTEMPTS):
            info = self.get_test_info(module_id)
            status = info.get("status", "UNKNOWN")
            if status in ("FINISHED", "INTERRUPTED"):
                return info
            logger.debug("Test %s status: %s", module_id, status)
            time.sleep(POLL_INTERVAL)
        return {"status": "TIMEOUT", "id": module_id}

    def download_plan_export(
        self, plan_id: str, kind: str = "export"
    ) -> tuple[str, bytes]:
        """Download a plan-results export zip for a completed plan.

        ``kind`` is "export" (JSON + RSA signature — cheap, tamper-evident, the
        suite's recommended CI artifact) or "exporthtml" (human-readable HTML).
        The endpoint shape mirrors the suite's own ``scripts/conformance.py``
        client: ``GET /api/plan/{kind}/{plan_id}``. Returns
        ``(filename, zip_bytes)`` where ``filename`` comes from the
        Content-Disposition header. Uses a longer read timeout than the default
        client because the suite generates the archive on demand.

        NOTE: this is NOT the OIDF certification package. The certification
        package (``POST /api/plan/{plan_id}/certificationpackage``) additionally
        requires a signed Certification of Conformance PDF and the RP
        client-side logs zip, and it publishes and permanently freezes the plan.
        That is the manual submission step (see #331) and is deliberately not
        automated here.
        """
        response = self.client.get(
            f"{self.base_url}/api/plan/{kind}/{plan_id}",
            timeout=120.0,
        )
        response.raise_for_status()
        content = response.content
        # The export is a zip; a 200 carrying an HTML proxy-error page or an
        # empty body would otherwise be written out as worthless "evidence".
        if not content.startswith(b"PK"):
            raise ValueError(
                f"plan export for {plan_id!r} is not a zip "
                f"(got {len(content)} bytes, content-type "
                f"{response.headers.get('content-type', 'unknown')!r})"
            )
        filename = (
            _parse_content_disposition_filename(
                response.headers.get("content-disposition", "")
            )
            or f"{plan_id}-{kind}.zip"
        )
        return filename, content


# ---------------------------------------------------------------------------
# RP driver
# ---------------------------------------------------------------------------


# Test type determines how the runner drives the RP for each test module.
# - "discovery_only": Just fetch discovery document (no auth flow)
# - "auth_no_userinfo": Full auth flow but skip UserInfo fetch
# - "auth_full": Full auth flow including UserInfo
# - "auth_double": Two sequential full auth flows (key rotation between flows)
DISCOVERY_ONLY_TESTS = frozenset(
    {
        "oidcc-client-test-discovery-openid-config",
    }
)
AUTH_NO_USERINFO_TESTS = frozenset(
    {
        "oidcc-client-test-discovery-jwks-uri-keys",
    }
)
DOUBLE_FLOW_TESTS = frozenset(
    {
        "oidcc-client-test-signing-key-rotation",
    }
)
# Dynamic RP: modules whose auth flow needs a dynamically-registered client
# (the plan has no pre-configured client_id).
DYNAMIC_AUTH_TESTS = frozenset(
    {
        "oidcc-client-test-discovery-jwks-uri-keys",
        "oidcc-client-test-idtoken-sig-none",
        "oidcc-client-test-signing-key-rotation",
        "oidcc-client-test-signing-key-rotation-just-before-signing",
        "oidcc-client-test-userinfo-signed",
        "oidcc-client-test-request-uri-signed-rs256",
        "oidcc-client-test-request-uri-signed-none",
    }
)
# Dynamic RP: modules satisfied by the registration step alone (no auth flow),
# so driving an auth flow afterwards would be an illegal FINISHED -> RUNNING.
DYNAMIC_REGISTER_ONLY_TESTS = frozenset(
    {
        "oidcc-client-test-dynamic-registration",
    }
)

# Logout profiles (the RP-side certification plans oidcc-client-rp-initiated-
# logout-rp-basic and oidcc-client-back-channel-logout-rp-basic). Every module
# in these plans is driven the same way: a normal login, then an RP-Initiated
# Logout. For RP-Initiated Logout the OP redirects to /post-logout-callback; for
# Back-Channel Logout the OP additionally posts a Logout Token to the RP's
# registered /backchannel-logout while it processes the end-session request.
LOGOUT_PROFILES = frozenset(
    {
        "rpinitiated-logout-rp",
        "backchannel-logout-rp",
    }
)

# Modules for an OPTIONAL feature the library does not support, with the reason.
# The RP declares non-support rather than driving a doomed flow: the module is
# recorded SKIPPED with the reason and never sent to the suite. This is a
# declared non-support for OIDF certification, not a masked failure.
_NO_WEBFINGER = (
    "py-identity-model does not implement WebFinger issuer discovery (OpenID "
    "Connect Discovery 1.0 §2, which is OPTIONAL); it takes the issuer as input"
)
DECLARED_UNSUPPORTED_TESTS = {
    # An unsigned (alg=none) request object is a security downgrade.
    "oidcc-client-test-request-uri-signed-none": (
        "py-identity-model does not create unsigned (alg=none) request objects "
        "(SUPPORTED_SIGNING_ALGORITHMS excludes 'none' by design)"
    ),
    "oidcc-client-test-discovery-webfinger-acct": _NO_WEBFINGER,
    "oidcc-client-test-discovery-webfinger-url": _NO_WEBFINGER,
}


def _get_test_type(test_name: str) -> str:
    """Determine the flow type for a given test module."""
    if test_name in DISCOVERY_ONLY_TESTS:
        return "discovery_only"
    if test_name in AUTH_NO_USERINFO_TESTS:
        return "auth_no_userinfo"
    if test_name in DOUBLE_FLOW_TESTS:
        return "auth_double"
    logger.info(
        "Test '%s' not in any special category, using auth_full flow", test_name
    )
    return "auth_full"


# The harness answers a flow it deliberately refused (discovery failure, issuer
# mismatch, missing endpoint) with 502 and records the refusal. Any other 5xx
# from the RP is the harness failing, not the RP deciding.
HARNESS_REJECTION_STATUS = 502


def _origin(url: str) -> tuple[str, str, int | None]:
    parsed = urlparse(url)
    return parsed.scheme, parsed.hostname or "", parsed.port


def _rp_crashes(responses: list[httpx.Response], rp_base_url: str) -> list[str]:
    """RP responses in a driven flow that show the harness crashed."""
    rp_origin = _origin(rp_base_url)
    return [
        f"RP returned HTTP {r.status_code} at {r.url.path}"
        for r in responses
        if _origin(str(r.url)) == rp_origin
        and r.status_code >= httpx.codes.INTERNAL_SERVER_ERROR
        and r.status_code != HARNESS_REJECTION_STATUS
    ]


def _rp_transport_crash(exc: httpx.HTTPError, rp_base_url: str) -> list[str]:
    """A transport error is a crash when the failed request targeted the RP."""
    try:
        url = str(exc.request.url)
    except RuntimeError:
        return []
    if _origin(url) != _origin(rp_base_url):
        return []
    return [f"RP request failed at {urlparse(url).path}: {exc}"]


def drive_rp_discover(
    rp_base_url: str,
    issuer: str,
    test_id: str,
    test_name: str = "",
    profile: str = "",
    client_auth_method: str | None = None,
) -> list[str]:
    """Hit the RP's /discover endpoint to fetch discovery without starting an auth flow.

    Used for Config RP discovery-only tests where the suite only needs to
    observe the RP fetching the openid-configuration document. With an mTLS
    ``client_auth_method`` the suite advertises the token endpoint on its mTLS
    origin, which the RP accepts for those methods only.
    """
    params = {
        "issuer": issuer,
        "test_id": test_id,
        "test_name": test_name,
        "profile": profile,
    }
    if client_auth_method is not None:
        params["client_auth_method"] = client_auth_method

    with httpx.Client(verify=False, timeout=30.0) as client:
        try:
            response = client.get(f"{rp_base_url}/discover", params=params)
            logger.info(
                "RP discover completed: status=%d",
                response.status_code,
            )
        except httpx.HTTPError as exc:
            logger.warning("RP discover HTTP error (may be expected): %s", exc)
            return _rp_transport_crash(exc, rp_base_url)
    return _rp_crashes([response], rp_base_url)


def drive_rp_register(
    rp_base_url: str,
    issuer: str,
    test_name: str = "",
    profile: str = "",
) -> tuple[str | None, list[str]]:
    """Register the RP dynamically (RFC 7591) for a Dynamic RP test module.

    The Dynamic RP plan has no pre-configured client, so the RP must register
    itself with each per-test OP before the auth flow. Returns the issued
    client_id (which the runner passes to /authorize; the RP fills the matching
    secret from its remembered registration), or None if registration did not
    complete, together with the harness crashes seen (see :func:`_rp_crashes`).
    """
    params = {"issuer": issuer, "test_name": test_name, "profile": profile}
    with httpx.Client(verify=False, timeout=30.0) as client:
        try:
            response = client.get(f"{rp_base_url}/register", params=params)
        except httpx.HTTPError as exc:
            logger.warning("RP register HTTP error (may be expected): %s", exc)
            return None, _rp_transport_crash(exc, rp_base_url)
    if response.is_success:
        client_id = response.json().get("client_id")
        logger.info("RP registered dynamically: client_id=%s", client_id)
        return client_id, []
    logger.warning("RP register returned status=%d", response.status_code)
    return None, _rp_crashes([response], rp_base_url)


class _FormPostParser(HTMLParser):
    """Parse an HTML form_post response to extract the action URL and fields."""

    def __init__(self) -> None:
        super().__init__()
        self.action: str = ""
        self.method: str = ""
        self.fields: dict[str, str] = {}

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_dict = dict(attrs)
        if tag == "form":
            self.action = attr_dict.get("action", "") or ""
            self.method = (attr_dict.get("method", "") or "").upper()
            self.fields = {}
        elif tag == "input" and (attr_dict.get("type") or "").lower() == "hidden":
            name = attr_dict.get("name") or ""
            value = attr_dict.get("value") or ""
            if name:
                self.fields[name] = value


def _parse_form_post(html: str) -> tuple[str, dict[str, str]] | None:
    """Extract action URL and hidden fields from a form_post HTML response.

    Returns (action_url, fields) or None if no POST form found.
    """
    parser = _FormPostParser()
    parser.feed(html)
    if parser.method == "POST" and parser.action:
        return parser.action, parser.fields
    return None


def drive_rp_authorize(
    rp_base_url: str,
    issuer: str,
    client_id: str,
    client_secret: str,
    test_id: str,
    use_pkce: bool = False,
    skip_userinfo: bool = False,
    use_request_uri: bool = False,
    test_name: str = "",
    profile: str = "",
    fapi_client: FapiClient | None = None,
    refresh: bool = False,
    prompt: str | None = None,
    max_age: int | None = None,
    id_token_signed_response_alg: str | None = None,
    userinfo_token_placement: str | None = None,
    client_auth_method: str | None = None,
) -> list[str]:
    """Hit the RP's /authorize endpoint to start an auth flow.

    ``prompt`` and ``max_age`` ride on the authorization request when set
    (OIDC Core §3.1.2.1); the form-post-error module requires ``prompt=none``
    with ``max_age=0``. ``id_token_signed_response_alg`` is the MAC algorithm
    the client is registered with: the RP then verifies the ID Token with
    ``client_secret`` (OIDC Core §3.1.3.7 step 8). ``userinfo_token_placement``
    is where the RP puts the access token on the UserInfo request (RFC 6750
    §2.1, §2.2); unset, it uses the Authorization header. ``client_auth_method``
    is how the RP authenticates at the token endpoint of a plain code flow.
    ``fapi_client`` makes it a FAPI 2.0 flow with that client's choices.

    The RP will redirect to the conformance suite's OP, which handles
    the entire flow and redirects back to /callback. We just need to
    follow the redirects.

    In form_post mode, the OP returns an HTML page with a self-submitting
    form instead of a redirect. We detect this and POST the form data
    to the callback URL ourselves.

    Returns the harness crashes seen along the way (see :func:`_rp_crashes`).
    """
    params = {
        "issuer": issuer,
        "client_id": client_id,
        "client_secret": client_secret,
        "test_id": test_id,
        "test_name": test_name,
        "profile": profile,
        "use_pkce": str(use_pkce).lower(),
        "skip_userinfo": str(skip_userinfo).lower(),
        "use_request_uri": str(use_request_uri).lower(),
        "fapi2": str(fapi_client is not None).lower(),
        "jarm": str(fapi_client is not None and fapi_client.jarm).lower(),
        "signed_request": str(
            fapi_client is not None and fapi_client.signed_request
        ).lower(),
        "refresh": str(refresh).lower(),
    }
    if fapi_client is not None:
        params["fapi_client_auth"] = fapi_client.client_auth
        params["fapi_sender_constraint"] = fapi_client.sender_constraint
        if fapi_client.rar:
            params["authorization_details_type"] = AUTHORIZATION_DETAILS_TYPE
    if prompt is not None:
        params["prompt"] = prompt
    if max_age is not None:
        params["max_age"] = str(max_age)
    if id_token_signed_response_alg is not None:
        params["id_token_signed_response_alg"] = id_token_signed_response_alg
    if userinfo_token_placement is not None:
        params["userinfo_token_placement"] = userinfo_token_placement
    if client_auth_method is not None:
        params["client_auth_method"] = client_auth_method

    # Follow all redirects through the full auth flow
    seen: list[httpx.Response] = []
    with httpx.Client(verify=False, timeout=30.0, follow_redirects=True) as client:
        try:
            response = client.get(f"{rp_base_url}/authorize", params=params)
            seen.extend([*response.history, response])
            logger.info(
                "RP flow completed: status=%d, url=%s",
                response.status_code,
                response.url,
            )

            # Handle form_post: OP returns HTML with a self-submitting form
            content_type = response.headers.get("content-type", "")
            if response.status_code == httpx.codes.OK and "text/html" in content_type:
                form_data = _parse_form_post(response.text)
                if form_data:
                    action_url, fields = form_data
                    # The form's action attribute may be a relative URL
                    # (e.g. "/test/a/alias/callback"). httpx rejects
                    # relative URLs with httpx.InvalidURL, which does NOT
                    # inherit from httpx.HTTPError and would escape the
                    # exception handler below. Resolve the action URL
                    # against the current response URL first so the POST
                    # target is always absolute.
                    resolved_action = urljoin(str(response.url), action_url)
                    logger.info(
                        "Form post detected, submitting to %s with %d fields",
                        resolved_action,
                        len(fields),
                    )
                    post_response = client.post(resolved_action, data=fields)
                    seen.extend([*post_response.history, post_response])
                    if post_response.is_error:
                        logger.warning(
                            "Form post callback failed: status=%d, url=%s",
                            post_response.status_code,
                            post_response.url,
                        )
                    else:
                        logger.info(
                            "Form post submitted: status=%d, url=%s",
                            post_response.status_code,
                            post_response.url,
                        )
        except (httpx.HTTPError, httpx.InvalidURL) as exc:
            # httpx.InvalidURL is caught defensively here even though the
            # urljoin above should prevent it — if a future edit to the
            # form_post handler regresses the resolution, we'd rather log
            # and continue than crash the runner process uncaught.
            logger.warning("RP flow HTTP error (may be expected): %s", exc)
            crashes = _rp_crashes(seen, rp_base_url)
            if isinstance(exc, httpx.HTTPError):
                crashes += _rp_transport_crash(exc, rp_base_url)
            return crashes
    return _rp_crashes(seen, rp_base_url)


def drive_rp_logout(
    rp_base_url: str,
    issuer: str,
    client_id: str,
    client_secret: str,
    test_id: str,
    test_name: str = "",
    profile: str = "",
) -> list[str]:
    """Drive a login followed by an RP-Initiated Logout for a logout profile.

    Both logout profiles (RP-Initiated and Back-Channel) start the same way: the
    RP must have a live login before it can log out, so this first drives a full
    auth flow (which the RP records as ``_last_logout_context``), then hits the
    RP's ``/logout`` endpoint. ``/logout`` redirects the user agent to the OP's
    end-session endpoint; following the redirects carries the flow through the
    OP back to ``/post-logout-callback`` (RP-Initiated Logout state round-trip).

    For the Back-Channel profile the OP additionally posts a Logout Token to the
    RP's registered ``backchannel_logout_uri`` while it processes the end-session
    request — that is a server-to-server call the RP handles on its own, so no
    extra driving is needed here.

    The RP always sends a ``state`` on the logout request and checks the value
    the OP returns.
    """
    # Step 1: log in so the RP has an id_token_hint + end_session endpoint.
    crashes = drive_rp_authorize(
        rp_base_url=rp_base_url,
        issuer=issuer,
        client_id=client_id,
        client_secret=client_secret,
        test_id=test_id,
        test_name=test_name,
        profile=profile,
    )

    # Step 2: initiate RP-Initiated Logout and follow the redirect chain.
    params = {"test_name": test_name, "profile": profile}
    with httpx.Client(verify=False, timeout=30.0, follow_redirects=True) as client:
        try:
            response = client.get(f"{rp_base_url}/logout", params=params)
            logger.info(
                "RP logout flow completed: status=%d, url=%s",
                response.status_code,
                response.url,
            )
        except (httpx.HTTPError, httpx.InvalidURL) as exc:
            logger.warning("RP logout HTTP error (may be expected): %s", exc)
            if isinstance(exc, httpx.HTTPError):
                crashes += _rp_transport_crash(exc, rp_base_url)
            return crashes
    return crashes + _rp_crashes([*response.history, response], rp_base_url)


# ---------------------------------------------------------------------------
# Test execution
# ---------------------------------------------------------------------------


def _clear_rp_cache(rp_base_url: str) -> None:
    """Clear the RP's library caches before each test module.

    The conformance suite reconfigures the OP between tests. Stale
    discovery/JWKS caches cause signature verification failures and
    30s-per-retry backoff timeouts.
    """
    try:
        with httpx.Client(verify=False, timeout=5.0) as client:
            response = client.post(f"{rp_base_url}/clear-cache")
            response.raise_for_status()
            logger.info("Cleared RP caches: %s", response.json())
    except httpx.HTTPError as exc:
        logger.warning("Failed to clear RP caches (continuing): %s", exc)


def _fetch_rp_jwks(rp_base_url: str, path: str = "/fapi2-jwks") -> dict:
    """Fetch one of the RP's public JWKS endpoints from the harness.

    The harness generates its client key material at startup and exposes the
    public half at ``/fapi2-jwks`` (private_key_jwt signing key) and
    ``/fapi2-mtls-jwks`` (the mTLS client certificate, with x5c). Registering the
    right one with the suite lets the OP verify the RP's ``private_key_jwt``
    assertions or match its TLS-presented certificate. Raises if unreachable —
    a plan without its registered client key cannot pass.
    """
    with httpx.Client(verify=False, timeout=10.0) as client:
        response = client.get(f"{rp_base_url}{path}")
        response.raise_for_status()
        jwks = response.json()
    logger.info("Fetched RP JWKS from %s (%d key(s))", path, len(jwks.get("keys", [])))
    return jwks


def _fapi_client_registration(client: FapiClient, rp_base_url: str) -> dict:
    """The client a FAPI 2.0 plan registers with the suite.

    The authentication method decides the ``jwks``: the assertion key (RFC 7523
    §3), or the certificate as ``x5c`` (RFC 8705 §2.2). The suite compares the
    certificate it receives over TLS with the registered PEM ``certificate``
    (EnsureClientCertificateMatches), so a client that presents one for either
    purpose registers it. Only an mTLS sender constraint asks for
    certificate-bound tokens (RFC 8705 §3.4). An mTLS client that signs its
    request adds the signing key to its ``jwks``: the suite verifies the request
    object with a registered key (ValidateRequestObjectSignature).
    """
    method = {
        FapiClientAuth.PRIVATE_KEY_JWT: "private_key_jwt",
        FapiClientAuth.MTLS: "self_signed_tls_client_auth",
    }[client.client_auth]
    jwks = _fetch_rp_jwks(rp_base_url, _REGISTERED_JWKS_PATHS[method])
    if client.signed_request and client.client_auth is FapiClientAuth.MTLS:
        signing_jwks = _fetch_rp_jwks(
            rp_base_url, _REGISTERED_JWKS_PATHS["private_key_jwt"]
        )
        jwks = {"keys": [*jwks["keys"], *signing_jwks["keys"]]}
    registration: dict = {
        "jwks": jwks,
        "token_endpoint_auth_method": method,
        # The RP requests the minimal ``openid`` scope; the suite requires
        # the registered client scope to match it exactly
        # (EnsureRequestedScopeIsEqualToConfiguredScope).
        "scope": "openid",
    }
    if client.presents_certificate:
        certificate_jwks = _fetch_rp_jwks(
            rp_base_url, _REGISTERED_JWKS_PATHS["self_signed_tls_client_auth"]
        )
        [certificate_jwk] = certificate_jwks["keys"]
        # RFC 7517 §4.7: the first x5c value is the key's own certificate.
        x5c = certificate_jwk["x5c"][0]
        registration["certificate"] = (
            "-----BEGIN CERTIFICATE-----\n"
            + "\n".join(textwrap.wrap(x5c, 64))
            + "\n-----END CERTIFICATE-----\n"
        )
    if client.sender_constraint is FapiSenderConstraint.MTLS:
        registration["tls_client_certificate_bound_access_tokens"] = True
    if client.jarm:
        # The alg the OP must sign the authorization response with: the one of
        # its supplied signing key (_generate_server_signing_jwks), so the RP can
        # verify the response.
        registration["authorization_signed_response_alg"] = "ES256"
    return registration


# Octets in a P-256 coordinate or private value (RFC 7518 §6.2.1.2, §6.2.2.1).
P256_OCTETS = 32


def _b64u_p256(value: int) -> str:
    """base64url-encode a P-256 coordinate or private value at full width.

    RFC 7518 §6.2.1.2: the octet string MUST be the full size of a coordinate
    for the curve. A value with a leading zero byte encoded shorter is refused
    by the RP ("Coords should be 32 bytes"), which failed a whole plan.
    """
    raw = value.to_bytes(P256_OCTETS, "big")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _generate_server_signing_jwks() -> dict:
    """Generate an ephemeral server signing JWKS for the FAPI 2.0 client plan.

    Unlike the certified OIDC-client plans (whose ``GenerateServerConfiguration``
    step auto-mints the OP's keys), the FAPI 2.0 client plan uses
    ``GenerateServerConfigurationMTLS`` + ``LoadServerJWKs``, which require the
    plan config to *supply* the OP's own signing key set under ``server.jwks``.
    The suite then adds decoy keys, so the set must contain exactly one signing
    key of a supported variant — a single ES256 (P-256) key satisfies the FAPI
    2.0 PS256/ES256 allow-list. These keys are the *test OP's*, ephemeral per run;
    the RP never holds their private half.
    """
    key = ec.generate_private_key(ec.SECP256R1())
    numbers = key.private_numbers()
    public = numbers.public_numbers
    private_jwk = {
        "kty": "EC",
        "crv": "P-256",
        "use": "sig",
        "alg": "ES256",
        "kid": "py-idm-conformance-server-es256",
        "x": _b64u_p256(public.x),
        "y": _b64u_p256(public.y),
        "d": _b64u_p256(numbers.private_value),
    }
    return {"keys": [private_jwk]}


# ---------------------------------------------------------------------------
# Expected-module manifest and per-module verdict
# ---------------------------------------------------------------------------

MANIFEST_PATH = Path(__file__).parent / "expected_modules.json"

# Suite statuses a module may end in only when its manifest entry allows them.
ALLOWLISTABLE_STATUSES = frozenset({"SKIPPED", "WARNING"})

HARNESS_SUCCESS = "success"
HARNESS_ERROR = "error"
# The harness saw a rejection it could not tie to a flow after the module's
# flow had succeeded; the module's outcome is unknown, so it fails.
HARNESS_CONFLICT = "conflict"


class ManifestError(Exception):
    """The expected-module manifest is malformed or has no entry for a plan."""


def _parse_module_expectation(plan: str, name: str, raw: dict) -> ModuleExpectation:
    where = f"{plan}/{name}"
    if not isinstance(raw, dict):
        raise ManifestError(f"{where}: entry must be an object")
    unknown = set(raw) - {"expect", "reasons", "allow"}
    if unknown:
        raise ManifestError(f"{where}: unknown keys {sorted(unknown)}")
    try:
        expect = Expectation(raw.get("expect"))
    except ValueError as exc:
        raise ManifestError(f"{where}: invalid expect {raw.get('expect')!r}") from exc
    raw_reasons = raw.get("reasons", [])
    if not isinstance(raw_reasons, list) or not all(
        isinstance(reason, str) for reason in raw_reasons
    ):
        raise ManifestError(f"{where}: reasons must be a list of strings")
    reasons = frozenset(raw_reasons)
    if expect is Expectation.REJECT and not reasons:
        raise ManifestError(f"{where}: a reject module must list its reasons")
    if expect is not Expectation.REJECT and reasons:
        raise ManifestError(f"{where}: only reject modules take reasons")
    allow = raw.get("allow", {})
    if not isinstance(allow, dict):
        raise ManifestError(f"{where}: allow must be an object")
    for status, why in allow.items():
        if status not in ALLOWLISTABLE_STATUSES:
            raise ManifestError(f"{where}: {status!r} cannot be allowlisted")
        if not isinstance(why, str) or not why.strip():
            raise ManifestError(f"{where}: allowlisted {status} needs a reason")
    return ModuleExpectation(
        expect=expect,
        reasons=reasons,
        allowed_statuses=tuple(sorted(allow.items())),
    )


def load_manifest(
    plan: str, path: Path = MANIFEST_PATH
) -> dict[str, ModuleExpectation]:
    """Load the expected modules for ``plan`` from the manifest file.

    A plan's entry lists its modules, or is the name of a plan that lists the
    same modules with the same outcomes and reasons.
    """
    try:
        data = json.loads(path.read_text())
    except (OSError, ValueError) as exc:
        raise ManifestError(f"cannot read manifest {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise ManifestError(f"manifest {path} must be an object")
    if plan not in data:
        raise ManifestError(f"no expected-module manifest for plan {plan!r}")
    modules = data[plan]
    if isinstance(modules, str):
        named = modules
        modules = data.get(named)
        if not isinstance(modules, dict):
            raise ManifestError(
                f"manifest for plan {plan!r} names {named!r}, which lists no "
                "modules itself"
            )
    if not isinstance(modules, dict):
        raise ManifestError(f"manifest for plan {plan!r} must be an object")
    return {
        name: _parse_module_expectation(plan, name, raw)
        for name, raw in modules.items()
    }


def check_plan_modules(
    test_names: list[str], manifest: dict[str, ModuleExpectation]
) -> list[str]:
    """Compare the plan's modules with the manifest; return every mismatch."""
    problems = []
    duplicates = sorted({n for n in test_names if test_names.count(n) > 1})
    if duplicates:
        problems.append(f"modules listed more than once: {', '.join(duplicates)}")
    missing = sorted(set(manifest) - set(test_names))
    if missing:
        problems.append(f"expected modules missing from plan: {', '.join(missing)}")
    unexpected = sorted(set(test_names) - set(manifest))
    if unexpected:
        problems.append(f"unexpected modules in plan: {', '.join(unexpected)}")
    return problems


def _suite_status(info: dict) -> str:
    """Map the suite's ``/api/info`` body to a module status.

    A FINISHED module with no ``result`` has no verdict, so it is FAILED.
    """
    status = info.get("status") or "UNKNOWN"
    if status != "FINISHED":
        return status
    return info.get("result") or "FAILED"


def _reason_class(error: object) -> str:
    """The reason class of a harness error: the text before the first colon."""
    return str(error or "").split(":", 1)[0].strip()


def assess_module(
    suite_status: str,
    expectation: ModuleExpectation,
    evidence: RPEvidence,
) -> tuple[str, str]:
    """Combine the suite's verdict with the RP harness evidence.

    Returns ``(status, detail)``. A passing suite status is downgraded to FAILED
    when the status is SKIPPED/WARNING but not allowlisted for the module, the
    harness crashed, or the harness did not record the outcome the manifest
    expects (a completed flow, or a rejection for one of the listed reasons).
    """
    if suite_status not in PASSING_STATUSES:
        return suite_status, ""
    if suite_status != "PASSED" and not expectation.allows(suite_status):
        return (
            "FAILED",
            f"suite status {suite_status} is not allowlisted for this module",
        )
    if evidence.crashes:
        return "FAILED", "harness crashed: " + "; ".join(evidence.crashes)
    recorded = evidence.recorded
    if recorded is not None and recorded.get("status") == HARNESS_CONFLICT:
        return (
            "FAILED",
            f"harness recorded conflicting outcomes: {recorded.get('error')!r}",
        )
    if expectation.expect is Expectation.NONE:
        return suite_status, ""
    if recorded is None:
        return "FAILED", "harness recorded no result for this module"
    outcome = recorded.get("status")
    if expectation.expect is Expectation.ACCEPT:
        for previous in evidence.earlier:
            if (previous or {}).get("status") != HARNESS_SUCCESS:
                return (
                    "FAILED",
                    "expected the RP to accept every flow; an earlier flow recorded "
                    f"{(previous or {}).get('error')!r}",
                )
        if outcome != HARNESS_SUCCESS:
            return (
                "FAILED",
                f"expected the RP to accept; harness recorded {recorded.get('error')!r}",
            )
        return suite_status, ""
    if outcome != HARNESS_ERROR:
        return "FAILED", "expected the RP to reject; harness recorded no rejection"
    reason = _reason_class(recorded.get("error"))
    if reason not in expectation.reasons:
        return (
            "FAILED",
            f"RP rejected for {reason!r}, expected one of {sorted(expectation.reasons)}",
        )
    return suite_status, ""


def _fetch_rp_result(rp_base_url: str, module_id: str) -> dict | None:
    """The harness's recorded result for ``module_id`` (None if none)."""
    try:
        with httpx.Client(verify=False, timeout=10.0) as client:
            response = client.get(f"{rp_base_url}/results/{module_id}")
    except httpx.HTTPError as exc:
        logger.warning("Could not fetch RP result for %s: %s", module_id, exc)
        return None
    if response.status_code != httpx.codes.OK:
        return None
    try:
        body = response.json()
    except ValueError:
        logger.warning("RP result for %s is not JSON", module_id)
        return None
    return body if isinstance(body, dict) else None


def run_test_module(
    suite: ConformanceSuiteClient,
    test_name: str,
    plan_id: str,
    rp_base_url: str,
    client_id: str,
    client_secret: str,
    expectation: ModuleExpectation,
    profile: str = "",
    dynamic: bool = False,
    fapi_client: FapiClient | None = None,
    refresh: bool = False,
    prompt: str | None = None,
    max_age: int | None = None,
    id_token_signed_response_alg: str | None = None,
    userinfo_token_placement: str | None = None,
    client_auth_method: str | None = None,
) -> TestResult:
    """Execute a single conformance test module.

    With ``refresh`` the RP refreshes its tokens after the code exchange and
    validates the refreshed ID Token against the original (OIDC Core §12.2)
    before it calls UserInfo with the refreshed access token.
    """
    logger.info("=" * 60)
    logger.info("Running test: %s", test_name)
    logger.info("=" * 60)

    # Declared non-support: record SKIPPED without touching the suite.
    if test_name in DECLARED_UNSUPPORTED_TESTS:
        reason = f"declared unsupported: {DECLARED_UNSUPPORTED_TESTS[test_name]}"
        logger.info("[SKIP] %s — %s", test_name, reason)
        status, problem = assess_module("SKIPPED", expectation, RPEvidence(None))
        return TestResult(
            test_name=test_name,
            test_id="",
            status=status,
            detail=problem or reason,
        )

    # Clear RP caches before each test to avoid stale JWKS/discovery
    _clear_rp_cache(rp_base_url)

    # Create the test module instance
    try:
        module_info = suite.create_test_module(test_name, plan_id)
    except httpx.HTTPStatusError as exc:
        logger.error("Failed to create test module %s: %s", test_name, exc)
        return TestResult(
            test_name=test_name,
            test_id="",
            status="FAILED",
            detail=f"Failed to create test module: {exc}",
        )

    module_id: str = module_info.get("id", module_info.get("name", "")) or ""
    logger.info("Test module created: %s", module_id)

    # Wait for the test module to finish setup (CREATED -> WAITING)
    # The conformance suite sets up the OP in a background thread after creation.
    # Do NOT call start_test — the test transitions to RUNNING when the RP connects.
    for _ in range(10):
        info = suite.get_test_info(module_id)
        if info.get("status") != "CREATED":
            break
        time.sleep(0.5)

    logger.info("Test ready, driving RP authorize flow...")

    # Extract the issuer from the module creation response URL
    issuer = module_info.get("url", "")
    if not issuer:
        logger.error("Could not determine issuer for test %s", test_name)
        return TestResult(
            test_name=test_name,
            test_id=module_id,
            status="FAILED",
            detail="Could not determine issuer URL from suite API",
        )
    # Ensure issuer has trailing slash (conformance suite expects it)
    if not issuer.endswith("/"):
        issuer += "/"

    # Drive the RP based on the test type
    test_type = _get_test_type(test_name)
    earlier: list[dict | None] = []
    logger.info("Test type: %s", test_type)

    if profile in LOGOUT_PROFILES:
        # Logout profiles: log in, then drive an RP-Initiated Logout. For the
        # Back-Channel profile the OP posts a Logout Token to the RP's
        # /backchannel-logout on its own while processing the end-session.
        crashes = drive_rp_logout(
            rp_base_url=rp_base_url,
            issuer=issuer,
            client_id=client_id,
            client_secret=client_secret,
            test_id=module_id,
            test_name=test_name,
            profile=profile,
        )
    else:
        # Dynamic RP plan: the OP has no pre-configured client, so the RP
        # registers (RFC 7591) before it can authenticate. Some modules are
        # satisfied by the registration alone; the rest register, then run their
        # auth flow with the freshly issued client_id (the RP fills the secret
        # from its registration). Discovery/webfinger modules need neither and
        # keep their normal flow.
        register_only = dynamic and test_name in DYNAMIC_REGISTER_ONLY_TESTS
        crashes: list[str] = []
        if dynamic and (register_only or test_name in DYNAMIC_AUTH_TESTS):
            registered_id, crashes = drive_rp_register(
                rp_base_url=rp_base_url,
                issuer=issuer,
                test_name=test_name,
                profile=profile,
            )
            if registered_id:
                client_id = registered_id
                client_secret = ""

        # Dynamic auth modules use request_type=request_uri (JAR): the RP must
        # authorize with a signed request object referenced by request_uri.
        use_request_uri = dynamic and test_name in DYNAMIC_AUTH_TESTS

        if register_only:
            # Registration is the whole test — no auth flow to drive.
            pass
        elif test_type == "discovery_only":
            # Discovery-only tests: just fetch discovery, no auth flow
            crashes += drive_rp_discover(
                rp_base_url=rp_base_url,
                issuer=issuer,
                test_id=module_id,
                test_name=test_name,
                profile=profile,
                client_auth_method=client_auth_method,
            )
        elif test_type == "auth_double":
            # Double-flow tests (key rotation): drive two sequential auth flows.
            # The client is registered once (above) and reused across both flows;
            # the OP rotates its signing keys between them.
            logger.info("Driving first auth flow...")
            crashes += drive_rp_authorize(
                rp_base_url=rp_base_url,
                issuer=issuer,
                client_id=client_id,
                client_secret=client_secret,
                test_id=module_id,
                use_request_uri=use_request_uri,
                test_name=test_name,
                profile=profile,
                fapi_client=fapi_client,
                prompt=prompt,
                max_age=max_age,
                id_token_signed_response_alg=id_token_signed_response_alg,
                userinfo_token_placement=userinfo_token_placement,
                client_auth_method=client_auth_method,
            )
            earlier.append(_fetch_rp_result(rp_base_url, module_id))
            # Wait briefly for the suite to rotate keys
            time.sleep(1)
            logger.info("Driving second auth flow...")
            crashes += drive_rp_authorize(
                rp_base_url=rp_base_url,
                issuer=issuer,
                client_id=client_id,
                client_secret=client_secret,
                test_id=module_id,
                use_request_uri=use_request_uri,
                test_name=test_name,
                profile=profile,
                fapi_client=fapi_client,
                prompt=prompt,
                max_age=max_age,
                id_token_signed_response_alg=id_token_signed_response_alg,
                userinfo_token_placement=userinfo_token_placement,
                client_auth_method=client_auth_method,
            )
        else:
            # Standard auth flow (with optional userinfo skip)
            crashes += drive_rp_authorize(
                rp_base_url=rp_base_url,
                issuer=issuer,
                client_id=client_id,
                client_secret=client_secret,
                test_id=module_id,
                skip_userinfo=(test_type == "auth_no_userinfo"),
                use_request_uri=use_request_uri,
                test_name=test_name,
                profile=profile,
                fapi_client=fapi_client,
                refresh=refresh,
                prompt=prompt,
                max_age=max_age,
                id_token_signed_response_alg=id_token_signed_response_alg,
                userinfo_token_placement=userinfo_token_placement,
                client_auth_method=client_auth_method,
            )

    # Poll until the test finishes
    logger.info("Polling test status...")
    result_info = suite.poll_until_done(module_id)
    suite_status = _suite_status(result_info)
    evidence = RPEvidence(
        _fetch_rp_result(rp_base_url, module_id), tuple(crashes), tuple(earlier)
    )
    recorded = evidence.recorded or {}
    logger.info(
        "RP evidence: status=%s error=%s crashes=%s",
        recorded.get("status"),
        recorded.get("error"),
        list(evidence.crashes),
    )
    final_status, problem = assess_module(suite_status, expectation, evidence)

    log_url = f"{suite.base_url}/log-detail.html?log={module_id}"
    detail = problem

    # Fetch logs for failed tests
    if not problem and final_status in ("FAILED", "WARNING", "REVIEW"):
        try:
            logs = suite.get_test_log(module_id)
            # Extract failure messages
            failures = [
                entry
                for entry in logs
                if entry.get("result", "") in ("FAILURE", "WARNING")
            ]
            if failures:
                detail = "; ".join(
                    f"{f.get('src', '')}: {f.get('msg', '')}" for f in failures[:5]
                )
        except httpx.HTTPStatusError:
            pass

    log_symbol = {
        "PASSED": "PASS",
        "WARNING": "WARN",
        "FAILED": "FAIL",
        "REVIEW": "REVIEW",
        "SKIPPED": "SKIP",
    }.get(final_status, "????")
    logger.info("[%s] %s — %s", log_symbol, test_name, log_url)
    if detail:
        logger.info("  Detail: %s", detail)

    return TestResult(
        test_name=test_name,
        test_id=module_id,
        status=final_status,
        log_url=log_url,
        detail=detail,
    )


def run_plan(
    config_path: str,
    suite_base_url: str = SUITE_BASE_URL,
    rp_base_url: str = RP_BASE_URL,
    token: str | None = None,
    publish: str = "",
    profile: str = "",
    only_module: str | None = None,
    rp_public_url: str | None = None,
) -> tuple[str, list[TestResult]]:
    """Run the tests in a conformance test plan.

    With ``only_module`` set, only modules whose name contains it run.

    Returns a tuple of (plan_id, results).
    """
    # Load plan config
    config = json.loads(Path(config_path).read_text())
    plan_name = config["plan_name"]
    variant = config["variant"]
    alias = config["alias"]
    refresh = bool(config.get("refresh", False))
    try:
        fapi_client = config_fapi_client(config)
        prompt, max_age = config_authorize_params(config, profile=profile)
        client_auth_method = config_client_auth_method(config, profile=profile)
    except ValueError as exc:
        logger.error("%s: %s", config_path, exc)
        sys.exit(1)

    logger.info("Plan: %s (%s)", plan_name, alias)
    logger.info("Variant: %s", variant)
    logger.info("Suite: %s", suite_base_url)
    logger.info("RP: %s", rp_base_url)

    suite = ConformanceSuiteClient(suite_base_url, token=token)

    # Create the test plan. The config's client block is merged into the plan's
    # client registration so logout profiles register their backchannel_logout_uri
    # / post_logout_redirect_uris (and Dynamic its jwks) with the OP. FAPI 2.0
    # instead registers the RP's public JWKS (served at /fapi2-jwks) so the suite
    # can verify its private_key_jwt assertions, and supplies the OP's own signing
    # keys (LoadServerJWKs). The private half never leaves the RP.
    client_overrides: dict | None = apply_rp_public_url(
        rebase_rp_urls(config.get("client"), rp_base_url), rp_public_url
    )
    server_jwks: dict | None = None
    if fapi_client is not None:
        client_overrides = _fapi_client_registration(fapi_client, rp_base_url)
        # The FAPI 2.0 client plan requires the OP's own signing key set
        # (LoadServerJWKs); mint an ephemeral one for this run.
        server_jwks = _generate_server_signing_jwks()
    elif client_auth_method in _REGISTERED_JWKS_PATHS:
        # The suite checks the client against its registered jwks. The RP makes
        # the keys when it starts, so they cannot be in the config file.
        client_overrides = {
            **(client_overrides or {}),
            "jwks": _fetch_rp_jwks(
                rp_base_url, _REGISTERED_JWKS_PATHS[client_auth_method]
            ),
        }

    logger.info("Creating test plan...")
    plan_response = suite.create_plan(
        plan_name,
        variant,
        alias,
        rp_base_url=rp_base_url,
        publish=publish,
        client_overrides=client_overrides,
        server_jwks=server_jwks,
    )
    plan_id = plan_response.get("id", "")
    modules = plan_response.get("modules", [])

    if not plan_id:
        logger.error("Failed to create plan: %s", plan_response)
        sys.exit(1)

    logger.info("Plan created: %s with %d test modules", plan_id, len(modules))

    # Extract test names from modules
    test_names = []
    for module in modules:
        if isinstance(module, dict):
            test_names.append(module.get("testModule", ""))
        else:
            test_names.append(str(module))

    if not test_names:
        logger.error("No test modules found in plan")
        sys.exit(1)

    try:
        test_names = select_config_modules(test_names, config.get("modules"))
        mac_algorithms = config_mac_algorithms(config, test_names, profile=profile)
        token_placements = config_userinfo_token_placements(
            config, test_names, profile=profile
        )
    except ValueError as exc:
        logger.error("%s: %s", config_path, exc)
        sys.exit(1)

    try:
        manifest = load_manifest(profile)
    except ManifestError as exc:
        logger.error("%s", exc)
        sys.exit(1)
    problems = check_plan_modules(test_names, manifest)
    if problems:
        for problem in problems:
            logger.error("Module manifest mismatch: %s", problem)
        sys.exit(1)

    try:
        test_names = _select_modules(test_names, only_module)
    except ValueError as exc:
        logger.error("%s", exc)
        sys.exit(1)

    logger.info("Tests to run: %s", ", ".join(test_names))

    # Client credentials from plan config
    client_config = config.get("client", {})
    client_id = client_config.get("client_id", "conformance-rp")
    client_secret = client_config.get("client_secret", "conformance-rp-secret")
    if client_auth_method in SECRETLESS_CLIENT_AUTH_METHODS:
        client_secret = ""

    # Dynamic RP plans register a client per test module (no pre-configured
    # client_id); flag it so run_test_module drives /register first.
    is_dynamic = "dynamic" in plan_name

    # Run each test
    results: list[TestResult] = []
    for test_name in test_names:
        result = run_test_module(
            suite=suite,
            test_name=test_name,
            plan_id=plan_id,
            rp_base_url=rp_base_url,
            client_id=client_id,
            client_secret=client_secret,
            expectation=manifest[test_name],
            profile=profile,
            dynamic=is_dynamic,
            fapi_client=fapi_client,
            refresh=refresh,
            prompt=prompt,
            max_age=max_age,
            id_token_signed_response_alg=mac_algorithms.get(test_name),
            userinfo_token_placement=token_placements.get(test_name),
            client_auth_method=client_auth_method,
        )
        results.append(result)

    return plan_id, results


def config_authorize_params(
    config: dict, *, profile: str
) -> tuple[str | None, int | None]:
    """The config's ``prompt`` and ``max_age`` for the authorization request.

    Both are optional (OIDC Core §3.1.2.1): ``prompt`` a string the RP checks
    against the spec values, ``max_age`` a non-negative integer of seconds. A
    value of the wrong type, or either one on a logout profile (whose flow
    builds its own authorization request and would drop them), raises
    ``ValueError`` so the plan fails instead of running without them.
    """
    prompt = config.get("prompt")
    max_age = config.get("max_age")
    if prompt is not None and not isinstance(prompt, str):
        raise ValueError("config 'prompt' must be a string")
    if max_age is not None and (
        isinstance(max_age, bool) or not isinstance(max_age, int) or max_age < 0
    ):
        raise ValueError("config 'max_age' must be a non-negative integer")
    if (prompt is not None or max_age is not None) and profile in LOGOUT_PROFILES:
        raise ValueError(
            f"config 'prompt' / 'max_age' are not sent by the logout flow ({profile})"
        )
    return prompt, max_age


def _variant_choice[Choice: StrEnum](
    variant: dict, key: str, choices: type[Choice]
) -> Choice:
    """The variant's ``key`` as a member of ``choices``, or ``ValueError``."""
    value = variant.get(key)
    try:
        return choices(value)
    except ValueError:
        raise ValueError(
            f"config variant {key} must be one of {', '.join(choices)}, got {value!r}"
        ) from None


def config_fapi_client(config: dict) -> FapiClient | None:
    """The client a FAPI 2.0 plan drives, or ``None`` for any other plan.

    ``plan_name`` alone makes it a FAPI 2.0 plan, and every choice is the plan
    variant's own, so the RP and the suite can never be set to different ones. A
    variant that lacks a supported value raises ``ValueError``: there is no
    default. So does a setting that would have no effect: a Message Signing
    choice on another plan, a request type on a plan that is not FAPI 2.0, or a
    key for something the variant decides.
    """
    for key in ("fapi2", "jarm", "signed_request", "resource"):
        if key in config:
            raise ValueError(
                f"config '{key}' is not a setting: plan_name and variant decide "
                "the FAPI flow"
            )
    variant = config["variant"]
    plan_name = config["plan_name"]
    if plan_name != FAPI_MESSAGE_SIGNING_PLAN:
        unused = [
            key
            for key in ("fapi_request_method", "fapi_response_mode")
            if key in variant
        ]
        if unused:
            raise ValueError(
                f"config variant {', '.join(unused)}: only "
                f"{FAPI_MESSAGE_SIGNING_PLAN} takes these"
            )
    if plan_name not in FAPI_PLANS:
        if "authorization_request_type" in variant:
            raise ValueError(
                "config variant authorization_request_type: only FAPI 2.0 plans "
                "take this"
            )
        return None
    client = FapiClient(
        _variant_choice(variant, "client_auth_type", FapiClientAuth),
        _variant_choice(variant, "sender_constrain", FapiSenderConstraint),
        rar=_variant_choice(variant, "authorization_request_type", FapiRequestType)
        is FapiRequestType.RAR,
    )
    if plan_name == FAPI_SECURITY_PROFILE_PLAN:
        return client
    request_method = _variant_choice(variant, "fapi_request_method", FapiRequestMethod)
    response_mode = _variant_choice(variant, "fapi_response_mode", FapiResponseMode)
    return replace(
        client,
        signed_request=request_method is FapiRequestMethod.SIGNED_NON_REPUDIATION,
        jarm=response_mode is FapiResponseMode.JARM,
    )


def config_client_auth_method(config: dict, *, profile: str) -> str | None:
    """The client authentication method the RP uses in a plain code flow.

    It is the plan variant's ``client_auth_type``, so the RP and the suite can
    never be set to different methods; the RP refuses one it does not implement.
    ``None`` when the variant names none, on a logout plan (its flow sends no
    method), and on a FAPI 2.0 plan (:func:`config_fapi_client`). The logout and
    dynamic flows authenticate with ``client_secret_basic`` only, so another
    method there raises ``ValueError``.
    """
    if config["plan_name"] in FAPI_PLANS:
        return None
    method = config["variant"].get("client_auth_type")
    logout = profile in LOGOUT_PROFILES
    if (logout or "dynamic" in config["plan_name"]) and method not in (
        None,
        CLIENT_SECRET_BASIC,
    ):
        raise ValueError(
            f"config variant client_auth_type '{method}' is not supported by the "
            f"logout and dynamic registration flows ({profile})"
        )
    return None if logout else method


def _config_module_map(
    config: dict,
    key: str,
    *,
    values: str,
    test_names: list[str],
    profile: str,
    unused_by: frozenset[str],
    unused_reason: str,
) -> dict[str, str]:
    """A config setting that applies to single modules: module name to value.

    ``values`` names the values in the error text. A malformed map, a module the
    plan does not run, or a flow that would drop the value (a logout profile, or
    a module in ``unused_by``, which ``unused_reason``) raises ``ValueError``, so
    a setting is never silently unused.
    """
    mapping = config.get(key)
    if mapping is None:
        return {}
    if not isinstance(mapping, dict) or not all(
        isinstance(value, str) for value in mapping.values()
    ):
        raise ValueError(f"config '{key}' must map module names to {values}")
    if profile in LOGOUT_PROFILES:
        raise ValueError(f"config '{key}' is not used by the logout flow ({profile})")
    absent = sorted(set(mapping) - set(test_names))
    if absent:
        raise ValueError(
            f"config '{key}' names modules this plan does not run: " + ", ".join(absent)
        )
    unused = sorted(set(mapping) & unused_by)
    if unused:
        raise ValueError(
            f"config '{key}' names modules that {unused_reason}: " + ", ".join(unused)
        )
    return mapping


def config_mac_algorithms(
    config: dict, test_names: list[str], *, profile: str
) -> dict[str, str]:
    """The MAC ``id_token_signed_response_alg`` each module registers, if any.

    The suite registers the client with its own algorithm per module, whatever
    the plan config says: ``oidcc-client-test-invalid-sig-hs256`` uses HS256 and
    signs the ID Token with the client secret, while the other modules of the
    same plan use the OP's published keys. The config's
    ``module_id_token_signed_response_alg`` therefore maps a module name to the
    algorithm. The RP checks the algorithm and the secret's length. An entry the
    run would not use raises ``ValueError`` (:func:`_config_module_map`).
    """
    return _config_module_map(
        config,
        "module_id_token_signed_response_alg",
        values="algorithms",
        test_names=test_names,
        profile=profile,
        unused_by=DISCOVERY_ONLY_TESTS | DYNAMIC_REGISTER_ONLY_TESTS,
        unused_reason="send no authorization request",
    )


def config_userinfo_token_placements(
    config: dict, test_names: list[str], *, profile: str
) -> dict[str, str]:
    """Where each module's UserInfo request carries the access token, if set.

    ``oidcc-client-test-userinfo-bearer-body`` requires the form body (RFC 6750
    §2.2) and ``oidcc-client-test-userinfo-bearer-header`` the header, in the
    same plan, so ``module_userinfo_token_placement`` maps a module name to the
    placement. The RP checks the value. An entry the run would not use raises
    ``ValueError`` (:func:`_config_module_map`).
    """
    return _config_module_map(
        config,
        "module_userinfo_token_placement",
        values="token placements",
        test_names=test_names,
        profile=profile,
        unused_by=DISCOVERY_ONLY_TESTS
        | DYNAMIC_REGISTER_ONLY_TESTS
        | AUTH_NO_USERINFO_TESTS,
        unused_reason="send no UserInfo request",
    )


def select_config_modules(test_names: list[str], modules: object) -> list[str]:
    """Keep the plan modules a config lists under ``modules``, in plan order.

    ``None`` (no ``modules`` key) keeps every module. A config that lists
    modules runs exactly those: a listed module the plan does not offer for the
    config's variant, an empty or malformed list, or a duplicate raises
    ``ValueError``, so a subset can never shrink silently.
    """
    if modules is None:
        return test_names
    if not isinstance(modules, list) or not all(
        isinstance(name, str) for name in modules
    ):
        raise ValueError("config 'modules' must be a list of module names")
    if not modules:
        raise ValueError("config 'modules' must list at least one module")
    duplicates = sorted({name for name in modules if modules.count(name) > 1})
    if duplicates:
        raise ValueError(
            "config 'modules' has modules listed more than once: "
            + ", ".join(duplicates)
        )
    absent = sorted(set(modules) - set(test_names))
    if absent:
        raise ValueError(
            "config 'modules' lists modules the plan does not offer for this "
            "variant: " + ", ".join(absent)
        )
    wanted = set(modules)
    return [name for name in test_names if name in wanted]


def _select_modules(test_names: list[str], only_module: str | None) -> list[str]:
    """Keep the plan's modules whose name contains ``only_module``.

    ``None`` keeps every module. A filter that is empty or matches nothing
    raises ``ValueError`` so a typo cannot pass as an empty, green run.
    """
    if only_module is None:
        return test_names
    if not only_module:
        raise ValueError("--only-module must not be empty")
    selected = [name for name in test_names if only_module in name]
    if not selected:
        raise ValueError(
            f"--only-module {only_module!r} matches no module in the plan: "
            + ", ".join(test_names)
        )
    return selected


# Statuses that count as a clean, submission-worthy outcome. Everything else —
# FAILED/INTERRUPTED/TIMEOUT, REVIEW (needs a human), and any unknown status —
# must keep an export from being treated as passing evidence. SKIPPED and
# WARNING pass only for modules whose manifest entry allowlists them
# (assess_module downgrades the rest to FAILED).
PASSING_STATUSES = frozenset({"PASSED", "WARNING", "SKIPPED"})


def print_summary(results: list[TestResult]) -> bool:
    """Print a summary table and return True only if the run is evidence-worthy.

    Returns True when there is at least one result and every result is in
    :data:`PASSING_STATUSES`. An empty run (no test ran) and any REVIEW/unknown
    status both return False — "nothing ran" and "needs review" are not "all
    passed", and neither should gate a certification export open.
    """
    print("\n" + "=" * 70)
    print("CONFORMANCE TEST RESULTS")
    print("=" * 70)
    print(f"{'Test':<50} {'Result':<10}")
    print("-" * 70)

    for r in results:
        symbol = {
            "PASSED": "PASS",
            "WARNING": "WARN",
            "FAILED": "FAIL",
            "REVIEW": "REVIEW",
            "SKIPPED": "SKIP",
        }.get(r.status, "????")
        print(f"{r.test_name:<50} [{symbol}]")
        if r.detail:
            print(f"  {r.detail}")

    all_ok = bool(results) and all(r.status in PASSING_STATUSES for r in results)

    print("-" * 70)
    passed = sum(1 for r in results if r.status == "PASSED")
    warned = sum(1 for r in results if r.status == "WARNING")
    failed = sum(1 for r in results if r.status in ("FAILED", "INTERRUPTED", "TIMEOUT"))
    skipped = sum(1 for r in results if r.status == "SKIPPED")
    review = sum(1 for r in results if r.status == "REVIEW")
    print(
        f"Total: {len(results)} | Passed: {passed} | Warnings: {warned} | "
        f"Failed: {failed} | Review: {review} | Skipped: {skipped}"
    )
    if not results:
        print("No tests ran — not treating this as a passing run.")
    print("=" * 70)

    return all_ok


# ---------------------------------------------------------------------------
# Plan export gating
# ---------------------------------------------------------------------------


def _should_download_export(
    export_zip: str | None, suite_url: str, all_ok: bool
) -> tuple[bool, str | None]:
    """Decide whether to download a plan-results export zip.

    Returns ``(do_download, skip_reason)``. ``skip_reason`` is ``None`` when
    ``do_download`` is True. An export is only worth keeping when a real
    (hosted) suite ran every test to a passing/warning state — the local
    conformance instance is a throwaway regression shield, and a run with
    failures is not evidence-worthy.
    """
    if not export_zip:
        return False, None
    if _is_local_suite(suite_url):
        return (
            False,
            "local suite export is not useful evidence; run against a hosted "
            "suite (CONFORMANCE_SERVER) to capture a signed plan export",
        )
    if not all_ok:
        return False, "not all tests passed"
    return True, None


# ---------------------------------------------------------------------------
# RP client-side logs (clientSideData)
# ---------------------------------------------------------------------------


def _rp_log_dir() -> Path:
    """Base directory for per-test RP logs the harness writes.

    Defaults to an absolute path derived from this file's location so it matches
    the harness default (``app.py`` computes the same path from its own
    ``__file__``) regardless of working directory. Env-overridable via
    ``RP_LOG_DIR`` — set the same value for both processes if you override it.
    """
    return Path(
        os.environ.get("RP_LOG_DIR")
        or (Path(__file__).parent / "results" / "hosted" / "rp-logs")
    )


def _reset_dir(path: Path) -> None:
    """Remove ``path`` and recreate it empty (so stale logs never leak in)."""
    if path.exists():
        shutil.rmtree(path)
    path.mkdir(parents=True, exist_ok=True)


def _zip_directory(src_dir: Path, output: Path) -> int:
    """Zip the files directly under ``src_dir`` (flat) into ``output``.

    Returns the number of files written. Used to assemble the per-profile RP
    log bundle submitted to OIDF as ``clientSideData``.
    """
    files = sorted(p for p in src_dir.glob("*") if p.is_file())
    output.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED) as zf:
        for p in files:
            zf.write(p, arcname=p.name)
    return len(files)


# ---------------------------------------------------------------------------
# Harness selection (Python, Go or Rust RP harness)
# ---------------------------------------------------------------------------

CONFIG_DIR = Path(__file__).parent / "configs"
RESULTS_DIR = Path(__file__).parent / "results"


class Harness(StrEnum):
    """Which RP harness the runner drives."""

    PY = "py"
    GO = "go"
    RUST = "rust"


# Plans the rp-fastapi package regression runs (against :8889); no other
# harness runs them.
FASTAPI_PLAN_PREFIX = "fastapi-"
# ``--resolve-plans`` default for the Python harness. ``make conformance-test``
# does not call ``--resolve-plans``: it hardcodes these plans for py on the
# local suite, and only basic-rp, config-rp and form-post-basic-rp when HOSTED
# is set (the other plans are local-suite only).
DEFAULT_PY_PLANS = (
    "basic-rp",
    "config-rp",
    "form-post-basic-rp",
    "refresh-token-rp",
    "comprehensive-rp",
    "comprehensive-form-post-rp",
    "comprehensive-mtls-rp",
    "config-client-secret-post-rp",
    "config-private-key-jwt-rp",
    "config-tls-client-auth-rp",
    "config-self-signed-tls-client-auth-rp",
)


class HarnessError(Exception):
    """A harness/plan pair has no usable plan config."""


@dataclass(frozen=True)
class HarnessRun:
    """Where one plan run against one harness reads and writes."""

    config_path: Path
    # Key in expected_modules.json; also the profile sent to the harness, so its
    # per-test logs land under <RP_LOG_DIR>/<manifest_plan>/.
    manifest_plan: str
    rp_base_url: str
    # Directory under the RP-log base that --rp-logs-zip resets and zips.
    rp_log_subdir: Path
    # --output when none is given (None: no results file).
    default_output: Path | None


def _config_rp_url(config: dict, config_path: Path) -> str | None:
    rp_url = config.get("rp_url")
    if rp_url is None:
        return None
    error = HarnessError(
        f"{config_path}: rp_url must be an http(s) URL, got {rp_url!r}"
    )
    if not isinstance(rp_url, str):
        raise error
    try:
        parsed = urlparse(rp_url)
        valid = parsed.scheme in ("http", "https") and bool(parsed.hostname)
    except ValueError as exc:
        raise error from exc
    if not valid:
        raise error
    return rp_url.rstrip("/")


def harness_plans(manifest_path: Path = MANIFEST_PATH) -> tuple[str, ...]:
    """Plans a Go or Rust harness may run, in manifest order.

    Every plan in ``expected_modules.json`` except the ``fastapi-*`` package
    regression plans. A harness runs a plan with the plan's existing manifest
    entry: one set of expected verdicts for every language.
    """
    try:
        data = json.loads(manifest_path.read_text())
    except (OSError, ValueError) as exc:
        raise HarnessError(f"cannot read manifest {manifest_path}: {exc}") from exc
    if not isinstance(data, dict):
        raise HarnessError(f"manifest {manifest_path} must be an object")
    return tuple(p for p in data if not p.startswith(FASTAPI_PLAN_PREFIX))


def discover_harness_plans(
    harness: Harness,
    *,
    config_dir: Path = CONFIG_DIR,
    manifest_path: Path = MANIFEST_PATH,
) -> list[str]:
    """Plans with a ``configs/<harness>-<plan>.json``, in manifest order.

    A ``<harness>-*.json`` naming no runnable plan is an error, so a misspelt
    config fails loudly instead of silently never running.
    """
    allowed = harness_plans(manifest_path)
    prefix = f"{harness}-"
    found = {path.stem[len(prefix) :] for path in config_dir.glob(f"{prefix}*.json")}
    unknown = sorted(found - set(allowed))
    if unknown:
        names = ", ".join(f"{prefix}{p}.json" for p in unknown)
        raise HarnessError(
            f"{config_dir}: {names} names no plan the {harness} harness can run "
            f"({', '.join(allowed)})"
        )
    return [p for p in allowed if p in found]


def parse_plan_list(spec: str) -> list[str]:
    """Split a space- and/or comma-separated plan list, dropping repeats."""
    plans = [p for p in re.split(r"[\s,]+", spec) if p]
    return list(dict.fromkeys(plans))


def resolve_plans(
    harness: Harness,
    spec: str,
    *,
    suite_url: str = SUITE_BASE_URL,
    rp_public_url: str | None = None,
    config_dir: Path = CONFIG_DIR,
    manifest_path: Path = MANIFEST_PATH,
) -> list[str]:
    """Resolve and pre-check the plans one ``make conformance-test`` run drives.

    An empty ``spec`` means the default: :data:`DEFAULT_PY_PLANS` for the
    Python harness, every plan with a ``configs/<harness>-*.json`` for Go and
    Rust. Every plan must resolve (:func:`resolve_harness_run`) and, on a
    hosted suite, an OP-callback plan needs a public RP URL; all of it is
    checked before the first plan runs. A discovered (not named) OP-callback
    plan is skipped with a warning instead when no public RP URL is given.
    """
    plans = parse_plan_list(spec)
    discovered = False
    if not plans:
        if harness is Harness.PY:
            plans = list(DEFAULT_PY_PLANS)
        else:
            plans = discover_harness_plans(
                harness, config_dir=config_dir, manifest_path=manifest_path
            )
            if not plans:
                raise HarnessError(
                    f"no {config_dir / f'{harness}-<plan>.json'} config exists"
                )
            discovered = True
    if harness is Harness.PY:
        known = harness_plans(manifest_path)
        unknown = [p for p in plans if p not in known]
        if unknown:
            raise HarnessError(
                f"unknown plan(s) {', '.join(unknown)}; the py harness runs "
                f"{', '.join(known)} (fastapi-* plans: make conformance-test-fastapi)"
            )
    public_url = effective_rp_public_url(suite_url, rp_public_url)
    hosted = not _is_local_suite(suite_url)
    if discovered and hosted and not public_url:
        skipped = [p for p in plans if p in OP_CALLBACK_PROFILES]
        if skipped:
            logger.warning(
                "skipping %s: the hosted OP calls back to the RP in these plans "
                "and no --rp-public-url was given",
                ", ".join(skipped),
            )
            plans = [p for p in plans if p not in OP_CALLBACK_PROFILES]
            if not plans:
                raise HarnessError(
                    f"every {harness} plan needs --rp-public-url on a hosted suite"
                )
    for plan in plans:
        resolve_harness_run(
            harness,
            plan,
            hosted=hosted,
            config_dir=config_dir,
            manifest_path=manifest_path,
        )
        problem = rp_public_url_problem(plan, suite_url, public_url)
        if problem:
            raise HarnessError(problem)
    return plans


def resolve_rp_urls(
    harness: Harness,
    plans: list[str],
    *,
    hosted: bool = False,
    config_dir: Path = CONFIG_DIR,
    manifest_path: Path = MANIFEST_PATH,
) -> list[str]:
    """Distinct RP base URLs the given plans' configs point at, in plan order."""
    urls = (
        resolve_harness_run(
            harness,
            plan,
            hosted=hosted,
            config_dir=config_dir,
            manifest_path=manifest_path,
        ).rp_base_url
        for plan in plans
    )
    return list(dict.fromkeys(urls))


def resolve_harness_run(
    harness: Harness,
    plan: str,
    rp_url: str | None = None,
    *,
    hosted: bool = False,
    config_dir: Path = CONFIG_DIR,
    results_dir: Path = RESULTS_DIR,
    manifest_path: Path = MANIFEST_PATH,
) -> HarnessRun:
    """Resolve the config, manifest key, RP URL and output paths for a run.

    The Python harness reads ``configs/<plan>.json``; the Go and Rust harnesses read
    ``configs/<harness>-<plan>.json``, which must carry the harness's
    ``rp_url``, for any plan in :func:`harness_plans`. ``rp_url`` (the
    ``--rp-url`` flag) overrides the config.
    """
    if harness is Harness.PY:
        config_path = config_dir / f"{plan}.json"
        rp_log_subdir = Path(plan)
        default_output = None
    else:
        allowed = harness_plans(manifest_path)
        if plan not in allowed:
            raise HarnessError(
                f"the {harness} harness runs only {', '.join(allowed)}, not {plan!r}"
            )
        config_path = config_dir / f"{harness}-{plan}.json"
        rp_log_subdir = Path(harness, plan)
        default_output = (
            results_dir / ("hosted" if hosted else "") / f"{harness}-{plan}-latest.json"
        )
    try:
        config = json.loads(config_path.read_text())
    except OSError as exc:
        raise HarnessError(f"config not found: {config_path}") from exc
    except ValueError as exc:
        raise HarnessError(f"{config_path}: invalid JSON: {exc}") from exc
    if not isinstance(config, dict):
        raise HarnessError(f"{config_path}: must be an object")
    config_url = _config_rp_url(config, config_path)
    if harness is not Harness.PY and config_url is None:
        raise HarnessError(f"{config_path}: a {harness} harness config needs rp_url")
    return HarnessRun(
        config_path=config_path,
        manifest_plan=plan,
        rp_base_url=rp_url or config_url or RP_BASE_URL,
        rp_log_subdir=rp_log_subdir,
        default_output=default_output,
    )


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def main() -> None:
    # Environment variable overrides
    env_server = os.environ.get("CONFORMANCE_SERVER", "")
    env_token = os.environ.get("CONFORMANCE_TOKEN", "").strip()

    parser = argparse.ArgumentParser(
        description="Run OIDF conformance tests against py-identity-model"
    )
    parser.add_argument(
        "--plan",
        choices=[
            "basic-rp",
            "config-rp",
            "form-post-basic-rp",
            # New RP certification profiles being driven to green locally before
            # a hosted run (Dynamic #216, RP-Initiated Logout #214,
            # Back-Channel Logout #442). See conformance/README.md.
            "dynamic-rp",
            "rpinitiated-logout-rp",
            "backchannel-logout-rp",
            # FAPI 2.0 Security Profile RP plan (PAR + PKCE S256 +
            # private_key_jwt + DPoP-bound tokens + RFC 9207 iss)
            "fapi2-rp",
            # FAPI 2.0 Message Signing RP plan: signed requests and JARM
            # responses, then each of them alone (-plain-response, -unsigned),
            # for every client authentication and sender constraint (#1407)
            "fapi2-message-signing-rp",
            "fapi2-message-signing-plain-response-rp",
            "fapi2-message-signing-unsigned-rp",
            "fapi2-message-signing-private-key-jwt-mtls-rp",
            "fapi2-message-signing-private-key-jwt-mtls-plain-response-rp",
            "fapi2-message-signing-private-key-jwt-mtls-unsigned-rp",
            "fapi2-message-signing-mtls-dpop-rp",
            "fapi2-message-signing-mtls-dpop-plain-response-rp",
            "fapi2-message-signing-mtls-dpop-unsigned-rp",
            "fapi2-message-signing-mtls-rp",
            "fapi2-message-signing-mtls-plain-response-rp",
            "fapi2-message-signing-mtls-unsigned-rp",
            # The same with authorization_details in the request (RFC 9396), and
            # with neither signing nor JARM too (#1408)
            "fapi2-message-signing-rar-rp",
            "fapi2-message-signing-rar-plain-response-rp",
            "fapi2-message-signing-rar-unsigned-rp",
            "fapi2-message-signing-rar-unsigned-plain-response-rp",
            "fapi2-message-signing-private-key-jwt-mtls-rar-rp",
            "fapi2-message-signing-private-key-jwt-mtls-rar-plain-response-rp",
            "fapi2-message-signing-private-key-jwt-mtls-rar-unsigned-rp",
            "fapi2-message-signing-private-key-jwt-mtls-rar-unsigned-plain-response-rp",
            "fapi2-message-signing-mtls-dpop-rar-rp",
            "fapi2-message-signing-mtls-dpop-rar-plain-response-rp",
            "fapi2-message-signing-mtls-dpop-rar-unsigned-rp",
            "fapi2-message-signing-mtls-dpop-rar-unsigned-plain-response-rp",
            "fapi2-message-signing-mtls-rar-rp",
            "fapi2-message-signing-mtls-rar-plain-response-rp",
            "fapi2-message-signing-mtls-rar-unsigned-rp",
            "fapi2-message-signing-mtls-rar-unsigned-plain-response-rp",
            # FAPI 2.0 Security Profile RP, mTLS variant (client_auth_type=mtls +
            # sender_constrain=mtls: cert-bound tokens over RFC 8705 mutual TLS)
            "fapi2-mtls-rp",
            # FAPI 2.0 Security Profile RP, client authentication and sender
            # constraint of different kinds (#1142)
            "fapi2-private-key-jwt-mtls-rp",
            "fapi2-mtls-dpop-rp",
            # Refresh Token RP plan (oidcc-client-refreshtoken-test-plan): a
            # code flow, then a refresh whose ID Token must keep the original
            # iss/sub/aud (OIDC Core §12.2)
            "refresh-token-rp",
            # Comprehensive RP plan (oidcc-client-test-plan, not certifiable):
            # the code-flow modules, then the ones that apply only to form_post
            # or to mTLS client authentication (#1334, #1141)
            "comprehensive-rp",
            "comprehensive-form-post-rp",
            "comprehensive-mtls-rp",
            # Config RP plan, once per client authentication method other than
            # config-rp's client_secret_basic (#1141)
            "config-client-secret-post-rp",
            "config-private-key-jwt-rp",
            "config-tls-client-auth-rp",
            "config-self-signed-tls-client-auth-rp",
            # fastapi-identity-model package regression plans (same suite
            # plans, driven against the rp-fastapi harness on :8889)
            "fastapi-basic-rp",
            "fastapi-config-rp",
            "fastapi-form-post-basic-rp",
        ],
        help="Test plan to run (required unless --resolve-plans)",
    )
    parser.add_argument(
        "--resolve-plans",
        metavar="PLANS",
        default=None,
        help=(
            "Print the plans one `make conformance-test` run drives for "
            "--harness, space-separated, and exit: PLANS is a space- or "
            "comma-separated list, empty for the default (py: "
            f"{' '.join(DEFAULT_PY_PLANS)}; go/rust: every plan with a "
            "configs/<harness>-<plan>.json). Fails if a plan has no usable "
            "config, or needs --rp-public-url on a hosted --suite-url."
        ),
    )
    parser.add_argument(
        "--print-rp-urls",
        action="store_true",
        help=(
            "With --resolve-plans: print the distinct RP base URLs of the "
            "resolved plans' configs instead of the plans."
        ),
    )
    parser.add_argument(
        "--suite-url",
        default=env_server or SUITE_BASE_URL,
        help=f"Conformance suite base URL (env: CONFORMANCE_SERVER, default: {SUITE_BASE_URL})",
    )
    parser.add_argument(
        "--harness",
        type=Harness,
        choices=list(Harness),
        default=Harness.PY,
        help=(
            "RP harness to drive (default: py). go/rust read "
            "configs/<harness>-<plan>.json and run any plan but fastapi-*."
        ),
    )
    parser.add_argument(
        "--rp-url",
        default=None,
        help=(
            "RP harness base URL (default: the plan config's rp_url, else "
            f"{RP_BASE_URL})"
        ),
    )
    parser.add_argument(
        "--rp-public-url",
        default=os.environ.get("CONFORMANCE_RP_PUBLIC_URL", "").strip() or None,
        help=(
            "Publicly reachable base URL of the RP harness (any --harness), "
            "for plans whose OP calls the RP server-to-server (dynamic-rp "
            "request_uri, the logout plans' back-channel logout). Required for "
            "those plans on a hosted suite; the harness must report it as its "
            "/health op_facing_base_url (the Python harness: run it with "
            "RP_INTERNAL_BASE_URL set to it) (env: CONFORMANCE_RP_PUBLIC_URL)."
        ),
    )
    parser.add_argument(
        "--output",
        "-o",
        default=None,
        help="Path to write JSON results file",
    )
    parser.add_argument(
        "--export-zip",
        default=None,
        help=(
            "Path to write the signed plan-results export (.zip) after a passing "
            "hosted run. This is the suite's CI evidence artifact, NOT the OIDF "
            "certification package (which is a manual, publish-and-freeze step "
            "requiring a signed PDF — see conformance/README.md). Only honoured "
            "for a hosted suite when every test passes; ignored for local runs."
        ),
    )
    parser.add_argument(
        "--export-kind",
        choices=["export", "exporthtml"],
        default="export",
        help=(
            "Plan export format: 'export' (JSON + RSA signature, default) or "
            "'exporthtml' (human-readable HTML)."
        ),
    )
    parser.add_argument(
        "--rp-logs-zip",
        default=None,
        help=(
            "Path to write the per-test RP client-side logs (.zip) the harness "
            "captured for this plan — one log file per test, the 'clientSideData' "
            "uploaded with an OIDF certification submission (see #331). The "
            "per-profile log dir is reset before the run and zipped after."
        ),
    )
    parser.add_argument(
        "--publish",
        choices=["none", "summary", "everything"],
        default="none",
        help=(
            "Publish results on the suite's public published-tests list "
            "(default: none — keep private). The certification package is "
            "produced regardless."
        ),
    )
    parser.add_argument(
        "--only-module",
        default=None,
        help=(
            "Run only the plan's test modules whose name contains this substring "
            "(e.g. invalid-alternate-alg). Not allowed with --export-zip or "
            "--rp-logs-zip: a partial plan is not certification evidence."
        ),
    )
    parser.add_argument(
        "--verbose",
        "-v",
        action="store_true",
        help="Enable debug logging",
    )
    args = parser.parse_args()

    if args.verbose:
        logging.getLogger().setLevel(logging.DEBUG)

    if args.resolve_plans is not None:
        try:
            plans = resolve_plans(
                args.harness,
                args.resolve_plans,
                suite_url=args.suite_url,
                rp_public_url=args.rp_public_url,
            )
            if args.print_rp_urls:
                plans = resolve_rp_urls(
                    args.harness,
                    plans,
                    hosted=not _is_local_suite(args.suite_url),
                )
        except HarnessError as exc:
            logger.error("%s", exc)
            sys.exit(1)
        print(" ".join(plans))
        sys.exit(0)
    if args.plan is None:
        parser.error("--plan is required")

    # Token guard: require CONFORMANCE_TOKEN for non-local suites
    if not _is_local_suite(args.suite_url) and not env_token:
        logger.error(
            "CONFORMANCE_TOKEN is required when targeting a hosted suite (%s).\n\n"
            "To rotate the token CI uses:\n"
            "  make conformance-token              # create + push to the repo secret\n\n"
            "That secret cannot be read back — GitHub does not allow it — so for a\n"
            "local run mint your own token in the suite UI and set it:\n"
            "  export CONFORMANCE_TOKEN=<your-token>",
            args.suite_url,
        )
        sys.exit(1)

    if args.only_module is not None and (args.export_zip or args.rp_logs_zip):
        logger.error(
            "--only-module cannot be combined with --export-zip or --rp-logs-zip"
        )
        sys.exit(1)

    try:
        run = resolve_harness_run(
            args.harness,
            args.plan,
            args.rp_url,
            hosted=not _is_local_suite(args.suite_url),
        )
    except HarnessError as exc:
        logger.error("%s", exc)
        sys.exit(1)

    # Every harness runs the OP-callback plans; on a hosted suite each needs the
    # harness's public URL, and the harness must hand the OP that same base.
    rp_public_url = effective_rp_public_url(args.suite_url, args.rp_public_url)
    if args.rp_public_url and rp_public_url is None:
        logger.warning("Ignoring --rp-public-url for a local suite")
    problem = rp_public_url_problem(args.plan, args.suite_url, rp_public_url)
    if problem is None and rp_public_url and args.plan in OP_CALLBACK_PROFILES:
        problem = rp_public_url_unreachable(rp_public_url)
    if problem:
        logger.error("%s", problem)
        sys.exit(1)
    output = args.output or run.default_output

    publish_value = "" if args.publish == "none" else args.publish

    # Reset this profile's RP-log directory so the zip only contains this run's
    # per-test logs (the harness appends, so stale files would otherwise leak in).
    # Confine the rmtree target to the log base before deleting — the subdir is
    # built from argparse choices, but _reset_dir removes a tree, so a mistuned
    # RP_LOG_DIR must never let it escape the intended directory.
    rp_log_base = _rp_log_dir().resolve()
    rp_log_profile_dir = (rp_log_base / run.rp_log_subdir).resolve()
    if not rp_log_profile_dir.is_relative_to(rp_log_base):
        logger.error(
            "Refusing to use RP log dir outside base: %s not under %s",
            rp_log_profile_dir,
            rp_log_base,
        )
        sys.exit(1)
    if args.rp_logs_zip:
        _reset_dir(rp_log_profile_dir)

    plan_id, results = run_plan(
        config_path=str(run.config_path),
        suite_base_url=args.suite_url,
        rp_base_url=run.rp_base_url,
        token=env_token or None,
        publish=publish_value,
        profile=run.manifest_plan,
        only_module=args.only_module,
        rp_public_url=rp_public_url,
    )

    all_ok = print_summary(results)

    if output:
        output_path = Path(output)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        results_json = {
            "plan": args.plan,
            "harness": str(args.harness),
            "plan_id": plan_id,
            "suite_url": args.suite_url,
            "results": [
                {
                    "test": r.test_name,
                    "status": r.status,
                    "test_id": r.test_id,
                    "log_url": r.log_url,
                    "detail": r.detail,
                }
                for r in results
            ],
            "summary": {
                "total": len(results),
                "passed": sum(1 for r in results if r.status == "PASSED"),
                "warning": sum(1 for r in results if r.status == "WARNING"),
                "failed": sum(
                    1
                    for r in results
                    if r.status in ("FAILED", "INTERRUPTED", "TIMEOUT")
                ),
                "review": sum(1 for r in results if r.status == "REVIEW"),
                "skipped": sum(1 for r in results if r.status == "SKIPPED"),
            },
            "all_passed": all_ok,
        }
        output_path.write_text(json.dumps(results_json, indent=2) + "\n")
        logger.info("Results written to %s", output_path)

    # Download the signed plan export as evidence for submission-worthy hosted
    # runs. This is NOT the OIDF certification package — see download_plan_export.
    do_download, skip_reason = _should_download_export(
        args.export_zip, args.suite_url, all_ok
    )
    artifact_failed = False
    if args.export_zip and not do_download:
        logger.warning("Plan export skipped: %s", skip_reason)
    elif do_download:
        logger.info("Downloading %s for plan %s...", args.export_kind, plan_id)
        download_client = ConformanceSuiteClient(
            args.suite_url, token=env_token or None
        )
        try:
            filename, content = download_client.download_plan_export(
                plan_id, kind=args.export_kind
            )
            export_path = Path(args.export_zip)
            export_path.parent.mkdir(parents=True, exist_ok=True)
            export_path.write_bytes(content)
            logger.info(
                "Plan export (%s) written to %s (%d bytes)",
                filename,
                export_path,
                len(content),
            )
        except (httpx.HTTPError, ValueError, OSError) as exc:
            # The run passed but we could not capture its evidence — fail loudly
            # rather than exit 0 with a missing/corrupt export.
            logger.error("Plan export failed for plan %s: %s", plan_id, exc)
            artifact_failed = True
        finally:
            download_client.client.close()

    # Assemble the per-test RP client-side logs zip (clientSideData). Captured
    # regardless of pass/fail — the logs for failed tests are exactly what you'd
    # inspect — so this is gated only on the flag, not on all_ok.
    if args.rp_logs_zip:
        count = _zip_directory(rp_log_profile_dir, Path(args.rp_logs_zip))
        if count == 0:
            # An empty clientSideData bundle is worthless as a submission
            # artifact, so an explicit --rp-logs-zip that captured nothing is a
            # hard failure, not a warning that exits 0.
            logger.error(
                "No RP logs captured in %s — is the harness running this build "
                "(it must receive test_name/profile and share RP_LOG_DIR)?",
                rp_log_profile_dir,
            )
            artifact_failed = True
        else:
            logger.info(
                "RP client-side logs (%d files) written to %s",
                count,
                args.rp_logs_zip,
            )

    sys.exit(0 if (all_ok and not artifact_failed) else 1)


if __name__ == "__main__":
    main()
