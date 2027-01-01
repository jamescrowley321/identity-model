"""OIDC RP conformance test harness.

Thin FastAPI application that acts as an OpenID Connect Relying Party,
using py-identity-model's public API to exercise all RP conformance tests.
"""

from __future__ import annotations

import base64
import contextvars
from dataclasses import dataclass, field, replace
import datetime
from enum import StrEnum
import html
from http import HTTPStatus
import json
import logging
import os
from pathlib import Path
import re
import secrets
import sys
import tempfile
import threading
from urllib.parse import urlencode

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID
from fastapi import FastAPI, Query, Request
import httpx
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from jwt.algorithms import RSAAlgorithm
from jwt.exceptions import PyJWTError
from starlette.concurrency import run_in_threadpool

from py_identity_model import (
    AuthorizationCodeTokenRequest,
    AuthorizeCallbackResponse,
    AuthorizeCallbackValidationResult,
    ClientAuthMethod,
    ClientRegistrationRequest,
    ClientSecretKey,
    DiscoveryDocumentRequest,
    DiscoveryDocumentResponse,
    DiscoveryErrorKind,
    DiscoveryPolicy,
    DPoPKey,
    DPoPSenderConstraint,
    FAPI2ClientProfile,
    FAPIProfileError,
    HTTPClient,
    JwksRequest,
    JwksResponse,
    MtlsClientAuth,
    MtlsSenderConstraint,
    PrivateKeyJwt,
    RefreshNonce,
    RefreshTokenRequest,
    RequestObjectKey,
    TokenValidationConfig,
    UserInfoErrorKind,
    UserInfoRequest,
    UserInfoTokenPlacement,
    build_authorization_url,
    build_end_session_url,
    clear_jwks_cache,
    create_request_object,
    generate_dpop_key,
    generate_pkce_pair,
    get_discovery_document,
    get_jwks,
    get_userinfo,
    parse_authorize_callback_response,
    process_jarm_response,
    push_authorization_request,
    refresh_token,
    register_client,
    request_authorization_code_token,
    resolve_mtls_endpoint,
    validate_authorize_callback_state,
    validate_id_token,
    validate_logout_token,
    validate_post_logout_state,
)
from py_identity_model.core.discovery_policy import discovery_document_url
from py_identity_model.core.jwt_helpers import decode_and_validate_jwt
from py_identity_model.core.parsers import (
    extract_jwt_header_fields,
    find_key_by_kid,
)
from py_identity_model.exceptions import (
    ConfigurationException,
    InvalidArgumentError,
    JarmValidationException,
    LogoutStateValidationException,
    LogoutTokenValidationException,
    MalformedTokenException,
    PyIdentityModelException,
    TokenValidationErrorKind,
    TokenValidationException,
)
from py_identity_model.oidc_constants import PromptModes
from py_identity_model.sync.token_validation import (
    clear_discovery_cache,
)


logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("conformance-rp")

app = FastAPI(title="py-identity-model Conformance RP")

# ---------------------------------------------------------------------------
# Per-test RP log capture (clientSideData for OIDF RP certification)
# ---------------------------------------------------------------------------
#
# OIDF RP certification requires one log file per test (named by the suite test
# module name), demonstrating the RP's behaviour — in particular that negative
# tests are rejected (https://openid.net/certification/connect_rp_submission/).
# The conformance suite only logs the OP side, so the RP must produce these.
#
# The runner tells the harness which test is active via /authorize, /discover
# and /callback, and a logging handler routes records to the active test's file.
# The active-test pointer is a ContextVar rather than a plain global: every
# request (and the threadpool call FastAPI runs sync endpoints in) gets its own
# context copy, so concurrent or overlapping requests can never route a record
# to the wrong test's file, and a request's pointer cannot leak into the next
# one. RP_LOG_DIR defaults to an absolute path derived from this file's location
# so the harness and the (separately-launched) runner agree on it regardless of
# working directory.

_active_test: contextvars.ContextVar[tuple[str, str] | None] = contextvars.ContextVar(
    "rp_active_test", default=None
)


def _rp_log_base() -> Path:
    """Base directory for per-test RP logs (env-overridable)."""
    return Path(
        os.environ.get("RP_LOG_DIR")
        or (Path(__file__).parent / "results" / "hosted" / "rp-logs")
    )


def _sanitize_path_component(value: str, fallback: str) -> str:
    """Reduce ``value`` to a single safe path segment.

    Every character outside ``[A-Za-z0-9._-]`` is replaced (removing path
    separators), and a result that is empty or consists only of dots (``""``,
    ``"."``, ``".."``, ...) — which the character class alone would let through
    and which would walk out of the log base — collapses to ``fallback``.
    """
    safe = re.sub(r"[^A-Za-z0-9._-]", "_", value)
    if not safe or set(safe) == {"."}:
        return fallback
    return safe


def _rp_log_path(profile: str, test_name: str) -> Path:
    """Path to the log file for ``test_name`` within ``profile`` (dir created).

    ``profile`` and ``test_name`` arrive as request parameters, so the path is
    hardened two ways: each is reduced to a single sanitised path segment via
    :func:`_sanitize_path_component` (no separators, no dot-only escapes), and
    the resolved path is verified to stay inside the log base — a value that
    somehow escaped raises rather than writing outside the base directory.
    """
    base = _rp_log_base().resolve()
    safe_profile = _sanitize_path_component(profile, "default")
    safe_test = _sanitize_path_component(test_name, "unknown")
    candidate = (base / safe_profile / f"{safe_test}.log").resolve()
    if not candidate.is_relative_to(base):
        raise ValueError(
            f"refusing unsafe RP log path (profile={profile!r}, test={test_name!r})"
        )
    candidate.parent.mkdir(parents=True, exist_ok=True)
    return candidate


def _set_active_test(profile: str | None, test_name: str | None) -> None:
    """Point per-test logging at ``test_name`` (or clear it when no test)."""
    _active_test.set((profile or "", test_name) if test_name else None)


def _get_active_test() -> tuple[str, str] | None:
    """Current ``(profile, test_name)`` for log routing, or ``None``."""
    return _active_test.get()


class _PerTestLogRouter(logging.Handler):
    """Appends harness + library log records to the active test's log file."""

    _warned_on_failure = False

    def emit(self, record: logging.LogRecord) -> None:
        test = _get_active_test()
        if not test or not test[1]:
            return
        try:
            with _rp_log_path(test[0], test[1]).open("a", encoding="utf-8") as fh:
                fh.write(self.format(record) + "\n")
        except (OSError, ValueError) as exc:
            # Never let log capture break the flow under test, but a silently
            # empty clientSideData bundle is a worthless submission artifact, so
            # surface the first failure on stderr (bypassing logging to avoid
            # recursing back into this handler).
            if not _PerTestLogRouter._warned_on_failure:
                _PerTestLogRouter._warned_on_failure = True
                sys.stderr.write(
                    f"WARNING: RP per-test log capture failing for "
                    f"profile={test[0]!r} test={test[1]!r}: {exc}\n"
                )


def _install_rp_log_router() -> None:
    router = _PerTestLogRouter()
    router.setFormatter(
        logging.Formatter("%(asctime)s %(levelname)-8s %(name)s: %(message)s")
    )
    for name in ("conformance-rp", "py_identity_model"):
        logging.getLogger(name).addHandler(router)
    # Capture the library's own validation detail in the per-test logs.
    logging.getLogger("py_identity_model").setLevel(logging.DEBUG)


_install_rp_log_router()

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

SUITE_BASE_URL = os.environ.get(
    "CONFORMANCE_SUITE_BASE_URL", "https://localhost.emobix.co.uk:8443"
)
# The suite's mTLS origin (its BASE_MTLS_URL), where it serves the endpoints an
# mTLS client calls.
SUITE_MTLS_BASE_URL = os.environ.get(
    "CONFORMANCE_SUITE_MTLS_BASE_URL", "https://localhost.emobix.co.uk:8444"
)
# Browser-facing base URL: used for redirect_uri / post_logout_redirect_uri,
# which the user agent (the runner, on the host) follows.
RP_BASE_URL = os.environ.get("RP_BASE_URL", "http://localhost:8888")
# OP-facing base URL: used for request_uri, which the OP fetches server-to-server.
# Inside docker the OP reaches the RP by its compose service name, not localhost;
# defaults to RP_BASE_URL for non-docker runs.
# A trailing slash would make request_uri ``//request-object/...``, which 404s.
RP_INTERNAL_BASE_URL = os.environ.get("RP_INTERNAL_BASE_URL", RP_BASE_URL).rstrip("/")

# ---------------------------------------------------------------------------
# RP signing key for JWT Secured Authorization Requests (JAR, RFC 9101)
# ---------------------------------------------------------------------------
#
# The Dynamic RP plan bakes in request_type=request_uri: the RP must send a
# signed request object referenced by a request_uri the OP fetches. We generate
# one RSA key at startup, register its public half as the client's ``jwks`` (so
# the OP can verify the request object), and sign request objects with RS256 via
# the library's create_request_object.


def _generate_rp_signing_key() -> tuple[bytes, dict, str]:
    """Generate an RSA signing key and its public JWK set (with a kid)."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    private_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    public_jwk = json.loads(RSAAlgorithm.to_jwk(key.public_key()))
    kid = secrets.token_hex(8)
    public_jwk.update({"kid": kid, "use": "sig", "alg": "RS256"})
    return private_pem, {"keys": [public_jwk]}, kid


_rp_private_key_pem, _rp_jwks, _rp_kid = _generate_rp_signing_key()

# Signed request objects the OP will fetch by request_uri, keyed by a random id.
request_objects: dict[str, str] = {}

# ---------------------------------------------------------------------------
# Session store — in-memory, keyed by state parameter
# ---------------------------------------------------------------------------


class FapiClientAuth(StrEnum):
    """How a FAPI 2.0 client authenticates (Security Profile §5.3.3.1)."""

    PRIVATE_KEY_JWT = "private_key_jwt"
    MTLS = "mtls"


class FapiSenderConstraint(StrEnum):
    """What a FAPI 2.0 client's tokens are bound to (Security Profile §5.3.3.1)."""

    DPOP = "dpop"
    MTLS = "mtls"


@dataclass(frozen=True)
class FapiClient:
    """The client of a FAPI 2.0 flow: authentication and sender constraint."""

    client_auth: FapiClientAuth
    sender_constraint: FapiSenderConstraint

    @property
    def presents_certificate(self) -> bool:
        """Whether the client uses its certificate, for either purpose."""
        return (
            self.client_auth is FapiClientAuth.MTLS
            or self.sender_constraint is FapiSenderConstraint.MTLS
        )


def _fapi_client_error(
    client_auth: str | None,
    sender_constraint: str | None,
    authorization_details_type: str | None,
    *,
    fapi_flow: bool,
) -> str | None:
    """Why the flow cannot use these choices, or ``None`` when it can.

    A FAPI 2.0 flow needs a known value for the first two; another flow would
    drop all three.
    """
    if authorization_details_type is not None:
        if not fapi_flow:
            return (
                "authorization_details_type is used only with fapi2, jarm or "
                "signed_request"
            )
        if not authorization_details_type:
            return "authorization_details_type must not be empty"
    if not fapi_flow:
        if client_auth is None and sender_constraint is None:
            return None
        return (
            "fapi_client_auth and fapi_sender_constraint are used only with "
            "fapi2, jarm or signed_request"
        )
    for name, value, choices in (
        ("fapi_client_auth", client_auth, FapiClientAuth),
        ("fapi_sender_constraint", sender_constraint, FapiSenderConstraint),
    ):
        if value not in tuple(choices):
            return f"{name} must be one of {', '.join(choices)}, got {value!r}"
    return None


def _is_mtls_method(method: ClientAuthMethod | None) -> bool:
    return method is not None and method.is_mtls


@dataclass
class AuthSession:
    """Tracks per-flow state between /authorize and /callback."""

    issuer: str
    state: str
    nonce: str
    code_verifier: str | None = None
    client_id: str = ""
    client_secret: str = ""
    redirect_uri: str = ""
    skip_userinfo: bool = False
    # RP-Initiated Logout: the id_token issued to this session (used as
    # id_token_hint) and the OP's end-session endpoint, captured in /callback.
    id_token: str = ""
    end_session_endpoint: str = ""
    # Per-test RP-log routing (recovered in /callback via the session)
    test_name: str = ""
    profile: str = ""
    # FAPI 2.0 flow: when set, the callback exchanges the code with the
    # profile's client authentication and sender constraint, and validates the
    # RFC 9207 ``iss`` authorization-response parameter. ``dpop_key`` is the
    # per-flow key the PAR + token + userinfo requests are bound to, or ``None``
    # when a certificate binds the tokens.
    fapi2: bool = False
    dpop_key: DPoPKey | None = None
    # The library's FAPI 2.0 client profile the flow was built with: it builds
    # the PAR + token requests, checks ``iss``, and supplies the accepted
    # ID Token / JARM algorithms.
    fapi_profile: FAPI2ClientProfile | None = None
    # JARM (JWT-Secured Authorization Response Mode): when set, the OP returns a
    # signed authorization response JWT, decoded in /callback via the library's
    # process_jarm_response instead of plain query-string parsing.
    jarm: bool = False
    # Refresh Token RP plan: after the code exchange, refresh the tokens and
    # validate the refreshed ID Token against the original (OIDC Core §12.2)
    # before UserInfo is called with the refreshed access token.
    refresh: bool = False
    # OIDC Core §3.1.2.1 max_age sent on the authorization request. The ID
    # Token from the code exchange is validated with it, so the library
    # checks auth_time (§3.1.3.7 step 12).
    max_age: int | None = None
    # Set when the client registered a MAC-based id_token_signed_response_alg:
    # the ID Token is then verified with the client secret instead of the OP's
    # published keys (OIDC Core §3.1.3.7 step 8).
    client_secret_key: ClientSecretKey | None = None
    # Where the UserInfo request carries the access token (RFC 6750 §2.1, §2.2).
    userinfo_token_placement: UserInfoTokenPlacement = (
        UserInfoTokenPlacement.AUTHORIZATION_HEADER
    )
    # How the client authenticates at the token endpoint in the plain code flow.
    # ``None`` leaves the choice to the library (the client secret when there is
    # one). With an mTLS method the token request presents the client
    # certificate; nothing else in the flow does.
    client_auth_method: ClientAuthMethod | None = None
    # Results populated after callback
    result: dict = field(default_factory=dict)

    @property
    def binding_certificate(self) -> MtlsClientAuth | None:
        """The certificate the access token is bound to (RFC 8705 §3), if any."""
        return self.fapi_profile.binding_certificate if self.fapi_profile else None

    @property
    def certificate_at_token_endpoint(self) -> bool:
        """Whether the token request presents the client certificate.

        It does when the certificate authenticates the client, binds the token
        it gets, or both.
        """
        if self.fapi_profile is not None:
            return (
                self.fapi_profile.mtls is not None
                or self.binding_certificate is not None
            )
        return _is_mtls_method(self.client_auth_method)


# state -> AuthSession
sessions: dict[str, AuthSession] = {}

# test_id -> AuthSession (for the runner to retrieve results)
test_results: dict[str, AuthSession] = {}

# Shared HTTP client that skips TLS verification (conformance suite uses self-signed certs)
_http_client: HTTPClient | None = None

# Most recent auth-flow context (issuer / client_id / discovery address), captured
# in /authorize. The OP posts a Back-Channel Logout Token to a fixed URI that
# carries no flow parameters, so the receiver recovers the issuer (for signature
# + iss validation) and client_id (audience) from the last flow it drove.
_last_flow_context: dict[str, str] | None = None

# The session of the most recent flow if it asked for a JARM response, else None.
# A JARM callback carries its state inside the JWT, so /callback learns from here
# how to read the response before it can look the session up.
_last_jarm_session: AuthSession | None = None

# Most recent completed-login context for RP-Initiated Logout: the OP's
# end-session endpoint, the issued id_token (used as ``id_token_hint``), and the
# client_id. Captured in /callback on a successful login; consumed by /logout,
# which carries no flow parameters of its own.
_last_logout_context: dict[str, str] | None = None

# The ``state`` the harness sent to the end-session endpoint on the most recent
# /logout redirect. Checked against the value the OP returns to
# /post-logout-callback (RP-Initiated Logout 1.0 §2 state round-trip).
_expected_logout_state: str | None = None

# The default ``id_token_signed_response_alg`` (OIDC Registration 1.0 §2).
LOGOUT_TOKEN_ALGORITHMS = ["RS256"]

# Most recent dynamically-registered client (RFC 7591): the issued client_id
# and, for confidential clients, client_secret. Populated by /register so a
# subsequent /authorize flow can use the freshly registered client.
_registered_client: dict[str, str] | None = None


def _get_http_client() -> HTTPClient:
    global _http_client
    if _http_client is None:
        # The local suite serves a self-signed cert; verification is off for
        # this harness only, so wrap a client built that way.
        _http_client = HTTPClient(httpx.Client(verify=False, follow_redirects=False))
    return _http_client


# ---------------------------------------------------------------------------
# FAPI 2.0 client authentication key (private_key_jwt, RFC 7523)
# ---------------------------------------------------------------------------
#
# FAPI 2.0 requires an asymmetric client-authentication method. The RP holds one
# long-lived ES256 signing key for its ``private_key_jwt`` assertions; the public
# half is served at ``/fapi2-jwks`` so the runner can register it with the suite
# as the client's JWKS before creating the plan (the suite verifies the assertion
# signature against it). ES256 satisfies the FAPI 2.0 PS256/ES256 allow-list.
# The DPoP key is separate and minted per-flow in /authorize.

_FAPI2_CLIENT_KID = "fapi2-rp-key-1"
_FAPI2_CLIENT_KEY: DPoPKey = generate_dpop_key("ES256")

# FAPI 2.0 requests a minimal scope: the profile's OP only advertises ``openid``
# and the conformance client is registered for exactly that, so the requested
# scope must equal it (EnsureRequestedScopeIsEqualToConfiguredScope).
_FAPI2_SCOPE = "openid"

# For the ``plain_fapi`` profile the OIDF client test treats a dedicated resource
# ("accounts") endpoint — NOT userinfo — as the resource server; the happy-path
# module only transitions to FINISHED once the RP makes a (DPoP-bound) resource
# request there (AbstractFAPI2SPFinalClientTest#userinfoEndpoint leaves the test
# WAITING because PlainFAPIClientProfileBehavior.userInfoIsResourceEndpoint()
# is false, whereas accountsEndpoint() calls resourceEndpointCallComplete()).
# The path is fixed by the suite (AbstractFAPI2SPFinalClientTest.ACCOUNTS_PATH).
_FAPI2_RESOURCE_PATH = "open-banking/v1.1/accounts"


def _fapi2_public_jwk() -> dict:
    """Public JWK for the RP's private_key_jwt signing key (with kid/use/alg)."""
    jwk = dict(_FAPI2_CLIENT_KEY.public_jwk)
    jwk.update({"kid": _FAPI2_CLIENT_KID, "use": "sig", "alg": "ES256"})
    return jwk


def _fapi2_private_key_jwt(issuer: str) -> PrivateKeyJwt:
    """Build the private_key_jwt assertion params (RFC 7523).

    *issuer* is the discovery issuer, the assertion's sole ``aud`` (RFC 10070
    §4, FAPI 2.0 Security Profile §5.3.3.1).
    """
    return PrivateKeyJwt(
        private_key=_FAPI2_CLIENT_KEY.private_key_pem,
        algorithm="ES256",
        kid=_FAPI2_CLIENT_KID,
        issuer=issuer,
    )


# ---------------------------------------------------------------------------
def _fapi2_request_object_key() -> RequestObjectKey:
    """Signing key for FAPI 2.0 Message Signing request objects (§5.3.2).

    The same key as the private_key_jwt assertion, so the suite verifies the
    request object against the JWKS registered from ``/fapi2-jwks``.
    """
    return RequestObjectKey(
        private_key=_FAPI2_CLIENT_KEY.private_key_pem,
        algorithm="ES256",
        kid=_FAPI2_CLIENT_KID,
    )


# mTLS client certificate (FAPI 2.0 client_auth_type=mtls / sender_constrain=mtls,
# and client_auth_type=tls_client_auth / self_signed_tls_client_auth of the OIDC
# plans)
# ---------------------------------------------------------------------------
#
# For the FAPI 2.0 mTLS variant the RP authenticates + sender-constrains with a
# client certificate (RFC 8705) instead of private_key_jwt + DPoP; for the OIDC
# variant it authenticates the token request with the certificate. We mint one
# self-signed cert at startup, write it to PEM files (the library's MtlsClientAuth
# takes file paths for httpx's cert=), and publish its public half as the client
# JWKS (with x5c) at /fapi2-mtls-jwks so the runner registers it for
# self_signed_tls_client_auth — the OP then matches the presented TLS cert
# against that registered key. For tls_client_auth the plan config registers the
# certificate's subject instead.

_FAPI2_MTLS_KID = "fapi2-mtls-rp-key"


def _b64u_uint32(value: int) -> str:
    """Base64url-encode a P-256 coordinate (fixed 32-byte width, no padding)."""
    return base64.urlsafe_b64encode(value.to_bytes(32, "big")).rstrip(b"=").decode()


def _generate_mtls_client_cert() -> tuple[str, str, dict]:
    """Mint a self-signed EC client cert; return ``(cert_path, key_path, jwks)``."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, "py-identity-model-mtls-rp")]
    )
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.datetime(2020, 1, 1, tzinfo=datetime.UTC))
        .not_valid_after(datetime.datetime(2035, 1, 1, tzinfo=datetime.UTC))
        .sign(key, hashes.SHA256())
    )
    cert_dir = Path(tempfile.mkdtemp(prefix="rp-mtls-"))
    cert_path = cert_dir / "client.crt"
    key_path = cert_dir / "client.key"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    der = cert.public_bytes(serialization.Encoding.DER)
    pub = key.public_key().public_numbers()
    jwk = {
        "kty": "EC",
        "crv": "P-256",
        "use": "sig",
        "kid": _FAPI2_MTLS_KID,
        "x": _b64u_uint32(pub.x),
        "y": _b64u_uint32(pub.y),
        "x5c": [base64.b64encode(der).decode()],
    }
    return str(cert_path), str(key_path), {"keys": [jwk]}


_FAPI2_MTLS_CERT_PATH, _FAPI2_MTLS_KEY_PATH, _FAPI2_MTLS_JWKS = (
    _generate_mtls_client_cert()
)


def _fapi2_mtls_auth(
    auth_method: ClientAuthMethod = ClientAuthMethod.SELF_SIGNED_TLS_CLIENT_AUTH,
) -> MtlsClientAuth:
    """mTLS client-auth config presenting the RP's self-signed client cert.

    The OIDC plans use the same certificate for ``tls_client_auth``: the suite
    compares only its subject with the registered one (RFC 8705 §2.1) and does
    not validate a chain.
    """
    return MtlsClientAuth(
        certificate_path=_FAPI2_MTLS_CERT_PATH,
        private_key_path=_FAPI2_MTLS_KEY_PATH,
        auth_method=auth_method,
    )


# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------


@app.get("/")
@app.get("/health")
def health() -> dict:
    """Health check.

    ``op_facing_base_url`` is the base the harness puts in URLs the OP fetches
    server-to-server (``request_uri``). A hosted run checks it against the RP's
    public URL, so a harness started without ``RP_INTERNAL_BASE_URL`` fails up
    front instead of handing the hosted OP an unreachable request_uri.
    """
    return {
        "status": "ok",
        "service": "conformance-rp",
        "op_facing_base_url": RP_INTERNAL_BASE_URL,
    }


@app.post("/clear-cache")
def clear_cache() -> dict:
    """Clear library discovery and JWKS caches between conformance tests.

    The conformance suite reconfigures the OP's JWKS between test modules.
    Without clearing caches, validate_token uses stale keys and hangs on
    retry backoff (3 retries x 30s timeout = ~2 min timeout per test).
    """
    _set_active_test(None, None)
    clear_discovery_cache()
    clear_jwks_cache()
    logger.info("Cleared discovery and JWKS caches")
    return {"status": "ok", "cleared": ["discovery", "jwks"]}


@app.get("/fapi2-jwks", response_model=None)
def fapi2_jwks() -> JSONResponse:
    """Public JWKS for the RP's private_key_jwt signing key (FAPI 2.0).

    The runner fetches this and registers it as the client's ``jwks`` with the
    conformance suite so the suite can verify the RP's ``private_key_jwt`` client
    assertions. Only public key material is exposed.
    """
    return JSONResponse(content={"keys": [_fapi2_public_jwk()]})


@app.get("/fapi2-mtls-jwks", response_model=None)
def fapi2_mtls_jwks() -> JSONResponse:
    """Public JWKS (with x5c) for the RP's mTLS client certificate.

    The runner registers this as the client's ``jwks`` so the OP can match the
    TLS-presented certificate under ``self_signed_tls_client_auth`` (RFC 8705).
    Only public key material + the certificate are exposed.
    """
    return JSONResponse(content=_FAPI2_MTLS_JWKS)


@app.get("/discover", response_model=None)
def discover(
    issuer: str = Query(..., description="Issuer URL for this test"),
    test_id: str = Query("", description="Test module ID for result tracking"),
    test_name: str = Query("", description="Test module name for RP log capture"),
    profile: str = Query("", description="Profile/plan name for RP log capture"),
    client_auth_method: str | None = Query(
        None,
        description="The client's token endpoint authentication method: an mTLS "
        "method accepts endpoints on the suite's mTLS origin",
    ),
) -> JSONResponse:
    """Fetch discovery document (and JWKS) without starting an auth flow.

    Used for Config RP discovery-only tests where the suite just needs to
    observe the RP fetching the openid-configuration endpoint.
    """
    _set_active_test(profile, test_name)
    auth_method: ClientAuthMethod | None = None
    if client_auth_method is not None:
        try:
            auth_method = ClientAuthMethod(client_auth_method)
        except ValueError as exc:
            return _fapi2_rejected(
                issuer, test_id, "invalid_client_auth_method", str(exc)
            )
    http_client = _get_http_client()
    try:
        # Rejects a non-issuer (e.g. a discovery URL) before any request.
        discovery_document_url(issuer)
    except ConfigurationException as exc:
        error_msg = f"invalid_issuer: {exc}"
        logger.error("REJECTED: invalid issuer URL: %s", exc)
        if test_id:
            error_session = AuthSession(issuer=issuer, state="", nonce="")
            error_session.result = {
                "test_id": test_id,
                "status": "error",
                "error": error_msg,
            }
            test_results[test_id] = error_session
        return JSONResponse(
            status_code=400,
            content={"error": "invalid_issuer", "detail": "Invalid issuer URL"},
        )
    policy = _discovery_policy(mtls=_is_mtls_method(auth_method))
    disco = get_discovery_document(
        DiscoveryDocumentRequest(issuer=issuer, policy=policy),
        http_client=http_client,
    )

    if not disco.is_successful:
        logger.error("REJECTED: discovery fetch failed: %s", disco.error)
        if test_id:
            error_session = AuthSession(issuer=issuer, state="", nonce="")
            error_session.result = {
                "test_id": test_id,
                "status": "error",
                "error": _discovery_failure(disco),
            }
            test_results[test_id] = error_session
        return JSONResponse(
            status_code=502,
            content={"error": "discovery_failed", "detail": disco.error},
        )

    if test_id:
        session = AuthSession(issuer=issuer, state="", nonce="")
        session.result = {
            "test_id": test_id,
            "status": "success",
            "issuer": disco.issuer,
        }
        test_results[test_id] = session

    logger.info(
        "ACCEPTED: discovery document fetched and validated for issuer '%s'",
        disco.issuer,
    )
    return JSONResponse(content={"status": "ok", "issuer": disco.issuer})


@app.get("/register", response_model=None)
def register(
    issuer: str = Query(..., description="Issuer URL for this test"),
    test_name: str = Query("", description="Test module name for RP log capture"),
    profile: str = Query("", description="Profile/plan name for RP log capture"),
) -> JSONResponse:
    """Dynamically register this RP with the OP (RFC 7591, Dynamic RP profile).

    Discovers the OP's ``registration_endpoint`` and registers a client with
    minimal metadata (this RP's redirect URI) via the library's
    ``register_client``. The issued ``client_id`` (and, for confidential
    clients, ``client_secret``) are remembered so a subsequent /authorize flow
    can use the freshly registered client.
    """
    _set_active_test(profile, test_name)
    http_client = _get_http_client()
    try:
        # Rejects a non-issuer (e.g. a discovery URL) before any request.
        discovery_document_url(issuer)
    except ConfigurationException as exc:
        logger.error("REJECTED: invalid issuer URL: %s", exc)
        return JSONResponse(
            status_code=400,
            content={"error": "invalid_issuer", "detail": "Invalid issuer URL"},
        )

    policy = DiscoveryPolicy(require_https=False, validate_issuer=True)
    disco = get_discovery_document(
        DiscoveryDocumentRequest(issuer=issuer, policy=policy),
        http_client=http_client,
    )
    if not disco.is_successful:
        logger.error("REJECTED: discovery fetch failed: %s", disco.error)
        return JSONResponse(
            status_code=502,
            content={"error": "discovery_failed", "detail": disco.error},
        )
    if not disco.registration_endpoint:
        logger.error("REJECTED: OP does not advertise a registration_endpoint")
        return JSONResponse(
            status_code=400,
            content={
                "error": "registration_not_supported",
                "detail": "OP discovery has no registration_endpoint",
            },
        )

    response = register_client(
        ClientRegistrationRequest(
            address=disco.registration_endpoint,
            redirect_uris=[f"{RP_BASE_URL}/callback"],
            client_name="py-identity-model-dynamic-rp",
            grant_types=["authorization_code"],
            response_types=["code"],
            token_endpoint_auth_method="client_secret_basic",
            # The Dynamic plan authorizes via request_uri (JAR): register the
            # RP's public key and RS256 as the request-object signing alg so the
            # OP can verify the signed request objects it fetches.
            extra_metadata={
                "jwks": _rp_jwks,
                "request_object_signing_alg": "RS256",
            },
        ),
        http_client=http_client,
    )
    if not response.is_successful:
        logger.error("REJECTED: dynamic registration failed: %s", response.error)
        return JSONResponse(
            status_code=400,
            content={"error": "registration_failed", "detail": response.error},
        )

    global _registered_client
    _registered_client = {
        "client_id": response.client_id or "",
        "client_secret": response.client_secret or "",
    }
    logger.info(
        "ACCEPTED: client registered dynamically, client_id=%s",
        response.client_id,
    )
    # Never return client_secret in the body; only confirm registration.
    return JSONResponse(content={"status": "ok", "client_id": response.client_id})


@app.get("/request-object/{obj_id}", response_model=None)
def request_object(obj_id: str) -> Response:
    """Serve a signed request object for the OP to fetch via request_uri (JAR).

    /authorize stores the signed JWT under a random id and points the OP here
    with ``request_uri``. RFC 9101 §10.3 defines the media type
    ``application/oauth-authz-req+jwt`` for the fetched request object.
    """
    jwt_str = request_objects.get(obj_id)
    if not jwt_str:
        return Response(status_code=404, content="not found")
    return Response(content=jwt_str, media_type="application/oauth-authz-req+jwt")


@app.get("/authorize", response_model=None)
def authorize(
    issuer: str = Query(..., description="Issuer URL for this test"),
    client_id: str = Query(..., description="Client ID registered with the suite"),
    client_secret: str = Query("", description="Client secret"),
    test_id: str = Query("", description="Test module ID for result tracking"),
    test_name: str = Query("", description="Test module name for RP log capture"),
    profile: str = Query("", description="Profile/plan name for RP log capture"),
    use_pkce: str = Query("false", description="Whether to use PKCE"),
    skip_userinfo: str = Query(
        "false", description="Skip UserInfo fetch after token validation"
    ),
    use_request_uri: str = Query(
        "false",
        description="Send authorization params as a signed request object via "
        "request_uri (JAR, RFC 9101) instead of plain query params",
    ),
    scope: str = Query(
        "openid profile email address phone", description="Requested scopes"
    ),
    fapi2: str = Query(
        "false",
        description=(
            "Drive the FAPI 2.0 flow: PAR + PKCE S256 + sender-constrained "
            "tokens, with RFC 9207 iss validation in /callback. Needs "
            "fapi_client_auth and fapi_sender_constraint"
        ),
    ),
    fapi_client_auth: str | None = Query(
        None,
        description="How the FAPI 2.0 client authenticates: private_key_jwt "
        "(RFC 7523) or mtls (self_signed_tls_client_auth, RFC 8705 §2.2). "
        "Required for a FAPI 2.0 flow",
    ),
    fapi_sender_constraint: str | None = Query(
        None,
        description="What binds the FAPI 2.0 client's tokens: dpop (RFC 9449) or "
        "mtls (the client certificate, RFC 8705 §3). Required for a FAPI 2.0 flow",
    ),
    authorization_details_type: str | None = Query(
        None,
        description="Push authorization_details (RFC 9396) with one object of "
        "this type; suite variant authorization_request_type=rar. FAPI 2.0 only",
    ),
    jarm: str = Query(
        "false",
        description=(
            "Request a JARM (JWT-Secured Authorization Response Mode) response: "
            "pushes response_mode=jwt so the OP returns a signed response JWT, "
            "decoded in /callback via process_jarm_response. Implies FAPI 2.0."
        ),
    ),
    signed_request: str = Query(
        "false",
        description=(
            "Push the authorization request as a signed request object "
            "(FAPI 2.0 Message Signing §5.3.2; suite variant "
            "fapi_request_method=signed_non_repudiation), signed with the "
            "/fapi2-jwks key. Implies FAPI 2.0."
        ),
    ),
    refresh: str = Query(
        "false",
        description=(
            "After the code exchange, refresh the tokens and validate the "
            "refreshed ID Token against the original (OIDC Core §12.2), then "
            "call UserInfo with the refreshed access token"
        ),
    ),
    prompt: str | None = Query(
        None,
        description="OIDC Core §3.1.2.1 prompt to send on the authorization request",
    ),
    max_age: int | None = Query(
        None,
        description="OIDC Core §3.1.2.1 max_age (seconds) to send on the "
        "authorization request",
    ),
    id_token_signed_response_alg: str | None = Query(
        None,
        description="The MAC algorithm (HS256, HS384 or HS512) the client "
        "registered for its ID Tokens: they are verified with client_secret "
        "(OIDC Core §3.1.3.7 step 8). Omit it for the OP's published keys",
    ),
    userinfo_token_placement: str | None = Query(
        None,
        description="Where the UserInfo request carries the access token: "
        "authorization_header (the default, RFC 6750 §2.1) or form_body (§2.2)",
    ),
    client_auth_method: str | None = Query(
        None,
        description="How the plain code flow authenticates the client at the "
        "token endpoint: client_secret_basic, client_secret_post, "
        "private_key_jwt, or tls_client_auth / self_signed_tls_client_auth "
        "(RFC 8705 §2) at the token endpoint in mtls_endpoint_aliases (§5) when "
        "there is one. Omit it to use client_secret when there is one",
    ),
) -> RedirectResponse | JSONResponse:
    """Build an authorization URL and redirect to the OP.

    The conformance test runner calls this to start an authorization flow.
    """
    _set_active_test(profile, test_name)
    # A new flow starts with no recorded outcome, so a flow that never reaches
    # the callback can't be read as an earlier flow's result.
    test_results.pop(test_id, None)
    fapi_flow = "true" in {fapi2.lower(), jarm.lower(), signed_request.lower()}
    # The refresh request (_refresh_tokens) authenticates with the client
    # secret only. A FAPI 2.0 session (private_key_jwt or mTLS) would
    # be refreshed with the wrong client authentication, so refuse the
    # combination before any request rather than ignore ``refresh``.
    if refresh.lower() == "true" and fapi_flow:
        return _fapi2_rejected(
            issuer,
            test_id,
            "refresh_unsupported",
            "refresh=true supports client_secret authentication only, not "
            "fapi2, jarm or signed_request",
        )
    auth_method: ClientAuthMethod | None = None
    if client_auth_method is not None:
        try:
            auth_method = ClientAuthMethod(client_auth_method)
        except ValueError as exc:
            return _fapi2_rejected(
                issuer, test_id, "invalid_client_auth_method", str(exc)
            )
        auth_method_error = _client_auth_method_error(
            auth_method,
            fapi_flow=fapi_flow,
            refresh=refresh.lower() == "true",
        )
        if auth_method_error is not None:
            return _fapi2_rejected(
                issuer, test_id, "client_auth_method_unsupported", auth_method_error
            )
    prompt_error = _prompt_param_error(
        prompt,
        max_age,
        plain_code_flow=not fapi_flow and use_request_uri.lower() != "true",
    )
    if prompt_error is not None:
        return _fapi2_rejected(issuer, test_id, *prompt_error)
    prompt_params: dict[str, str] = {}
    if prompt is not None:
        prompt_params["prompt"] = prompt
    if max_age is not None:
        prompt_params["max_age"] = str(max_age)
    http_client = _get_http_client()

    # Dynamic RP: the runner registers a client (RFC 7591) and passes back its
    # client_id, but cannot know the secret (/register never returns it). Fill
    # the secret from the remembered registration when the client_id matches.
    if _registered_client and client_id == _registered_client.get("client_id"):
        client_secret = _registered_client.get("client_secret", "") or client_secret

    client_secret_key: ClientSecretKey | None = None
    if id_token_signed_response_alg is not None:
        # A FAPI 2.0 session has no client secret and accepts PS256, ES256 and
        # EdDSA only (Security Profile §5.4.1), so refuse the combination
        # rather than drop the algorithm.
        if fapi_flow:
            return _fapi2_rejected(
                issuer,
                test_id,
                "id_token_alg_unsupported",
                "id_token_signed_response_alg is not used with fapi2, jarm or "
                "signed_request",
            )
        try:
            client_secret_key = ClientSecretKey(
                client_secret, id_token_signed_response_alg
            )
        except InvalidArgumentError as exc:
            return _fapi2_rejected(
                issuer, test_id, "invalid_client_secret_key", exc.message
            )

    token_placement = UserInfoTokenPlacement.AUTHORIZATION_HEADER
    if userinfo_token_placement is not None:
        # A FAPI 2.0 session has its own UserInfo request (a DPoP-bound token
        # stays in the header, RFC 9449 §7.1), so refuse the combination rather
        # than drop the placement.
        if fapi_flow:
            return _fapi2_rejected(
                issuer,
                test_id,
                "userinfo_token_placement_unsupported",
                "userinfo_token_placement is not used with fapi2, jarm or "
                "signed_request",
            )
        try:
            token_placement = UserInfoTokenPlacement(userinfo_token_placement)
        except ValueError as exc:
            return _fapi2_rejected(
                issuer, test_id, "invalid_userinfo_token_placement", str(exc)
            )

    fapi_client_error = _fapi_client_error(
        fapi_client_auth,
        fapi_sender_constraint,
        authorization_details_type,
        fapi_flow=fapi_flow,
    )
    if fapi_client_error is not None:
        return _fapi2_rejected(
            issuer, test_id, "invalid_fapi_client", fapi_client_error
        )
    fapi_client = (
        FapiClient(
            FapiClientAuth(fapi_client_auth),
            FapiSenderConstraint(fapi_sender_constraint),
        )
        if fapi_flow
        else None
    )

    # Fetch discovery document for this issuer
    try:
        # Rejects a non-issuer (e.g. a discovery URL) before any request.
        discovery_document_url(issuer)
    except ConfigurationException as exc:
        error_msg = f"invalid_issuer: {exc}"
        logger.error("REJECTED: invalid issuer URL: %s", exc)
        if test_id:
            error_session = AuthSession(issuer=issuer, state="", nonce="")
            error_session.result = {
                "test_id": test_id,
                "status": "error",
                "error": error_msg,
            }
            test_results[test_id] = error_session
        return JSONResponse(
            status_code=400,
            content={"error": "invalid_issuer", "detail": "Invalid issuer URL"},
        )
    policy = _discovery_policy(
        mtls=(
            fapi_client.presents_certificate
            if fapi_client is not None
            else _is_mtls_method(auth_method)
        )
    )
    disco = get_discovery_document(
        DiscoveryDocumentRequest(issuer=issuer, policy=policy),
        http_client=http_client,
    )

    if not disco.is_successful:
        # Discovery failure includes format/validation errors — store as test result
        logger.error("REJECTED: discovery fetch failed: %s", disco.error)
        if test_id:
            error_session = AuthSession(issuer=issuer, state="", nonce="")
            error_session.result = {
                "test_id": test_id,
                "status": "error",
                "error": _discovery_failure(disco),
            }
            test_results[test_id] = error_session
        return JSONResponse(
            status_code=502,
            content={"error": "discovery_failed", "detail": disco.error},
        )

    # OIDC Discovery 1.0 §4.3: issuer in document MUST equal the configured issuer
    if not disco.issuer:
        error_msg = "Discovery document missing required 'issuer' field"
        logger.error("REJECTED: %s", error_msg)
        if test_id:
            error_session = AuthSession(issuer=issuer, state="", nonce="")
            error_session.result = {
                "test_id": test_id,
                "status": "error",
                "error": f"missing_issuer: {error_msg}",
            }
            test_results[test_id] = error_session
        return JSONResponse(
            status_code=502,
            content={"error": "missing_issuer", "detail": error_msg},
        )
    if disco.issuer != issuer:
        error_msg = (
            f"Issuer mismatch: discovery document issuer '{disco.issuer}' "
            f"does not match expected '{issuer}'"
        )
        logger.error("REJECTED: %s", error_msg)
        if test_id:
            error_session = AuthSession(issuer=issuer, state="", nonce="")
            error_session.result = {
                "test_id": test_id,
                "status": "error",
                "error": f"issuer_mismatch: {error_msg}",
            }
            test_results[test_id] = error_session
        return JSONResponse(
            status_code=502,
            content={"error": "issuer_mismatch", "detail": error_msg},
        )

    if fapi_client is not None:
        return _authorize_fapi2(
            client=fapi_client,
            disco=disco,
            issuer=issuer,
            client_id=client_id,
            scope=_FAPI2_SCOPE,
            test_id=test_id,
            test_name=test_name,
            test_profile=profile,
            skip_userinfo=skip_userinfo.lower() == "true",
            jarm=jarm.lower() == "true",
            signed_request=signed_request.lower() == "true",
            authorization_details_type=authorization_details_type,
            http_client=http_client,
        )

    # Generate per-flow state and nonce
    state = secrets.token_urlsafe(32)
    nonce = secrets.token_urlsafe(32)

    redirect_uri = f"{RP_BASE_URL}/callback"

    # Optional PKCE
    code_verifier: str | None = None
    code_challenge: str | None = None
    code_challenge_method: str | None = None
    if use_pkce.lower() == "true":
        code_verifier, code_challenge = generate_pkce_pair()
        code_challenge_method = "S256"

    # Build the authorization URL
    if disco.authorization_endpoint is None:
        return JSONResponse(
            status_code=502,
            content={
                "error": "missing_endpoint",
                "detail": "Discovery document missing authorization_endpoint",
            },
        )
    if use_request_uri.lower() == "true":
        # JAR (RFC 9101): sign the authorization params into a request object,
        # host it, and reference it by request_uri the OP fetches and verifies
        # against the RP's registered jwks. The library's create_request_object
        # produces the signed JWT; we build the request_uri form of the auth URL
        # ourselves (build_jar_authorization_url uses the inline ``request``
        # param, but the Dynamic plan requires request_uri).
        request_object = create_request_object(
            private_key=_rp_private_key_pem,
            algorithm="RS256",
            client_id=client_id,
            audience=disco.issuer,
            redirect_uri=redirect_uri,
            scope=scope,
            response_type="code",
            state=state,
            nonce=nonce,
            code_challenge=code_challenge,
            code_challenge_method=code_challenge_method,
            kid=_rp_kid,
        )
        obj_id = secrets.token_urlsafe(16)
        request_objects[obj_id] = request_object
        request_uri = f"{RP_INTERNAL_BASE_URL}/request-object/{obj_id}"
        auth_params = {
            "client_id": client_id,
            "request_uri": request_uri,
            "scope": scope,
            "response_type": "code",
        }
        separator = "&" if "?" in disco.authorization_endpoint else "?"
        auth_url = f"{disco.authorization_endpoint}{separator}{urlencode(auth_params)}"
    else:
        auth_url = build_authorization_url(
            authorization_endpoint=disco.authorization_endpoint,
            client_id=client_id,
            redirect_uri=redirect_uri,
            scope=scope,
            response_type="code",
            state=state,
            nonce=nonce,
            code_challenge=code_challenge,
            code_challenge_method=code_challenge_method,
            **prompt_params,
        )

    # Store session
    session = AuthSession(
        issuer=issuer,
        state=state,
        nonce=nonce,
        code_verifier=code_verifier,
        client_id=client_id,
        client_secret=client_secret,
        redirect_uri=redirect_uri,
        skip_userinfo=skip_userinfo.lower() == "true",
        test_name=test_name,
        profile=profile,
        refresh=refresh.lower() == "true",
        max_age=max_age,
        client_secret_key=client_secret_key,
        userinfo_token_placement=token_placement,
        client_auth_method=auth_method,
    )
    sessions[state] = session
    if test_id:
        session.result["test_id"] = test_id

    # Record the flow context so the Back-Channel Logout receiver can validate a
    # Logout Token the OP later posts to /backchannel-logout (no flow params ride
    # along on that request).
    global _last_flow_context, _last_jarm_session
    _last_flow_context = {
        "issuer": issuer,
        "client_id": client_id,
        "test_id": test_id,
    }
    _last_jarm_session = None

    logger.info(
        "ACCEPTED: discovery issuer '%s' matches expected; redirecting to OP", issuer
    )
    logger.info("Redirecting to OP: %s", auth_url)
    return RedirectResponse(url=auth_url, status_code=302)


# The client authentication methods the plain code flow implements.
_PLAIN_FLOW_CLIENT_AUTH_METHODS = frozenset(
    {
        ClientAuthMethod.CLIENT_SECRET_BASIC,
        ClientAuthMethod.CLIENT_SECRET_POST,
        ClientAuthMethod.PRIVATE_KEY_JWT,
        ClientAuthMethod.TLS_CLIENT_AUTH,
        ClientAuthMethod.SELF_SIGNED_TLS_CLIENT_AUTH,
    }
)


def _client_auth_method_error(
    method: ClientAuthMethod, *, fapi_flow: bool, refresh: bool
) -> str | None:
    """Why the flow cannot authenticate with ``method``, or ``None``.

    A FAPI 2.0 flow takes its method from its own flags, and the refresh request
    authenticates with the client secret only, so either would drop the method.
    """
    if method not in _PLAIN_FLOW_CLIENT_AUTH_METHODS:
        return f"the harness does not implement {method.value}"
    if fapi_flow:
        return "client_auth_method is not used with fapi2, jarm or signed_request"
    if refresh and not method.uses_client_secret:
        return f"refresh=true supports client_secret only, not {method.value}"
    return None


def _prompt_param_error(
    prompt: str | None, max_age: int | None, *, plain_code_flow: bool
) -> tuple[str, str] | None:
    """Why ``prompt`` / ``max_age`` cannot be sent, or ``None`` when they can.

    ``prompt`` is a space-delimited list of OIDC Core §3.1.2.1 values, in which
    ``none`` stands alone, and ``max_age`` a non-negative number of seconds.
    Only the plain code-flow request carries them, so asking for either on a
    request-object or FAPI 2.0 flow is refused rather than dropped.
    """
    if prompt is None and max_age is None:
        return None
    if not plain_code_flow:
        return (
            "prompt_unsupported",
            "prompt and max_age are sent on the plain code-flow request only, "
            "not with use_request_uri, fapi2, jarm or signed_request",
        )
    if prompt is not None:
        values = prompt.split(" ")
        known = {mode.value for mode in PromptModes}
        if not all(value in known for value in values):
            return ("invalid_prompt", f"unknown prompt value in {prompt!r}")
        if PromptModes.NONE.value in values and len(values) > 1:
            return (
                "invalid_prompt",
                f"prompt 'none' must not be combined with other values: {prompt!r}",
            )
    if max_age is not None and max_age < 0:
        return ("invalid_max_age", f"max_age must be non-negative, got {max_age}")
    return None


def _fapi2_rejected(
    issuer: str, test_id: str, error: str, detail: str | None
) -> JSONResponse:
    """Record and return a FAPI 2.0 authorization request the RP refused."""
    if test_id:
        error_session = AuthSession(issuer=issuer, state="", nonce="")
        error_session.result = {
            "test_id": test_id,
            "status": "error",
            "error": f"{error}: {detail}",
        }
        test_results[test_id] = error_session
    return JSONResponse(status_code=400, content={"error": error, "detail": detail})


def _authorize_fapi2(
    client: FapiClient,
    disco: DiscoveryDocumentResponse,
    issuer: str,
    client_id: str,
    scope: str,
    test_id: str,
    test_name: str,
    test_profile: str,
    skip_userinfo: bool,
    http_client: HTTPClient,
    jarm: bool = False,
    signed_request: bool = False,
    authorization_details_type: str | None = None,
) -> RedirectResponse | JSONResponse:
    """Drive the FAPI 2.0 authorization request via PAR.

    Pushes the authorization parameters to the PAR endpoint with PKCE ``S256``
    then redirects to the authorization endpoint with only ``client_id`` +
    ``request_uri`` (RFC 9126 §4). ``client`` says how the client authenticates
    (``private_key_jwt``, RFC 7523, or its certificate, RFC 8705 §2.2) and what
    its tokens are bound to (a per-flow DPoP key, RFC 9449, or its certificate,
    RFC 8705 §3). The library's profile holds both choices, and the session holds
    the profile, so /callback completes the flow the same way, with RFC 9207
    ``iss`` checks throughout. With ``signed_request`` the pushed parameters
    travel in a signed request object (FAPI 2.0 Message Signing §5.3.2), signed
    with the ``/fapi2-jwks`` key; an mTLS client registers that key beside its
    ``/fapi2-mtls-jwks`` certificate key. ``jarm`` asks for a signed
    authorization response, with or without a signed request.
    ``authorization_details_type`` adds one RFC 9396 object of that type.
    """
    redirect_uri = f"{RP_BASE_URL}/callback"
    try:
        # The library's profile: validates the OP's FAPI 2.0 metadata, checks the
        # assertion aud is the discovery issuer and resolves mtls_endpoint_aliases.
        # The harness redirects to http://localhost, a loopback URI (RFC 8252 §7.3).
        profile = FAPI2ClientProfile(
            discovery=disco,
            client_id=client_id,
            redirect_uri=redirect_uri,
            client_auth=(
                _fapi2_mtls_auth()
                if client.client_auth is FapiClientAuth.MTLS
                # A successful discovery response always has issuer (§3 REQUIRED).
                else _fapi2_private_key_jwt(disco.issuer or "")
            ),
            sender_constraint=(
                MtlsSenderConstraint(
                    certificate_path=_FAPI2_MTLS_CERT_PATH,
                    private_key_path=_FAPI2_MTLS_KEY_PATH,
                )
                if client.sender_constraint is FapiSenderConstraint.MTLS
                else DPoPSenderConstraint()
            ),
            native_app=True,
            jarm=jarm,
            scope=scope,
            request_object_key=(
                _fapi2_request_object_key() if signed_request else None
            ),
        )
    except FAPIProfileError as exc:
        return _fapi2_rejected(issuer, test_id, "fapi_profile", str(exc))

    state = secrets.token_urlsafe(32)
    nonce = secrets.token_urlsafe(32)
    code_verifier, code_challenge = generate_pkce_pair()
    # A certificate-bound client sends no DPoP proof.
    dpop_key = (
        generate_dpop_key("ES256") if profile.binding_certificate is None else None
    )

    par_response = push_authorization_request(
        profile.pushed_authorization_request(
            state=state,
            nonce=nonce,
            code_challenge=code_challenge,
            dpop_key=dpop_key,
            authorization_details=(
                [
                    {
                        "type": authorization_details_type,
                        "actions": ["initiate"],
                        "instructedAmount": {"currency": "EUR", "amount": "123.50"},
                    }
                ]
                if authorization_details_type is not None
                else None
            ),
        ),
        # The certificate goes to PAR only when it authenticates the client; the
        # library then builds the client itself (see _client_for_session).
        http_client=None if profile.mtls is not None else http_client,
    )
    if not par_response.is_successful or not par_response.request_uri:
        logger.error("REJECTED: PAR request failed: %s", par_response.error)
        return _fapi2_rejected(issuer, test_id, "par_failed", par_response.error)

    # RFC 9126 §4: the authorization request carries ONLY client_id + request_uri;
    # every other parameter was pushed and MUST NOT be repeated on the front channel.
    auth_url = profile.authorization_url(par_response.request_uri)

    # The profile carries the OP's discovery issuer, so the token request's
    # private_key_jwt ``aud`` is the issuer too (ValidateClientAssertionAudClaimIs
    # IssuerAsString).
    session = AuthSession(
        issuer=profile.issuer,
        state=state,
        nonce=nonce,
        code_verifier=code_verifier,
        client_id=client_id,
        redirect_uri=redirect_uri,
        skip_userinfo=skip_userinfo,
        test_name=test_name,
        profile=test_profile,
        fapi2=True,
        fapi_profile=profile,
        dpop_key=dpop_key,
        jarm=jarm,
    )
    sessions[state] = session
    if test_id:
        session.result["test_id"] = test_id

    global _last_flow_context, _last_jarm_session
    _last_flow_context = {
        "issuer": issuer,
        "client_id": client_id,
        "test_id": test_id,
    }
    _last_jarm_session = session if session.jarm else None

    logger.info(
        "ACCEPTED: FAPI2 PAR pushed (client auth %s, sender constraint %s, PKCE "
        "S256); redirecting to OP with request_uri",
        client.client_auth,
        client.sender_constraint,
    )
    return RedirectResponse(url=auth_url, status_code=302)


def _fetch_and_validate_discovery(
    issuer: str, http_client: HTTPClient, session: AuthSession
) -> HTMLResponse | DiscoveryDocumentResponse:
    """Fetch discovery document and validate issuer for a callback flow.

    Returns an HTMLResponse on error, or the discovery document on success.
    """
    try:
        # Rejects a non-issuer (e.g. a discovery URL) before any request.
        discovery_document_url(issuer)
    except ConfigurationException as exc:
        error_msg = f"invalid_issuer: {exc}"
        logger.error("REJECTED: invalid issuer URL in callback: %s", exc)
        session.result["status"] = "error"
        session.result["error"] = error_msg
        _store_test_result(session)
        return HTMLResponse(
            content="<h1>Invalid Issuer</h1><p>Discovery URL is invalid</p>",
            status_code=400,
        )
    policy = _discovery_policy(mtls=session.certificate_at_token_endpoint)
    disco = get_discovery_document(
        DiscoveryDocumentRequest(issuer=issuer, policy=policy),
        http_client=http_client,
    )

    if not disco.is_successful:
        logger.error("REJECTED: discovery fetch failed in callback: %s", disco.error)
        session.result["status"] = "error"
        session.result["error"] = _discovery_failure(disco)
        _store_test_result(session)
        return HTMLResponse(
            content=f"<h1>Discovery Failed</h1><p>{html.escape(str(disco.error))}</p>",
            status_code=502,
        )

    # OIDC Discovery 1.0 §4.3: issuer in document MUST equal the configured issuer
    if not disco.issuer:
        error_msg = "Discovery document missing required 'issuer' field"
        logger.error("REJECTED: %s", error_msg)
        session.result["status"] = "error"
        session.result["error"] = f"missing_issuer: {error_msg}"
        _store_test_result(session)
        return HTMLResponse(
            content=f"<h1>Missing Issuer</h1><p>{html.escape(error_msg)}</p>",
            status_code=502,
        )
    if disco.issuer != issuer:
        error_msg = (
            f"Issuer mismatch: discovery document issuer '{disco.issuer}' "
            f"does not match expected '{issuer}'"
        )
        logger.error("REJECTED: %s", error_msg)
        session.result["status"] = "error"
        session.result["error"] = f"issuer_mismatch: {error_msg}"
        _store_test_result(session)
        return HTMLResponse(
            content=f"<h1>Issuer Mismatch</h1><p>{html.escape(error_msg)}</p>",
            status_code=502,
        )

    return disco


def _validate_fapi2_callback_issuer(
    cb_response: AuthorizeCallbackResponse,
    session: AuthSession,
) -> HTMLResponse | None:
    """RFC 9207 ``iss`` validation for a FAPI 2.0 callback (mix-up defense).

    The FAPI 2.0 profile requires the ``iss`` authorization-response parameter.
    Returns an error ``HTMLResponse`` on failure, or ``None`` when the flow may
    proceed (including for non-FAPI2 sessions, which skip the check).
    """
    if session.fapi_profile is None:
        return None
    iss_result = session.fapi_profile.validate_callback_issuer(cb_response)
    if iss_result.is_valid:
        return None
    session.result["status"] = "error"
    session.result["error"] = f"iss_validation: {iss_result.result.value}"
    logger.error(
        "REJECTED: RFC 9207 iss validation failed: %s", iss_result.result.value
    )
    _store_test_result(session)
    return HTMLResponse(
        content=(
            "<h1>Issuer (RFC 9207) Validation Failed</h1>"
            f"<p>{html.escape(iss_result.result.value)}</p>"
        ),
        status_code=400,
    )


def _client_for_session(
    session: AuthSession, http_client: HTTPClient
) -> HTTPClient | None:
    """The HTTP client to pass a token endpoint request.

    Sessions that present the client certificate there pass ``None``: the
    library builds a short-lived cert client from the given client's ``Config``,
    not from its wrapped verify-disabled ``httpx.Client``, so passing the shared
    client would not carry ``verify=False`` over. Every other session reuses the
    shared client.
    """
    return None if session.certificate_at_token_endpoint else http_client


def _build_auth_code_token_request(
    session: AuthSession, disco: DiscoveryDocumentResponse, code: str
) -> AuthorizationCodeTokenRequest:
    """Build the auth-code token exchange request for a session.

    FAPI 2.0 sessions build it from their profile, which knows the client
    authentication, the sender constraint and the endpoint. A plain session with
    an mTLS method presents the client certificate at the token endpoint in the
    OP's ``mtls_endpoint_aliases`` (RFC 8705 §5) and sends no secret; one with
    ``private_key_jwt`` signs an assertion (RFC 7523); the rest use the
    (optional) client secret.
    """
    if session.fapi_profile is not None:
        return session.fapi_profile.authorization_code_token_request(
            code=code,
            code_verifier=session.code_verifier,
            dpop_key=session.dpop_key,
        )
    method = session.client_auth_method
    if method is not None and method.is_mtls:
        return AuthorizationCodeTokenRequest(
            address=resolve_mtls_endpoint(disco, "token_endpoint"),
            client_id=session.client_id,
            code=code,
            redirect_uri=session.redirect_uri,
            code_verifier=session.code_verifier,
            mtls=_fapi2_mtls_auth(method),
            client_auth_method=method,
        )
    if method is ClientAuthMethod.PRIVATE_KEY_JWT:
        return AuthorizationCodeTokenRequest(
            address=disco.token_endpoint,
            client_id=session.client_id,
            code=code,
            redirect_uri=session.redirect_uri,
            code_verifier=session.code_verifier,
            # A successful discovery response always has issuer (§3 REQUIRED).
            private_key_jwt=_fapi2_private_key_jwt(disco.issuer or ""),
            client_auth_method=method,
        )
    return AuthorizationCodeTokenRequest(
        address=disco.token_endpoint,
        client_id=session.client_id,
        code=code,
        redirect_uri=session.redirect_uri,
        code_verifier=session.code_verifier,
        client_secret=session.client_secret if session.client_secret else None,
        client_auth_method=method,
    )


def _fetch_userinfo(
    session: AuthSession,
    disco: DiscoveryDocumentResponse,
    access_token: str | None,
    expected_sub: str,
    http_client: HTTPClient,
) -> dict | HTMLResponse:
    """Fetch + validate UserInfo, returning claims or an error ``HTMLResponse``.

    Skipped (returns ``{}``) when there is no access token, no userinfo endpoint,
    or the flow opted out. FAPI 2.0 sessions present the access token with what it
    is bound to: a DPoP proof (RFC 9449) or the certificate (RFC 8705 §3), whatever
    authenticated the client; a ``sub`` mismatch is fatal (OIDC Core §5.3.4).
    A signed (``application/jwt``) response is verified against the OP's JWKS
    with ``iss`` and ``aud`` checked (§5.3.2) before its ``sub`` is compared.
    The JWKS is fetched before UserInfo: the OIDF module finishes once it has
    served UserInfo and rejects any later request.
    """
    if not (access_token and disco.userinfo_endpoint and not session.skip_userinfo):
        return {}
    # A certificate-bound token goes to the mtls userinfo endpoint; a DPoP-bound
    # one goes with a proof to the standard endpoint.
    certificate = session.binding_certificate
    userinfo_endpoint = (
        resolve_mtls_endpoint(disco, "userinfo_endpoint")
        if certificate is not None
        else disco.userinfo_endpoint
    )
    jwks_response = get_jwks(
        JwksRequest(
            address=disco.jwks_uri, policy=DiscoveryPolicy(require_https=False)
        ),
        http_client=http_client,
    )
    try:
        userinfo_response = get_userinfo(
            UserInfoRequest(
                address=userinfo_endpoint,
                token=access_token,
                expected_sub=expected_sub,
                dpop_key=session.dpop_key,
                mtls=certificate,
                token_placement=session.userinfo_token_placement,
            ),
            # Only a certificate-bound token needs the certificate here.
            http_client=None if certificate is not None else http_client,
        )
    except PyIdentityModelException as exc:
        logger.warning("UserInfo exception: %s", exc)
        session.result["userinfo_error"] = str(exc)
        return {}

    error_msg: str | None
    signed = userinfo_response.unverified_jwt
    if (
        userinfo_response.error_kind is UserInfoErrorKind.UNVERIFIABLE_SUB
        and signed is not None
    ):
        try:
            if not jwks_response.is_successful:
                raise TokenValidationException(
                    f"OP JWKS unavailable: {jwks_response.error}"
                )
            kid, jwt_alg = extract_jwt_header_fields(signed)
            key, alg = find_key_by_kid(kid, jwks_response.keys or [], jwt_alg=jwt_alg)
            # Not validate_token: that is the access-token check, which
            # requires exp/iat (RFC 9068 §2.2). A signed UserInfo response
            # MUST carry iss and aud (OIDC Core §5.3.2) but need not carry exp.
            return decode_and_validate_jwt(
                signed,
                key,
                [alg],
                audience=session.client_id,
                issuer=disco.issuer,
                options={"require": ["iss", "aud", "sub"]},
                subject=expected_sub,
            )
        except (MalformedTokenException, PyJWTError) as exc:
            logger.error("Malformed signed UserInfo: %s", exc)
            error_msg = "malformed signed UserInfo"
        except PyIdentityModelException as exc:
            error_msg = exc.message
    elif userinfo_response.is_successful:
        return userinfo_response.claims or {}
    else:
        error_msg = userinfo_response.error

    # OIDC Core 1.0 §5.3.2/§5.3.4: an unverifiable signed response or a sub
    # mismatch is fatal.
    logger.error("REJECTED: UserInfo validation failed: %s", error_msg)
    session.result["status"] = "error"
    session.result["error"] = f"userinfo_validation: {error_msg}"
    _store_test_result(session)
    return HTMLResponse(
        content=(
            f"<h1>UserInfo Validation Failed</h1><p>{html.escape(str(error_msg))}</p>"
        ),
        status_code=400,
    )


def _id_token_validation_config(
    session: AuthSession, disco: DiscoveryDocumentResponse
) -> TokenValidationConfig:
    """ID token validation settings for a session.

    FAPI 2.0 sessions take the profile's: PS256/ES256/EdDSA only and ``exp`` /
    ``aud`` required, so the library fails closed on the OIDF negative modules
    (invalid-alternate-alg, invalid-missing-exp) instead of accepting the token
    and calling userinfo. Basic/Config/Form-Post profiles keep the looser
    OIDC-Core defaults.
    """
    if session.fapi_profile is not None:
        config = session.fapi_profile.id_token_validation_config()
        if session.certificate_at_token_endpoint:
            # The discovery the library runs for the ID Token must admit the
            # suite's mTLS origin too (see _discovery_policy).
            config = replace(
                config,
                discovery_policy=DiscoveryPolicy(
                    additional_endpoint_base_addresses=[SUITE_MTLS_BASE_URL]
                ),
            )
        return config
    return TokenValidationConfig(
        perform_disco=True,
        audience=session.client_id,
        issuer=disco.issuer,
        options={"verify_exp": True, "require": ["sub", "iat"]},
        discovery_policy=_discovery_policy(mtls=session.certificate_at_token_endpoint),
    )


def _fetch_fapi2_resource(
    session: AuthSession,
    disco: DiscoveryDocumentResponse,
    access_token: str | None,
    id_token_sub: str,
    http_client: HTTPClient,
) -> None:
    """Make the FAPI 2.0 sender-constrained resource ("accounts") request.

    For the ``plain_fapi`` profile the OIDF client test treats a dedicated
    resource endpoint — not userinfo — as the resource server, and the
    happy-path module only reaches FINISHED once the RP calls it (see
    ``_FAPI2_RESOURCE_PATH``). We reuse ``get_userinfo`` (its ``sub`` check
    against *id_token_sub* is irrelevant here, as only the request matters)
    purely as a sender-constrained GET presenting the
    cnf-bound access token: DPoP sessions attach a resource proof (``ath``) with
    the RFC 9449 §8 nonce retry; a certificate-bound token goes with the
    certificate to the mtls resource host (derived from the mtls token endpoint).
    Best-effort — the suite fires ``resourceEndpointCallComplete`` when the request arrives.
    """
    if not (session.fapi2 and access_token):
        return
    certificate = session.binding_certificate
    if certificate is not None:
        # The mtls resource endpoint shares the mtls token endpoint's base host
        # (port 8444) so nginx requests + forwards the client certificate.
        mtls_token = resolve_mtls_endpoint(disco, "token_endpoint") or ""
        base = mtls_token.rsplit("/token", 1)[0]
        request = UserInfoRequest(
            address=f"{base.rstrip('/')}/{_FAPI2_RESOURCE_PATH}",
            token=access_token,
            expected_sub=id_token_sub,
            mtls=certificate,
        )
    elif session.dpop_key:
        request = UserInfoRequest(
            address=session.issuer.rstrip("/") + "/" + _FAPI2_RESOURCE_PATH,
            token=access_token,
            expected_sub=id_token_sub,
            dpop_key=session.dpop_key,
        )
    else:
        return
    try:
        resource_response = get_userinfo(
            request, http_client=None if certificate is not None else http_client
        )
    except PyIdentityModelException as exc:
        logger.info("FAPI2 accounts request completed with exception: %s", exc)
        return
    logger.info(
        "FAPI2 resource (accounts) request done: success=%s",
        resource_response.is_successful,
    )


def _jarm_jwks(session: AuthSession, http_client: HTTPClient) -> JwksResponse | None:
    """The OP's keys for a JARM response, or ``None`` to let the library fetch them.

    The library's own discovery accepts endpoints on the issuer's origin only. A
    client that presents its certificate also accepts the suite's mTLS origin
    (:func:`_discovery_policy`), so it discovers the keys itself.
    """
    if not session.certificate_at_token_endpoint:
        return None
    disco = get_discovery_document(
        DiscoveryDocumentRequest(
            issuer=session.issuer, policy=_discovery_policy(mtls=True)
        ),
        http_client=http_client,
    )
    return get_jwks(
        JwksRequest(
            address=disco.jwks_uri, policy=DiscoveryPolicy(require_https=False)
        ),
        http_client=http_client,
    )


def _parse_callback(
    request_url: str, http_client: HTTPClient
) -> AuthorizeCallbackResponse | HTMLResponse:
    """Parse a callback URL in the response mode the flow asked for.

    A JARM (JWT-Secured Authorization Response Mode) response carries the
    parameters inside a signed ``response`` JWT rather than plain query params;
    decode + verify it via the library's ``process_jarm_response``, which refuses
    a callback without one. The flow comes from ``_last_jarm_session`` because
    the ``state`` (the session key) is inside the JWT. A flow that asked for a
    plain response does not read a JWT. Returns the parsed callback, or an error
    ``HTMLResponse`` when parsing or JARM validation fails.
    """
    session = _last_jarm_session
    try:
        if session is not None and session.fapi_profile is not None:
            return process_jarm_response(
                request_url,
                client_id=session.client_id,
                issuer=session.issuer,
                jwks=_jarm_jwks(session, http_client),
                algorithms=session.fapi_profile.signing_algorithms,
                require_https=False,
                http_client=http_client,
            )
        return parse_authorize_callback_response(request_url)
    except (JarmValidationException, TokenValidationException) as exc:
        # A JARM response failing signature / iss / aud / exp / alg validation
        # MUST be rejected (the negative message-signing modules). There is no
        # verified state yet, so respond 400 without completing the flow.
        logger.error("REJECTED: JARM response validation failed: %s", exc.message)
        _record_last_flow_rejection(f"jarm_validation: {exc.message}")
        return HTMLResponse(
            content=(
                f"<h1>JARM Validation Failed</h1><p>{html.escape(str(exc.message))}</p>"
            ),
            status_code=400,
        )
    except PyIdentityModelException as exc:
        logger.error("REJECTED: callback parse error: %s", exc)
        _record_last_flow_rejection(f"callback_parse: {exc}")
        return HTMLResponse(
            content="<h1>Callback Error</h1><p>Failed to parse callback</p>",
            status_code=400,
        )


def _handle_callback(request_url: str) -> HTMLResponse | JSONResponse:
    """Common callback handler for GET and POST response modes."""
    http_client = _get_http_client()

    cb_response = _parse_callback(str(request_url), http_client)
    if isinstance(cb_response, HTMLResponse):
        return cb_response

    # Look up session by state
    state_value = cb_response.state
    if state_value is None or state_value not in sessions:
        logger.error("REJECTED: unknown or missing state: %s", state_value)
        _record_last_flow_rejection(f"state_validation: unknown state {state_value!r}")
        return HTMLResponse(
            content="<h1>Error</h1><p>Unknown or missing state parameter</p>",
            status_code=400,
        )

    session = sessions.pop(state_value)
    # Route this flow's logs to the test that started it (recovered via state).
    _set_active_test(session.profile, session.test_name)

    # Validate state. An OP error response (RFC 6749 §4.1.2.1) is reported by
    # the library as ERROR_RESPONSE before any state comparison; the flow was
    # already matched by its state above, so it falls through to the OP-error
    # branch and is recorded under the OP's error code.
    state_result = validate_authorize_callback_state(cb_response, session.state)
    if (
        not state_result.is_valid
        and state_result.result is not AuthorizeCallbackValidationResult.ERROR_RESPONSE
    ):
        session.result["status"] = "error"
        session.result["error"] = f"state_validation: {state_result.result.value}"
        logger.error("REJECTED: state validation failed: %s", state_result.result.value)
        _store_test_result(session)
        return HTMLResponse(
            content=(
                "<h1>State Validation Failed</h1>"
                f"<p>{html.escape(state_result.result.value)}</p>"
            ),
            status_code=400,
        )

    # Check for error response from OP
    if not cb_response.is_successful:
        session.result["status"] = "error"
        session.result["error"] = cb_response.error
        session.result["error_description"] = cb_response.error_description
        logger.error(
            "REJECTED: OP returned error response: %s (%s)",
            cb_response.error,
            cb_response.error_description,
        )
        _store_test_result(session)
        return HTMLResponse(
            content=(
                "<h1>OP Error</h1>"
                f"<p>{html.escape(str(cb_response.error))}: "
                f"{html.escape(str(cb_response.error_description))}</p>"
            ),
            status_code=400,
        )

    # Fetch discovery document (not cached in harness, each test may use different OP)
    disco_result = _fetch_and_validate_discovery(session.issuer, http_client, session)
    if isinstance(disco_result, HTMLResponse):
        return disco_result
    disco = disco_result

    # FAPI 2.0: validate the RFC 9207 ``iss`` authorization-response parameter.
    fapi2_iss_error = _validate_fapi2_callback_issuer(cb_response, session)
    if fapi2_iss_error is not None:
        return fapi2_iss_error

    # Exchange authorization code for tokens
    if disco.token_endpoint is None:
        session.result["status"] = "error"
        session.result["error"] = "missing_token_endpoint"
        _store_test_result(session)
        return HTMLResponse(
            content="<h1>Discovery Error</h1><p>Discovery document missing token_endpoint</p>",
            status_code=502,
        )
    if cb_response.code is None:
        session.result["status"] = "error"
        session.result["error"] = "missing_code"
        _store_test_result(session)
        return HTMLResponse(
            content="<h1>Callback Error</h1><p>Authorization callback missing code parameter</p>",
            status_code=400,
        )
    token_response = request_authorization_code_token(
        _build_auth_code_token_request(session, disco, cb_response.code),
        http_client=_client_for_session(session, http_client),
    )

    if not token_response.is_successful:
        session.result["status"] = "error"
        session.result["error"] = f"token_exchange: {token_response.error}"
        logger.error("REJECTED: token exchange failed: %s", token_response.error)
        _store_test_result(session)
        return HTMLResponse(
            content=(
                "<h1>Token Exchange Failed</h1>"
                f"<p>{html.escape(str(token_response.error))}</p>"
            ),
            status_code=400,
        )

    if token_response.token is None:
        session.result["status"] = "error"
        session.result["error"] = "missing_token_data"
        _store_test_result(session)
        return HTMLResponse(
            content="<h1>Token Error</h1><p>Token response missing token data</p>",
            status_code=502,
        )
    token_data = token_response.token
    id_token_jwt = token_data.get("id_token")
    access_token = token_data.get("access_token")

    # Validate the ID token.
    #
    # CRITICAL: do NOT pass http_client= to validate_token here.
    #
    # When http_client is provided, sync/token_validation._discover_and_resolve_key
    # takes the non-cached branch (calling get_jwks directly) and the library's
    # JWKS cache — and therefore its cache-miss-triggered retry path — is
    # structurally bypassed. That makes the retry-on-signature-failure logic
    # from PR #310 unreachable from the harness, and the rp-key-rotation-*
    # conformance tests pass for the wrong reason (fresh JWKS on every call,
    # never triggering the sig-fail → refresh → retry sequence the tests exist
    # to exercise). See #327 for the full analysis.
    #
    # Letting validate_token use its default (thread-local) HTTPClient routes
    # through _get_cached_jwks → first validation uses cached keys → sig failure
    # triggers _retry_with_refreshed_jwks → retry succeeds with rotated keys.
    # That is the behavior the rp-key-rotation conformance tests are designed
    # to verify, and it only works if we let the library own the HTTP client.
    claims: dict = {}
    if id_token_jwt:
        try:
            # validate_id_token adds the ID-Token profile on top of the base
            # checks, including the rejection of audiences other than this
            # client (OIDC Core §3.1.3.7 step 3) that the FAPI 2.0
            # invalid-secondary-aud module exercises.
            claims = validate_id_token(
                id_token_jwt,
                token_validation_config=_id_token_validation_config(session, disco),
                issuer=session.issuer,
                nonce=session.nonce or None,
                max_age=session.max_age,
                client_secret_key=session.client_secret_key,
            )
        except PyIdentityModelException as exc:
            return _reject_id_token(session, exc, "id_token")

        logger.info(
            "ACCEPTED: id_token validated by py-identity-model "
            "(signature, issuer, audience, expiry, nonce, ID-Token profile)"
        )

    # Refresh Token RP plan: refresh, and validate the refreshed ID Token
    # against the original before UserInfo runs with the new access token.
    if session.refresh:
        refreshed = _refresh_tokens(session, disco, token_data, claims, http_client)
        if isinstance(refreshed, HTMLResponse):
            return refreshed
        access_token, claims = refreshed

    # Fetch UserInfo (if endpoint is available and we have an access token)
    id_token_sub = claims.get("sub") or ""
    userinfo_result = _fetch_userinfo(
        session, disco, access_token, id_token_sub, http_client
    )
    if isinstance(userinfo_result, HTMLResponse):
        return userinfo_result
    userinfo_claims = userinfo_result

    # FAPI 2.0 (plain_fapi): drive the dedicated resource endpoint so the OIDF
    # happy-path module transitions to FINISHED (userinfo alone leaves it
    # WAITING for this profile).
    _fetch_fapi2_resource(session, disco, access_token, id_token_sub, http_client)

    # Record the id_token + end-session endpoint so a later /logout can build the
    # RP-Initiated Logout URL. /logout carries no flow parameters of its own, so
    # (like the back-channel receiver) it recovers them from the last flow driven.
    session.id_token = id_token_jwt or ""
    session.end_session_endpoint = disco.end_session_endpoint or ""
    global _last_logout_context
    _last_logout_context = {
        "end_session_endpoint": session.end_session_endpoint,
        "id_token": session.id_token,
        "client_id": session.client_id,
    }

    # Store successful result
    session.result["status"] = "success"
    session.result["id_token_claims"] = claims
    session.result["userinfo_claims"] = userinfo_claims
    session.result["access_token"] = access_token
    _store_test_result(session)

    logger.info(
        "ACCEPTED: authentication successful for issuer=%s, sub=%s",
        session.issuer,
        claims.get("sub"),
    )

    # Build response body with ID token and UserInfo claims so the conformance
    # suite can verify the RP fetched and displayed them. All interpolated
    # values originate from the IdP (claims, error messages) and must be
    # HTML-escaped before rendering — see #381.
    claim_lines = [
        f"<p>Subject: {html.escape(str(claims.get('sub', 'N/A')))}</p>",
        f"<p>Issuer: {html.escape(str(claims.get('iss', 'N/A')))}</p>",
    ]
    if userinfo_claims:
        claim_lines.append("<h2>UserInfo Claims</h2>")
        for key, value in userinfo_claims.items():
            claim_lines.append(
                f"<p>{html.escape(str(key))}: {html.escape(str(value))}</p>"
            )

    return HTMLResponse(
        content="<h1>Authentication Successful</h1>" + "\n".join(claim_lines),
        status_code=200,
    )


def _reject_id_token(
    session: AuthSession, exc: PyIdentityModelException, label: str
) -> HTMLResponse:
    """Record an ID Token the library rejected, under its typed kind.

    Discovery and JWKS failures raise their own types; they are recorded like
    any other validation failure. Only TokenValidationException carries a
    typed kind; anything else (a network or configuration failure) stays
    unclassified.
    """
    kind = (
        exc.validation_kind
        if isinstance(exc, TokenValidationException)
        else TokenValidationErrorKind.UNCLASSIFIED
    )
    session.result["status"] = "error"
    session.result["error"] = f"{kind.value}: {exc.message}"
    logger.error("REJECTED: %s validation failed: %s", label, exc.message)
    _store_test_result(session)
    return HTMLResponse(
        content=(
            f"<h1>ID Token Validation Failed</h1><p>{html.escape(str(exc.message))}</p>"
        ),
        status_code=400,
    )


def _reject_refresh(session: AuthSession, error: str) -> HTMLResponse:
    """Record a refresh the RP could not complete."""
    session.result["status"] = "error"
    session.result["error"] = f"refresh: {error}"
    logger.error("REJECTED: token refresh failed: %s", error)
    _store_test_result(session)
    return HTMLResponse(
        content=f"<h1>Token Refresh Failed</h1><p>{html.escape(error)}</p>",
        status_code=400,
    )


def _refresh_tokens(
    session: AuthSession,
    disco: DiscoveryDocumentResponse,
    token_data: dict,
    original_claims: dict,
    http_client: HTTPClient,
) -> tuple[str | None, dict] | HTMLResponse:
    """Refresh the session's tokens (RFC 6749 §6) and validate the result.

    A refreshed ID Token is validated by the library like the original, with
    ``original_claims`` so it must keep the original ``iss``, ``sub``, ``aud``
    and ``auth_time`` (OIDC Core §12.2), and with ``RefreshNonce`` so a present
    ``nonce`` must equal the original. §12.2 lets a refresh response omit the
    ID Token; the original claims then stand. Returns the refreshed access
    token and the ID Token claims, or the rejection page.
    """
    refresh_token_value = token_data.get("refresh_token")
    if not refresh_token_value:
        return _reject_refresh(session, "token response carried no refresh_token")
    if not original_claims:
        return _reject_refresh(session, "no validated original ID Token to refresh")
    response = refresh_token(
        RefreshTokenRequest(
            address=disco.token_endpoint,
            client_id=session.client_id,
            refresh_token=refresh_token_value,
            client_secret=session.client_secret or None,
            client_auth_method=session.client_auth_method,
        ),
        http_client=_client_for_session(session, http_client),
    )
    if not response.is_successful or response.token is None:
        return _reject_refresh(session, str(response.error))
    refreshed = response.token
    claims = original_claims
    refreshed_id_token = refreshed.get("id_token")
    if refreshed_id_token:
        try:
            claims = validate_id_token(
                refreshed_id_token,
                token_validation_config=_id_token_validation_config(session, disco),
                issuer=session.issuer,
                nonce=RefreshNonce(session.nonce) if session.nonce else None,
                original_claims=original_claims,
                client_secret_key=session.client_secret_key,
                # No max_age: it bounds the original authentication, already
                # checked on the original ID Token, and §12.2 lets a refreshed
                # token omit auth_time.
            )
        except PyIdentityModelException as exc:
            return _reject_id_token(session, exc, "refreshed id_token")
        logger.info(
            "ACCEPTED: refreshed id_token validated by py-identity-model "
            "(ID-Token profile + OIDC Core §12.2 iss/sub/aud/iat/auth_time continuity)"
        )
    return refreshed.get("access_token"), claims


@app.get("/callback", response_model=None)
def callback_get(request: Request) -> HTMLResponse | JSONResponse:
    """Handle authorization callback (query string mode)."""
    return _handle_callback(str(request.url))


@app.post("/callback", response_model=None)
async def callback_post(request: Request) -> HTMLResponse | JSONResponse:
    """Handle authorization callback (form_post mode).

    Async to support ``await request.form()``, with the blocking
    ``_handle_callback`` offloaded to a threadpool.

    Starlette's ``FormData`` is a multi-dict — a single form key can
    carry multiple values. ``dict(form_data)`` silently drops all but
    the first value for such keys, which would corrupt any response
    that legitimately submits a repeated field. Use ``multi_items()``
    so every (key, value) pair survives the urlencode round-trip.
    """
    form_data = await request.form()
    params = urlencode(list(form_data.multi_items()))
    callback_url = f"{RP_BASE_URL}/callback?{params}"
    return await run_in_threadpool(_handle_callback, callback_url)


def _logout_token_validation_config(flow_context: dict) -> TokenValidationConfig:
    """Logout Token validation settings for the flow that logged in.

    Back-Channel Logout 1.0 §2.6 step 3 validates ``alg`` as for ID Tokens, and
    OIDC Core §3.1.3.7 step 7 says it SHOULD be RS256 or the client's registered
    ``id_token_signed_response_alg``. The harness's clients register none, so
    only RS256 is allowed; a token signed with another of the OP's keys is
    refused (the -wrong-alg module).
    """
    return TokenValidationConfig(
        perform_disco=True,
        audience=flow_context["client_id"],
        issuer=flow_context["issuer"],
        algorithms=LOGOUT_TOKEN_ALGORITHMS,
        require_https=False,
    )


def _receive_backchannel_logout(logout_token: str | None) -> JSONResponse:
    """Validate a Back-Channel Logout Token posted by the OP (sync worker).

    OpenID Connect Back-Channel Logout 1.0 §2.4/§2.5: the OP POSTs a
    ``logout_token`` to the RP's ``backchannel_logout_uri``. The RP validates it
    and responds 200 on success or 400 on failure. Validation is delegated to
    ``validate_logout_token`` so the harness exercises the library's public API.
    """
    if not logout_token:
        logger.error("REJECTED: back-channel logout request missing logout_token")
        return JSONResponse(
            status_code=400,
            content={"error": "invalid_request", "detail": "missing logout_token"},
        )

    # Snapshot the process-global flow context once. A concurrent ``/authorize``
    # can replace ``_last_flow_context`` between the None-check and the field
    # reads; binding the reference once ensures issuer/client_id/disco all come
    # from a single, self-consistent flow rather than a spliced mix.
    flow_context = _last_flow_context
    if flow_context is None:
        logger.error("REJECTED: back-channel logout received before any auth flow")
        return JSONResponse(
            status_code=400,
            content={"error": "no_flow_context", "detail": "no prior auth flow"},
        )

    try:
        claims = validate_logout_token(
            logout_token,
            _logout_token_validation_config(flow_context),
            issuer=flow_context["issuer"],
        )
    except (MalformedTokenException, PyJWTError) as exc:
        # Spec §2.5 mandates 400 (not an uncaught 500) for a ``logout_token``
        # that is not a well-formed JWT.
        logger.error("REJECTED: logout token is not a well-formed JWT: %s", exc)
        return JSONResponse(
            status_code=400,
            content={"error": "invalid_logout_token", "detail": "malformed token"},
        )
    except LogoutTokenValidationException as exc:
        logger.error("REJECTED: logout token failed logout rules: %s", exc.message)
        return JSONResponse(
            status_code=400,
            content={"error": "invalid_logout_token", "detail": exc.message},
        )
    except TokenValidationException as exc:
        logger.error("REJECTED: logout token failed JWT validation: %s", exc.message)
        return JSONResponse(
            status_code=400,
            content={"error": "invalid_logout_token", "detail": exc.message},
        )
    except PyIdentityModelException as exc:
        logger.error("REJECTED: logout token validation error: %s", exc)
        return JSONResponse(
            status_code=400,
            content={"error": "invalid_logout_token", "detail": exc.message},
        )

    logger.info(
        "ACCEPTED: back-channel logout token validated (sub=%s, sid=%s)",
        claims.get("sub"),
        claims.get("sid"),
    )
    return JSONResponse(content={"status": "ok"})


@app.post("/backchannel-logout", response_model=None)
async def backchannel_logout(request: Request) -> JSONResponse:
    """Back-Channel Logout receiver (OpenID Connect Back-Channel Logout 1.0 §2.5).

    Async to support ``await request.form()``; the blocking validation is
    offloaded to a threadpool so the library owns its (thread-local) HTTP client.
    """
    form_data = await request.form()
    logout_token = form_data.get("logout_token")
    if not isinstance(logout_token, str):
        logout_token = None
    response = await run_in_threadpool(_receive_backchannel_logout, logout_token)
    if response.status_code == HTTPStatus.BAD_REQUEST:
        rejection = json.loads(response.body)
        reason = (
            "logout_token_validation"
            if rejection["error"] == "invalid_logout_token"
            else rejection["error"]
        )
        _record_last_flow_rejection(
            f"{reason}: {rejection['detail']}", after_login=True
        )
    # Back-Channel Logout 1.0 §2.8: the RP's response SHOULD carry no-store cache
    # headers so a logout is never served from cache. Set on every response
    # (success and error) since the OP posts to this fixed URI.
    response.headers["Cache-Control"] = "no-cache, no-store"
    response.headers["Pragma"] = "no-cache"
    return response


@app.get("/logout", response_model=None)
def logout(
    test_name: str = Query("", description="Test module name for RP log capture"),
    profile: str = Query("", description="Profile/plan name for RP log capture"),
) -> RedirectResponse | JSONResponse:
    """Initiate RP-Initiated Logout (OpenID Connect RP-Initiated Logout 1.0 §2).

    Builds the OP's end-session URL with the ``id_token_hint``, ``client_id``,
    ``post_logout_redirect_uri`` and a fresh ``state`` via the
    library's ``build_end_session_url``, remembers the ``state`` for the
    round-trip check, and redirects the user agent to the OP. Returns 400 if no
    login flow has completed yet (no end-session endpoint / id_token to log out
    with).
    """
    _set_active_test(profile, test_name)
    logout_context = _last_logout_context
    if logout_context is None or not logout_context.get("end_session_endpoint"):
        logger.error("REJECTED: /logout called before a successful login flow")
        return JSONResponse(
            status_code=400,
            content={
                "error": "no_logout_context",
                "detail": "no completed login flow with an end_session_endpoint",
            },
        )

    global _expected_logout_state
    _expected_logout_state = secrets.token_urlsafe(32)

    end_session_url = build_end_session_url(
        logout_context["end_session_endpoint"],
        id_token_hint=logout_context["id_token"] or None,
        client_id=logout_context["client_id"] or None,
        post_logout_redirect_uri=f"{RP_BASE_URL}/post-logout-callback",
        state=_expected_logout_state,
    )

    # Log only the endpoint, never the full URL: it carries id_token_hint (a
    # complete ID Token with PII/subject claims) which must not land in logs.
    logger.info(
        "Redirecting to OP end-session endpoint: %s",
        logout_context["end_session_endpoint"],
    )
    return RedirectResponse(url=end_session_url, status_code=302)


@app.get("/post-logout-callback", response_model=None)
def post_logout_callback(state: str | None = Query(default=None)) -> HTMLResponse:
    """Post-logout redirect target (RP-Initiated Logout 1.0 §2 state round-trip).

    Validates the ``state`` the OP returns against the value sent to the
    end-session endpoint using the library's ``validate_post_logout_state``.
    Responds 200 on a matching round-trip and 400 on a missing/mismatched state.
    """
    try:
        validate_post_logout_state(_expected_logout_state, state)
    except LogoutStateValidationException as exc:
        logger.error("REJECTED: post-logout state validation failed: %s", exc.message)
        _record_last_flow_rejection(
            f"logout_state_validation: {exc.message}", after_login=True
        )
        return HTMLResponse(
            content=(
                "<h1>Logout State Validation Failed</h1>"
                f"<p>{html.escape(str(exc.message))}</p>"
            ),
            status_code=400,
        )

    logger.info("ACCEPTED: post-logout state validated by py-identity-model")
    return HTMLResponse(
        content="<h1>Logout Successful</h1><p>State validated.</p>",
        status_code=200,
    )


@app.get("/results/{test_id}")
def get_result(test_id: str) -> JSONResponse:
    """Retrieve the result of a completed test flow."""
    if test_id in test_results:
        session = test_results[test_id]
        return JSONResponse(content=session.result)
    return JSONResponse(status_code=404, content={"error": "not_found"})


def _discovery_policy(*, mtls: bool) -> DiscoveryPolicy:
    """Discovery policy for a flow.

    The suite serves its mTLS endpoints from a second origin
    (``SUITE_MTLS_BASE_URL``). Without ``mtls_endpoint_aliases`` it advertises
    them as the plain endpoints, so a flow whose client presents its certificate,
    to authenticate or to bind its tokens, allows that origin as an endpoint
    authority (RFC 8705 §5).
    """
    return DiscoveryPolicy(
        require_https=False,
        validate_issuer=True,
        additional_endpoint_base_addresses=[SUITE_MTLS_BASE_URL] if mtls else [],
    )


def _discovery_failure(disco: DiscoveryDocumentResponse) -> str:
    """``<reason class>: <detail>`` for a failed discovery fetch.

    An issuer mismatch gets its own class so the issuer-mismatch modules can
    require it rather than any discovery failure.
    """
    reason = (
        "issuer_mismatch"
        if disco.error_kind is DiscoveryErrorKind.ISSUER_MISMATCH
        else "discovery_failed"
    )
    return f"{reason}: {disco.error}"


HARNESS_CONFLICT = "conflict"

# Sync endpoints run in a threadpool; the read-merge-write of an unattributed
# rejection must not interleave with another.
_unattributed_lock = threading.Lock()


def merge_unattributed_rejection(
    existing: dict | None, test_id: str, error: str, *, after_login: bool
) -> dict | None:
    """The record for a rejection that carries no session key, or None to keep it.

    Such a rejection is filed under the most recent flow's test, so it must not
    be able to turn that test's verdict into a pass:

    - nothing recorded yet: record the rejection;
    - a rejection already recorded: keep it (the first rejection stands);
    - a success recorded: for a logout rejection (``after_login``), which by
      design follows the module's login, record the rejection; otherwise record
      a ``conflict``, which the runner always fails.
    """
    status = (existing or {}).get("status")
    if status is None:
        return {"test_id": test_id, "status": "error", "error": error}
    if status != "success":
        logger.warning("Ignoring unattributed rejection for %s: %s", test_id, error)
        return None
    if after_login:
        return {"test_id": test_id, "status": "error", "error": error}
    logger.error("Unattributed rejection after a recorded success: %s", error)
    return {
        "test_id": test_id,
        "status": HARNESS_CONFLICT,
        "error": f"{error} (after a recorded success)",
    }


def _record_last_flow_rejection(error: str, *, after_login: bool = False) -> None:
    """Record a rejection the RP made before it could identify the flow's session.

    A callback with an unknown state, a JARM response that fails validation, a
    Back-Channel Logout Token or a post-logout state carries no usable session
    key, so the rejection is filed under the most recent flow's test (the runner
    drives one module at a time), merged per
    :func:`merge_unattributed_rejection`. The runner reads it from ``/results``.
    """
    flow_context = _last_flow_context
    test_id = flow_context.get("test_id", "") if flow_context else ""
    if not test_id:
        return
    with _unattributed_lock:
        existing = test_results.get(test_id)
        record = merge_unattributed_rejection(
            existing.result if existing else None,
            test_id,
            error,
            after_login=after_login,
        )
        if record is None:
            return
        error_session = AuthSession(issuer=flow_context["issuer"], state="", nonce="")
        error_session.result = record
        test_results[test_id] = error_session


def _store_test_result(session: AuthSession) -> None:
    """Store session result indexed by test_id if available."""
    test_id = session.result.get("test_id")
    if test_id:
        test_results[test_id] = session
