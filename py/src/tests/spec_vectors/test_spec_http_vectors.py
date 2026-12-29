"""Python runner for the shared HTTP vectors (spec/vectors/*.json).

The node-oidc fixture serves each vector's canned responses under its own base
URL (infra/node-oidc-provider/vectors.js). Per vector, the capability's adapter
calls py-identity-model against that base URL, the fixture's ``_check`` must
report that the client sent the expected requests, and the adapter compares the
result with ``expect``. The Go and Rust runners execute the same files.

A vector py-identity-model does not meet yet is a strict ``xfail`` pinned to
``KnownGap``, raised exactly where the gap shows, so a fix (or a different
failure) fails the suite until the entry is removed.
"""

import base64
from collections.abc import Callable
import inspect
import json
import os
from pathlib import Path
import time
from types import SimpleNamespace
from typing import Any, NamedTuple
import uuid

import httpx
import jwt as pyjwt
import pytest

from py_identity_model import (
    CacheConfig,
    ClientAuthMethod,
    DiscoveryDocumentRequest,
    DiscoveryErrorKind,
    HTTPConfig,
    IntrospectionErrorKind,
    JwksResponse,
    SignedIntrospectionOptions,
    TokenErrorKind,
    TokenValidationConfig,
    get_discovery_document,
    jwks_from_dict,
)
from py_identity_model.core import jwks_cache
from py_identity_model.core.discovery_policy import DiscoveryLocation, DiscoveryPolicy
from py_identity_model.core.models import (
    AuthorizationCodeTokenRequest,
    UserInfoErrorKind,
    UserInfoTokenPlacement,
)
from py_identity_model.core.token_validation_logic import validate_jwks_response
from py_identity_model.exceptions import (
    AmbiguousKeyException,
    JwksValidationError,
    KeyAlgorithmMismatchException,
    KeyNotFoundException,
    TokenExpiredException,
    TokenValidationException,
    ValidationException,
)
from py_identity_model.sync import token_validation
from py_identity_model.sync.introspection import (
    TokenIntrospectionRequest,
    introspect_token,
)
from py_identity_model.sync.managed_client import HTTPClient
from py_identity_model.sync.revocation import TokenRevocationRequest, revoke_token
from py_identity_model.sync.token_client import (
    ClientCredentialsTokenRequest,
    request_authorization_code_token,
    request_client_credentials_token,
)
from py_identity_model.sync.token_exchange import (
    TokenExchangeRequest,
    exchange_token,
)
from py_identity_model.sync.token_validation import (
    _discover_and_resolve_key,
    _get_cached_jwks,
    _refresh_jwks,
)
from py_identity_model.sync.userinfo import UserInfoRequest, get_userinfo
from py_identity_model.sync.validation_cache import ValidationCache

from ..dpop_proof_helpers import assert_dpop_proof, dpop_fixture_key, proof_jti


#: The node-oidc fixture; IM_NODE_OIDC_PORT is its host port (exported by the
#: Makefile, default 9010).
VECTOR_OP = f"http://localhost:{os.environ.get('IM_NODE_OIDC_PORT', '9010')}"
#: Placeholder host in fixtures and expected results; the fixture serves it
#: rewritten to the vector's base URL.
_FIXTURE_HOST = "https://server.example.com"
_RUN = uuid.uuid4().hex
_DISCO_PATH = "/.well-known/openid-configuration"


def _find_repo_root() -> Path:
    for parent in Path(__file__).resolve().parents:
        if (parent / "spec" / "vectors").is_dir():
            return parent
    raise RuntimeError("spec/vectors not found above this file")


_VECTORS_DIR = _find_repo_root() / "spec" / "vectors"
_FIXTURES_DIR = _find_repo_root() / "spec" / "test-fixtures"
# UserInfoRequest requires expected_sub (OIDC Core §5.3.2). A vector without
# one runs with the sub of the standard claims fixture, the ID token sub of
# the vector's login, which leaves its expected outcome unchanged.
_USERINFO_FIXTURE_SUB: str = json.loads(
    (_FIXTURES_DIR / "userinfo" / "standard-claims.json").read_text()
)["sub"]


class KnownGap(Exception):
    """Raised at the check where a tracked py-identity-model gap shows."""


class Adapter(NamedTuple):
    """Calls py-identity-model for one vector, and checks the result.

    Keyed by vector file name (``spec/vectors/<name>.json``).
    """

    call: Callable[[str, dict], Any]
    expect: Callable[[str, dict, Any], None]


# --- revocation ---------------------------------------------------------------


def _revocation_call(base: str, inp: dict) -> Any:
    endpoint = base + "/revoke"
    if inp.get("discover"):
        disco = get_discovery_document(DiscoveryDocumentRequest(issuer=base))
        assert disco.is_successful, disco.error
        endpoint = getattr(disco, "revocation_endpoint", None)
        if endpoint is None:
            raise KnownGap(
                "DiscoveryDocumentResponse has no revocation_endpoint (#766)"
            )
    return revoke_token(
        TokenRevocationRequest(
            address=endpoint,
            token=inp["token"],
            token_type_hint=inp.get("token_type_hint"),
            client_id="cid",
            client_secret="secret",
        )
    )


def _revocation_expect(case_id: str, expect: dict, response: Any) -> None:
    if expect["outcome"] == "accept":
        assert response.is_successful, f"{case_id}: {response.error}"
        return
    assert not response.is_successful, f"{case_id}: expected reject"
    assert f"status code: {expect['status']}" in (response.error or "")
    # The error code appears in the raw body (and in any error_uri), so a
    # substring check proves nothing until the error is typed (#791).
    raise KnownGap(f"{case_id}: no typed OAuth error {expect['error']!r} (#791)")


# --- token-exchange -----------------------------------------------------------


def _token_exchange_call(base: str, inp: dict) -> Any:
    kwargs: dict[str, Any] = {}
    if inp.get("client_auth") == "client_secret_post":
        if (
            "client_auth_method"
            not in inspect.signature(TokenExchangeRequest).parameters
        ):
            raise KnownGap("TokenExchangeRequest has no client_auth_method")
        kwargs["client_auth_method"] = ClientAuthMethod.CLIENT_SECRET_POST
    return exchange_token(
        TokenExchangeRequest(
            address=base + "/token",
            client_id="cid",
            client_secret="secret",
            subject_token=inp["subject_token"],
            subject_token_type=inp["subject_token_type"],
            actor_token=inp.get("actor_token"),
            actor_token_type=inp.get("actor_token_type"),
            resource=inp.get("resource"),
            audience=inp.get("audience"),
            scope=inp.get("scope"),
            requested_token_type=inp.get("requested_token_type"),
            **kwargs,
        )
    )


def _token_exchange_expect(case_id: str, expect: dict, response: Any) -> None:
    if expect["outcome"] == "accept":
        assert response.is_successful, f"{case_id}: {response.error}"
        assert response.token is not None
        result = expect.get("result", {})
        # Until the typed members land (#783), check the raw values first.
        for name, value in result.items():
            assert response.token.get(name) == value, f"{case_id}: {name}"
        for name, value in result.items():
            if not hasattr(response, name):
                raise KnownGap(f"{case_id}: no typed member {name} (#783)")
            assert getattr(response, name) == value, f"{case_id}: typed {name}"
        return
    assert not response.is_successful, f"{case_id}: expected reject"
    message = response.error or ""
    if expect["error"] == "invalid_token_response":
        # A malformed success response, not an OAuth error: the typed kind,
        # and the error lists each missing member.
        assert response.error_kind is TokenErrorKind.INVALID_TOKEN_RESPONSE, case_id
        for name in expect["fields"]:
            assert name in message, f"{case_id}: {name} not in {message!r}"
        return
    assert f"status code: {expect['status']}" in message
    if "error_uri" in expect and expect["error_uri"] not in message:
        raise KnownGap(f"{case_id}: error_uri missing from {message!r}")
    # The error members appear in the raw body, so substring checks prove
    # nothing until the error is typed (#791).
    if not hasattr(response, "error_code"):
        raise KnownGap(f"{case_id}: no typed OAuth error {expect['error']!r} (#791)")
    assert response.error_code == expect["error"], f"{case_id}: error"
    for name in ("error_description", "error_uri"):
        if name in expect:
            assert getattr(response, name) == expect[name], f"{case_id}: {name}"


# --- userinfo -----------------------------------------------------------------


def _userinfo_call(base: str, inp: dict) -> Any:
    return get_userinfo(
        UserInfoRequest(
            address=base + "/userinfo",
            token=inp["token"],
            expected_sub=inp["expected_sub"],
            token_placement=UserInfoTokenPlacement(
                inp.get("token_placement", "authorization_header")
            ),
        )
    )


# The vector error names, mapped to the typed kind each must produce.
_USERINFO_ERROR_KINDS = {
    "subject_mismatch": UserInfoErrorKind.SUB_MISMATCH,
    "missing_sub": UserInfoErrorKind.MISSING_SUB,
    "unverifiable_sub": UserInfoErrorKind.UNVERIFIABLE_SUB,
}


def _userinfo_expect(case_id: str, expect: dict, response: Any) -> None:
    if expect["outcome"] == "accept":
        assert response.is_successful, f"{case_id}: {response.error}"
        claims = response.claims or {}
        for name, value in expect.get("custom_claims", {}).items():
            assert claims.get(name) == value, f"claim map {name}"
        for name, value in expect.get("claims", {}).items():
            if not hasattr(response, name):
                raise KnownGap("UserInfoResponse has no typed standard claims (#768)")
            assert getattr(response, name) == value, f"typed claim {name}"
        return
    error = expect.get("error")
    assert not response.is_successful, f"{case_id}: expected reject"
    if error in _USERINFO_ERROR_KINDS:
        assert response.error_kind is _USERINFO_ERROR_KINDS[error], case_id
        if "unverified_jwt_fixture" in expect:
            jwt = (_FIXTURES_DIR / expect["unverified_jwt_fixture"]).read_text()
            assert response.unverified_jwt == jwt, f"{case_id}: unverified_jwt"
        return
    assert not error, f"{case_id}: unknown expected error {error!r}"
    assert f"status code: {expect['status']}" in (response.error or "")
    if not hasattr(response, "www_authenticate"):
        raise KnownGap(
            "UserInfoResponse does not carry the WWW-Authenticate challenge (#769)"
        )
    assert response.www_authenticate == expect.get("www_authenticate")


# --- authorization-code -------------------------------------------------------
#
# The HTTP vectors (the code exchange). The pure-logic PKCE vectors
# (input.operation) run in-process in src/tests/unit/test_spec_logic_vectors.py.


def _authorization_code_call(base: str, inp: dict) -> Any:
    return request_authorization_code_token(
        AuthorizationCodeTokenRequest(
            address=base + "/token",
            client_id="cid",
            code=inp["code"],
            redirect_uri=inp["redirect_uri"],
            code_verifier=inp.get("code_verifier"),
            client_secret=inp.get("client_secret"),
        )
    )


def _authorization_code_expect(case_id: str, expect: dict, response: Any) -> None:
    if expect["outcome"] == "accept":
        _token_exchange_expect(case_id, expect, response)
        return
    assert not response.is_successful, f"{case_id}: expected reject"
    assert f"status code: {expect['status']}" in (response.error or "")
    # The error code appears in the raw body (and in the error_uri), so a
    # substring check proves nothing until the error is typed (#791).
    raise KnownGap(f"{case_id}: no typed OAuth error {expect['error']!r} (#791)")


# --- client-credentials -------------------------------------------------------


def _require_cc_field(name: str, gap: str) -> None:
    if name not in ClientCredentialsTokenRequest.__dataclass_fields__:
        raise KnownGap(f"ClientCredentialsTokenRequest has no {name} ({gap})")


def _client_credentials_call(base: str, inp: dict) -> Any:
    kwargs: dict[str, Any] = {}
    if inp.get("client_auth") == "client_secret_post":
        _require_cc_field("client_auth_method", "#574")
        kwargs["client_auth_method"] = ClientAuthMethod.CLIENT_SECRET_POST
    if "extra_params" in inp:
        _require_cc_field("extra_params", "#778")
        kwargs["extra_params"] = inp["extra_params"]
    request = ClientCredentialsTokenRequest(
        address=base + "/token",
        client_id="cid",
        client_secret=inp.get("client_secret", "secret"),
        scope=" ".join(inp["scopes"]) if "scopes" in inp else None,
        **kwargs,
    )
    if "http_client_headers" not in inp:
        return request_client_credentials_token(request)
    with httpx.Client(headers=inp["http_client_headers"]) as raw:
        return request_client_credentials_token(request, HTTPClient(client=raw))


def _client_credentials_expect(case_id: str, expect: dict, response: Any) -> None:
    if expect["outcome"] == "accept":
        assert response.is_successful, f"{case_id}: {response.error}"
        assert response.token is not None
        for name, value in expect.get("result", {}).items():
            assert response.token.get(name) == value, f"{case_id}: {name}"
        return
    assert not response.is_successful, f"{case_id}: expected reject"
    assert f"status code: {expect['status']}" in (response.error or "")
    # The error code appears in the raw body (and in the error_uri), so a
    # substring check proves nothing until the error is typed (#791).
    raise KnownGap(f"{case_id}: no typed OAuth error {expect['error']!r} (#791)")


# --- discovery ----------------------------------------------------------------
#
# The public fetch API is uncached. TTL vectors therefore use the private
# _get_disco_response path used by token validation; misses still call the public
# API and send real HTTP requests. Only the cache modules' local time references
# are replaced, using one clock for both insertion and expiry. The stdlib clock
# and HTTP timing remain real. Rejections compare library-produced structured
# error codes, exact HTTP statuses, and exact missing-field sets.


_DISCOVERY_LOCATIONS = {
    "openid_configuration": DiscoveryLocation.OPENID_CONFIGURATION,
    "oauth_authorization_server": DiscoveryLocation.OAUTH_AUTHORIZATION_SERVER,
}


def _discovery_call(base: str, inp: dict) -> tuple[str, list]:
    issuer = base + inp.get("issuer_suffix", "")
    # The fixture is plain HTTP on loopback; require_https also withdraws the
    # loopback exemption so the HTTPS requirement applies.
    policy = DiscoveryPolicy(
        allow_http_on_loopback=not inp.get("require_https"),
        location=_DISCOVERY_LOCATIONS[inp.get("location", "openid_configuration")],
    )
    if "calls_at_seconds" not in inp:
        request = DiscoveryDocumentRequest(issuer=issuer, policy=policy)
        return base, [get_discovery_document(request)]
    responses = []
    # A dedicated cache carries the vector's TTL, so nothing is left in the
    # library default cache afterwards; a dedicated client skips retry delays.
    cache = ValidationCache(
        config=CacheConfig(discovery_cache_ttl=inp["cache_ttl_seconds"])
    )
    with (
        HTTPClient(config=HTTPConfig(http_retry_base_delay=0)) as client,
        pytest.MonkeyPatch.context() as mp,
    ):
        now = [0.0]
        cache_clock = SimpleNamespace(monotonic=lambda: now[0])
        mp.setattr(token_validation, "time", cache_clock)
        mp.setattr(jwks_cache, "time", cache_clock)
        start = now[0]
        for at in inp["calls_at_seconds"]:
            now[0] = start + at
            responses.append(
                token_validation._get_disco_response(issuer, policy, client, cache)
            )
    return base, responses


def _discovery_expect(case_id: str, expect: dict, result: Any) -> None:
    base, responses = result
    response = responses[-1]
    if expect["outcome"] == "accept":
        for r in responses:
            assert r.is_successful, f"{case_id}: {r.error}"
        want = json.loads(
            json.dumps(expect.get("result", {})).replace(_FIXTURE_HOST, base)
        )
        for name, value in want.items():
            assert getattr(response, name) == value, f"{case_id}: {name}"
        return
    assert not response.is_successful, f"{case_id}: expected reject, got accept"
    assert response.error_kind is DiscoveryErrorKind(expect["error"]), (
        f"{case_id}: expected {expect['error']}, got {response.error_kind}: {response.error}"
    )
    if expect["error"] == "unexpected_status":
        assert response.status_code == expect["status"], f"{case_id}: HTTP status"
    if expect["error"] == "missing_fields":
        assert list(response.missing_fields) == expect["fields"], (
            f"{case_id}: missing fields {list(response.missing_fields)}, "
            f"expected {expect['fields']}"
        )


# --- dpop ---------------------------------------------------------------------
#
# The HTTP flows: the token-request proof, the use_dpop_nonce retry and the
# resource-request proof. Each send's proof is read back from the fixture's
# _requests and verified against the key-pair fixture. The pure-logic DPoP
# vectors run in src/tests/unit/test_spec_logic_vectors.py.


def _recorded(base: str, path: str) -> list[dict]:
    response = httpx.get(base + "/_requests", timeout=5)
    assert response.is_success, response.text
    return response.json()["requests"].get(path, [])


def _dpop_call(base: str, inp: dict) -> tuple:
    key = dpop_fixture_key(inp["key"])
    if inp["operation"] == "resource_request":
        path = "/userinfo"
        request = UserInfoRequest(
            address=base + path,
            token=inp["access_token"],
            expected_sub=_USERINFO_FIXTURE_SUB,
            dpop_key=key[0],
        )

        def send() -> bool:
            return get_userinfo(request).is_successful

    else:
        path = "/token"
        token_request = AuthorizationCodeTokenRequest(
            address=base + path,
            client_id="cid",
            code=inp["code"],
            redirect_uri=inp["redirect_uri"],
            client_secret="secret",
            dpop_key=key[0],
        )

        def send() -> bool:
            return request_authorization_code_token(token_request).is_successful

    proofs = []
    for _ in range(inp.get("requests", 1)):
        assert send(), f"{inp['operation']} failed"
        proofs.append(_recorded(base, path)[-1]["headers"]["dpop"])
    jtis = [proof_jti(r["headers"]["dpop"]) for r in _recorded(base, path)]
    return base, key, proofs, jtis


def _dpop_expect(case_id: str, expect: dict, result: tuple) -> None:
    base, key, proofs, jtis = result
    assert expect["outcome"] == "accept", case_id
    want = json.loads(json.dumps(expect["result"]).replace(_FIXTURE_HOST, base))
    # Check every send, including nonce retries, before reporting a known gap.
    assert jtis, f"{case_id}: no requests recorded"
    assert len(set(jtis)) == len(jtis), f"{case_id}: jti reused across {jtis}"
    for proof in proofs:
        assert_dpop_proof(case_id, proof, key, want)


# --- introspection ------------------------------------------------------------


def _introspection_call(base: str, inp: dict) -> Any:
    endpoint = base + "/introspect"
    if inp.get("discover"):
        disco = get_discovery_document(DiscoveryDocumentRequest(issuer=base))
        assert disco.is_successful, disco.error
        assert disco.introspection_endpoint, "discovery has no introspection_endpoint"
        endpoint = disco.introspection_endpoint
    kwargs: dict[str, Any] = {}
    if inp.get("client_auth") == "client_secret_post":
        if (
            "client_auth_method"
            not in inspect.signature(TokenIntrospectionRequest).parameters
        ):
            raise KnownGap("TokenIntrospectionRequest has no client_auth_method")
        kwargs["client_auth_method"] = ClientAuthMethod.CLIENT_SECRET_POST
    if signed := inp.get("signed_response"):
        jwks = json.loads((_FIXTURES_DIR / signed["jwks_fixture"]).read_text())
        algorithms = signed.get("algorithms")
        kwargs["signed_response"] = SignedIntrospectionOptions(
            issuer=signed["issuer"],
            jwks=JwksResponse(
                is_successful=True, keys=[jwks_from_dict(k) for k in jwks["keys"]]
            ),
            algorithms=None if algorithms is None else frozenset(algorithms),
        )
    return introspect_token(
        TokenIntrospectionRequest(
            address=endpoint,
            token=inp["token"],
            token_type_hint=inp.get("token_type_hint"),
            client_id="cid",
            client_secret=inp.get("client_secret", "secret"),
            **kwargs,
        )
    )


#: Canonical error code for each signed-response refusal (RFC 9701 §5).
_INTROSPECTION_ERRORS = {
    IntrospectionErrorKind.MALFORMED: "malformed",
    IntrospectionErrorKind.INVALID_TYPE: "malformed",
    IntrospectionErrorKind.UNSUPPORTED_ALGORITHM: "unsupported_alg",
    IntrospectionErrorKind.SIGNATURE: "signature",
    IntrospectionErrorKind.CLAIM_VALIDATION: "claim_validation",
}


def _introspection_expect(case_id: str, expect: dict, response: Any) -> None:
    if expect["outcome"] == "accept":
        assert response.is_successful, f"{case_id}: {response.error}"
        claims = response.claims or {}
        for name, value in expect.get("custom_claims", {}).items():
            assert claims.get(name) == value, f"overflow member {name}"
        # Until the typed members land (#772), check active in the raw map.
        if "active" in expect.get("claims", {}):
            assert claims.get("active") is expect["claims"]["active"], "active"
        for name, value in expect.get("claims", {}).items():
            if name == "active":
                continue
            if not hasattr(response, name):
                raise KnownGap(f"{case_id}: no typed member {name} (#772)")
            assert getattr(response, name) == value, f"typed member {name}"
        return
    if response.is_successful and expect["error"] == "malformed":
        raise KnownGap(f"{case_id}: malformed response accepted (#782)")
    assert not response.is_successful, f"{case_id}: expected reject"
    if response.error_kind is not None:
        assert _INTROSPECTION_ERRORS[response.error_kind] == expect["error"], case_id
        return
    assert f"status code: {expect['status']}" in (response.error or "")
    # The error code appears in the raw body, so a substring check proves
    # nothing until the error is typed (#791).
    raise KnownGap(f"{case_id}: no typed OAuth error {expect['error']!r} (#791)")


# --- jwks ---------------------------------------------------------------------
#
# py-identity-model keeps its JWKS cache inside token validation, so the steps
# use the helpers validate_token uses: ``fetch`` is ``_get_cached_jwks`` plus
# ``validate_jwks_response``, ``force_refresh`` is ``_refresh_jwks``, and
# ``resolve`` is ``_discover_and_resolve_key`` with a token header carrying the
# kid (none when the vector gives neither ``kid`` nor ``kids``) and
# ``input.alg``, and ``verify`` is ``validate_token`` in discovery mode.
# Errors are messages on ``TokenValidationException``, except
# ``key_not_found``, ``ambiguous_key`` and ``key_alg_mismatch``, which have
# their own types.

_JWK_MEMBERS = ("kty", "kid", "use", "alg", "n", "e", "crv", "x", "y")

#: Canonical reject codes surfaced as their own exception type.
_JWKS_TYPED_ERRORS: dict[str, type[ValidationException]] = {
    "key_not_found": KeyNotFoundException,
    "ambiguous_key": AmbiguousKeyException,
    "key_alg_mismatch": KeyAlgorithmMismatchException,
    "malformed": JwksValidationError,
    "empty_key_set": JwksValidationError,
}


_SIGNING_KEY = pyjwt.PyJWK(
    json.loads((_FIXTURES_DIR / "validation" / "signing-key.jwk.json").read_text())
).key
_HOUR = 3600


def _signed_token(base: str, kid: str | None, token: dict) -> str:
    """A token for a ``verify`` step, signed with the validation fixture key."""
    now = int(time.time())
    exp = now - _HOUR if token.get("expired") else now + _HOUR
    claims = {"iss": base, "sub": "jwks-vector", "iat": now, "exp": exp}
    headers = {"kid": kid} if kid else None
    return pyjwt.encode(claims, _SIGNING_KEY, algorithm=token["alg"], headers=headers)


def _token_with_header(kid: str | None, alg: str | None) -> str:
    def b64(obj: dict) -> str:
        return base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b"=").decode()

    header = {name: value for name, value in (("kid", kid), ("alg", alg)) if value}
    return f"{b64(header)}.{b64({})}.sig"


class _JwksStack(NamedTuple):
    """The base URL, transport and validation cache one JWKS vector runs against."""

    base: str
    client: HTTPClient
    cache: ValidationCache


def _jwks_step(
    stack: _JwksStack,
    step: str,
    kid: str | None,
    alg: str | None = None,
    token: dict | None = None,
) -> list[dict]:
    base, client, cache = stack
    jwks_uri = base + "/jwks"
    if step == "fetch":
        response = _get_cached_jwks(jwks_uri, http_client=client, cache=cache)
        validate_jwks_response(response)
        return [k.as_dict() for k in response.keys or []]
    if step == "force_refresh":
        response, _ = _refresh_jwks(jwks_uri, http_client=client, cache=cache)
        validate_jwks_response(response)
        return [k.as_dict() for k in response.keys or []]
    if step == "resolve":
        key, _, _, _ = _discover_and_resolve_key(
            _token_with_header(kid, alg),
            base,
            client,
            DiscoveryPolicy(),
            cache,
        )
        return [key]
    if step == "verify":
        assert token is not None, "verify step without a token"
        token_validation.validate_token(
            _signed_token(base, kid, token),
            TokenValidationConfig(
                perform_disco=True,
                algorithms=["RS256", "PS256"],
                discovery_policy=DiscoveryPolicy(),
            ),
            base,
            http_client=client,
            cache=cache,
        )
        response = _get_cached_jwks(jwks_uri, http_client=client, cache=cache)
        return [k.as_dict() for k in response.keys or []]
    pytest.fail(f"unknown jwks step {step!r}")


def _jwks_call(base: str, inp: dict) -> list[dict] | ValidationException:
    # A fresh cache per vector: empty discovery/JWKS caches and no kid-miss
    # cooldown carried over from another vector.
    with HTTPClient(config=HTTPConfig(http_retry_base_delay=0)) as client:
        stack = _JwksStack(base, client, ValidationCache())
        # Each resolve takes the next of input.kids when given, else input.kid;
        # each verify takes the next of input.tokens.
        kids = iter(inp.get("kids", []))
        tokens = iter(inp.get("tokens", []))
        steps = inp["steps"]
        keys: list[dict] = []
        for n, step in enumerate(steps, 1):
            kid = inp.get("kid")
            token = None
            if step == "resolve":
                kid = next(kids, kid)
            elif step == "verify":
                token = next(tokens)
            try:
                keys = _jwks_step(stack, step, kid, inp.get("alg"), token)
            except (TokenValidationException, JwksValidationError) as exc:
                # A key-not-found miss, or an expired token's rejection, before
                # the last step does not end the run.
                expected_miss = isinstance(exc, KeyNotFoundException) or (
                    isinstance(exc, TokenExpiredException)
                    and token is not None
                    and token.get("expired")
                )
                if n == len(steps) or not expected_miss:
                    return exc
                keys = []
    return [{m: k[m] for m in _JWK_MEMBERS if k.get(m)} for k in keys]


def _jwks_expect(case_id: str, expect: dict, result: Any) -> None:
    if expect["outcome"] == "accept":
        assert not isinstance(result, Exception), f"{case_id}: {result}"
        assert result == expect["keys"]
        return
    typed = _JWKS_TYPED_ERRORS[expect["error"]]
    assert isinstance(result, typed), f"{case_id}: {result!r}"


ADAPTERS: dict[str, Adapter] = {
    "authorization-code": Adapter(_authorization_code_call, _authorization_code_expect),
    "client-credentials": Adapter(_client_credentials_call, _client_credentials_expect),
    "discovery": Adapter(_discovery_call, _discovery_expect),
    "dpop": Adapter(_dpop_call, _dpop_expect),
    "introspection": Adapter(_introspection_call, _introspection_expect),
    "revocation": Adapter(_revocation_call, _revocation_expect),
    "token-exchange": Adapter(_token_exchange_call, _token_exchange_expect),
    "userinfo": Adapter(_userinfo_call, _userinfo_expect),
    "jwks": Adapter(_jwks_call, _jwks_expect),
}

#: Vectors py-identity-model does not meet yet, by parametrize id or case id.
_KNOWN_GAPS = {
    "ACG-001-public-client": "no typed token members (#783)",
    "ACG-001-confidential-client-basic": "no typed token members (#783)",
    "ACG-004-code-verifier": "no typed token members (#783)",
    "ACG-005-invalid-grant": "token errors are untyped (#791)",
    "CC-004-invalid-client": "token errors are untyped (#791)",
    "CC-006-extra-params": "ClientCredentialsTokenRequest has no extra parameters (#778)",
    "EXCH-001-client-secret-post": "no typed token-exchange members (#783)",
    "EXCH-001-impersonation": "no typed token-exchange members (#783)",
    "EXCH-002-delegation": "no typed token-exchange members (#783)",
    "EXCH-005-n_a-token-type": "no typed token-exchange members (#783)",
    "EXCH-005-optional-fields": "no typed token-exchange members (#783)",
    "EXCH-006-invalid-grant": "token-exchange errors are untyped (#791)",
    "EXCH-006-invalid-request": "the error_uri is dropped from the error (#777)",
    "INTR-001-active-token": "no typed §2.2 introspection members (#772)",
    "INTR-001-missing-active": "a response with no active member is accepted (#782)",
    "INTR-001-active-not-boolean": "a non-boolean active member is accepted (#782)",
    "INTR-005-invalid-client": "introspection errors are untyped (#791)",
    "REV-003-unsupported-token-type": "revocation errors are untyped (#791)",
    "REV-004-invalid-client": "revocation errors are untyped (#791)",
    "REV-005-endpoint-from-discovery": "no revocation_endpoint in discovery (#766)",
    "UI-001": "UserInfoResponse has no typed standard claims (#768)",
    "UI-004": "UserInfoResponse has no WWW-Authenticate challenge (#769)",
    "UI-005": "UserInfoResponse has no WWW-Authenticate challenge (#769)",
    "UI-006": "UserInfoResponse has no WWW-Authenticate challenge (#769)",
    "UI-007": "UserInfoResponse has no typed standard claims (#768)",
}


def _is_http(vector: dict) -> bool:
    return "http" in vector or "http_sequence" in vector


def _params() -> list:
    params = []
    for path in sorted(_VECTORS_DIR.glob("*.json")):
        capability = path.stem
        for case in json.loads(path.read_text())["tests"]:
            vectors = case.get("vectors", [])
            if capability in ADAPTERS:
                assert vectors, f"{case['id']}: case has no vectors"
            for idx, vector in enumerate(vectors):
                key = vector.get("name") or str(idx)
                if not _is_http(vector):
                    # In an adapted file, a vector that is not HTTP must be
                    # pure logic; anything else is a dropped HTTP vector.
                    assert capability not in ADAPTERS or "operation" in vector.get(
                        "input", {}
                    ), f"{case['id']}-{key}: neither an HTTP nor a pure-logic vector"
                    continue
                param_id = f"{case['id']}-{key}"
                reason = _KNOWN_GAPS.get(param_id) or _KNOWN_GAPS.get(case["id"])
                marks = []
                if reason:
                    marks.append(
                        pytest.mark.xfail(reason=reason, raises=KnownGap, strict=True)
                    )
                params.append(
                    pytest.param(
                        capability, case["id"], key, vector, id=param_id, marks=marks
                    )
                )
    return params


@pytest.fixture(scope="module", autouse=True)
def _vector_op() -> None:
    try:
        httpx.get(VECTOR_OP + _DISCO_PATH, timeout=5).raise_for_status()
    except httpx.HTTPError as exc:
        pytest.fail(
            f"node-oidc fixture not reachable at {VECTOR_OP} "
            f"(run `make test-integration-node-oidc`): {exc}"
        )


@pytest.mark.parametrize(("capability", "case_id", "key", "vector"), _params())
def test_http_vector(capability: str, case_id: str, key: str, vector: dict) -> None:
    adapter = ADAPTERS.get(capability)
    assert adapter, f"{capability}.json has HTTP vectors but no adapter"
    outcome = vector["expect"]["outcome"]
    assert outcome in ("accept", "reject"), f"{case_id}: unknown outcome {outcome!r}"
    base = f"{VECTOR_OP}/v/{_RUN}/{capability}/{case_id}/{key}"

    result = adapter.call(base, vector["input"])
    response = httpx.get(base + "/_check", timeout=5)
    assert response.is_success, f"{case_id}: _check: {response.text}"
    check = response.json()
    assert check["ok"], f"{case_id}: {check['diffs']}"
    adapter.expect(case_id, vector["expect"], result)
