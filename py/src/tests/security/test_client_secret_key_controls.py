"""Controls of the client-secret ID Token path (OIDC Core §3.1.3.7 step 8, #1353).

A MAC-signed ID Token skips the JWK Set, not the rest of the discovery-mode
controls. Each test pins one of them, for the sync and the async API:

* the discovery document is fetched by the client the caller passed, under the
  caller's discovery policy, and is written to the cache the caller passed
  (``respx`` rejects every request the default client makes);
* the caller's claims validator sees the verified claims and can reject them;
* the issuer is checked in manual mode, where it comes from the configuration.
"""

from __future__ import annotations

import asyncio
import time
from typing import TYPE_CHECKING

import httpx
import jwt as pyjwt
import pytest
import respx

from py_identity_model import ClientSecretKey, TokenValidationConfig
from py_identity_model.aio.id_token import validate_id_token as aio_validate_id_token
from py_identity_model.aio.managed_client import AsyncHTTPClient
from py_identity_model.aio.validation_cache import (
    AsyncValidationCache,
    get_default_async_validation_cache,
)
from py_identity_model.exceptions import (
    DiscoveryHTTPSRequiredError,
    InvalidIssuerException,
    TokenValidationException,
)
from py_identity_model.sync.id_token import validate_id_token
from py_identity_model.sync.managed_client import HTTPClient
from py_identity_model.sync.validation_cache import (
    ValidationCache,
    get_default_validation_cache,
)

from ..token_validation_helpers import DISCO_RESPONSE_WITH_JWKS


if TYPE_CHECKING:
    from collections.abc import Callable


pytestmark = pytest.mark.unit

AUDIENCE = "client-123"
SECRET = "s" * 32
KEY = ClientSecretKey(SECRET, "HS256")
# Plain http: only a policy that does not require https fetches it.
HTTP_ISSUER = "http://op.internal.example"


def _token(issuer: str) -> str:
    now = int(time.time())
    claims = {
        "iss": issuer,
        "aud": AUDIENCE,
        "sub": "user-1",
        "iat": now,
        "exp": now + 300,
    }
    return pyjwt.encode(claims, SECRET.encode("utf-8"), algorithm="HS256")


def _config(**overrides: object) -> TokenValidationConfig:
    settings = {
        "perform_disco": True,
        "audience": AUDIENCE,
        "issuer": HTTP_ISSUER,
        "require_https": False,
        **overrides,
    }
    return TokenValidationConfig(**settings)  # type: ignore[arg-type]


class _Op:
    """Serves the discovery document over a transport respx does not see."""

    def __init__(self) -> None:
        self.requests: list[str] = []

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(str(request.url))
        return httpx.Response(
            200,
            json={
                **DISCO_RESPONSE_WITH_JWKS,
                "issuer": HTTP_ISSUER,
                "jwks_uri": f"{HTTP_ISSUER}/jwks",
                "authorization_endpoint": f"{HTTP_ISSUER}/authorize",
                "token_endpoint": f"{HTTP_ISSUER}/token",
            },
        )


def _validate_sync(
    token: str, config: TokenValidationConfig, op: _Op
) -> tuple[dict, int, int]:
    """Return the claims and the discovery entries in the caller's and default cache."""
    cache = ValidationCache()
    with httpx.Client(transport=httpx.MockTransport(op.handler)) as http:
        claims = validate_id_token(
            token,
            config,
            issuer=HTTP_ISSUER,
            http_client=HTTPClient(http),
            cache=cache,
            nonce=None,
            client_secret_key=KEY,
        )
    return claims, len(cache._disco), len(get_default_validation_cache()._disco)


def _validate_aio(
    token: str, config: TokenValidationConfig, op: _Op
) -> tuple[dict, int, int]:
    async def _run() -> tuple[dict, int, int]:
        cache = AsyncValidationCache()
        transport = httpx.MockTransport(op.handler)
        async with httpx.AsyncClient(transport=transport) as http:
            claims = await aio_validate_id_token(
                token,
                config,
                issuer=HTTP_ISSUER,
                http_client=AsyncHTTPClient(http),
                cache=cache,
                nonce=None,
                client_secret_key=KEY,
            )
        default = get_default_async_validation_cache()
        return claims, len(cache._disco), len(default._disco)

    return asyncio.run(_run())


@pytest.fixture(autouse=True)
def _empty_default_caches():
    get_default_validation_cache()._disco.clear()
    get_default_async_validation_cache()._disco.clear()


both_apis = pytest.mark.parametrize(
    "validate", [_validate_sync, _validate_aio], ids=["sync", "aio"]
)


@both_apis
@respx.mock
def test_discovery_uses_the_callers_client_policy_and_cache(
    validate: Callable[..., tuple[dict, int, int]],
) -> None:
    op = _Op()
    token = _token(HTTP_ISSUER)
    claims, caller_entries, default_entries = validate(token, _config(), op)
    assert claims == pyjwt.decode(token, options={"verify_signature": False})
    # Discovery only: the JWK Set is never fetched (RFC 8725 §3.1).
    assert op.requests == [f"{HTTP_ISSUER}/.well-known/openid-configuration"]
    assert (caller_entries, default_entries) == (1, 0)


@both_apis
@respx.mock
def test_the_strict_policy_still_refuses_an_http_issuer(
    validate: Callable[..., tuple[dict, int, int]],
) -> None:
    op = _Op()
    with pytest.raises(DiscoveryHTTPSRequiredError):
        validate(_token(HTTP_ISSUER), _config(require_https=True), op)
    assert op.requests == []


@both_apis
@respx.mock
def test_the_claims_validator_sees_the_verified_claims_and_can_reject(
    validate: Callable[..., tuple[dict, int, int]],
) -> None:
    seen: list[dict] = []
    token = _token(HTTP_ISSUER)

    def _reject(claims: dict) -> None:
        seen.append(claims)
        raise TokenValidationException("tenant not allowed")

    with pytest.raises(TokenValidationException, match="tenant not allowed"):
        validate(token, _config(claims_validator=_reject), _Op())
    assert seen == [pyjwt.decode(token, options={"verify_signature": False})]


@both_apis
def test_manual_mode_checks_the_configured_issuer(
    validate: Callable[..., tuple[dict, int, int]],
) -> None:
    config = _config(perform_disco=False)
    op = _Op()
    claims, *_ = validate(_token(HTTP_ISSUER), config, op)
    assert claims["iss"] == HTTP_ISSUER
    with pytest.raises(InvalidIssuerException):
        validate(_token("https://attacker.example.com"), config, op)
    assert op.requests == []


@both_apis
@respx.mock
def test_discovery_mode_checks_the_discovered_issuer(
    validate: Callable[..., tuple[dict, int, int]],
) -> None:
    with pytest.raises(InvalidIssuerException):
        validate(_token("https://attacker.example.com"), _config(), _Op())
