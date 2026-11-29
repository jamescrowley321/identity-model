"""Shared test helpers for sync and async token validation tests."""

import base64
import time

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
import jwt as pyjwt

from py_identity_model.core.discovery_policy import DiscoveryPolicy
from py_identity_model.core.trust_scope import TrustScope

from .constants import ISSUER


# Expected call counts for JWKS fetch assertions
JWKS_FETCH_AFTER_EXPIRY = 2
JWKS_FETCH_WITH_RETRY = 2

# Shared discovery fixture; the issuer must match the discovery URL

# Shared discovery responses
DISCO_RESPONSE_NO_JWKS = {
    "issuer": ISSUER,
    "authorization_endpoint": "https://example.com/authorize",
    "token_endpoint": "https://example.com/token",
    "response_types_supported": ["code"],
    "subject_types_supported": ["public"],
    "id_token_signing_alg_values_supported": ["RS256"],
}

DISCO_RESPONSE_WITH_JWKS = {
    **DISCO_RESPONSE_NO_JWKS,
    "jwks_uri": "https://example.com/jwks",
}


# The trust scope of the default client and of any client built from a
# Config without a ca_bundle: the scope tests' cache entries are keyed under.
DEFAULT_TRUST_SCOPE = TrustScope()


def jwks_cache_key(
    jwks_uri: str, scope: TrustScope = DEFAULT_TRUST_SCOPE
) -> tuple[TrustScope, str]:
    """The JWKS cache key for *jwks_uri* fetched under *scope*."""
    return (scope, jwks_uri)


def disco_cache_key(
    issuer: str,
    policy: DiscoveryPolicy | None = None,
    scope: TrustScope = DEFAULT_TRUST_SCOPE,
) -> tuple[TrustScope, str, tuple]:
    """The discovery cache key for *issuer* under *policy* and *scope*."""
    policy = policy if policy is not None else DiscoveryPolicy()
    return (scope, issuer, policy.cache_key())


def generate_rsa_keypair() -> tuple[dict, bytes]:
    """Generate an RSA key pair and return (jwk_dict, pem_bytes)."""
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_key = private_key.public_key()
    pub_numbers = public_key.public_numbers()

    def _int_to_base64url(n: int, length: int) -> str:
        return base64.urlsafe_b64encode(n.to_bytes(length, "big")).rstrip(b"=").decode()

    key_dict = {
        "kty": "RSA",
        "kid": "test-key-1",
        "n": _int_to_base64url(pub_numbers.n, 256),
        "e": _int_to_base64url(pub_numbers.e, 3),
        "alg": "RS256",
        "use": "sig",
    }

    pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )

    return key_dict, pem


def sign_jwt(pem: bytes, claims: dict, headers: dict | None = None) -> str:
    """Sign a JWT with the given private key."""
    return pyjwt.encode(claims, pem, algorithm="RS256", headers=headers)


ACCESS_TOKEN_LIFETIME = 300


def sign_access_token(pem: bytes, claims: dict, headers: dict | None = None) -> str:
    """Sign an access token, adding ``iat`` (now) and ``exp`` when absent.

    ``validate_token`` requires both (RFC 9068 §2.2); tests that are about
    something else use this so the token is otherwise a valid access token.
    """
    now = int(time.time())
    timed = {"iat": now, "exp": now + ACCESS_TOKEN_LIFETIME, **claims}
    return sign_jwt(pem, timed, headers=headers)
