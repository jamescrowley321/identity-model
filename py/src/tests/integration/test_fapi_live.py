"""FAPI 2.0 client profile against a live provider, sync and async.

Covers what decides who can use an access token and what it is good for:

- the sender constraint, chosen apart from client authentication (FAPI 2.0
  Security Profile §5.3.3.1): a certificate-bound token for a
  ``private_key_jwt`` client (RFC 8705 §3), and a DPoP-bound token for an mTLS
  client (RFC 9449);
- ``authorization_details`` (RFC 9396), pushed as a form field and inside a
  signed request object.

They run against the HTTPS provider of the node-oidc fixture
(``infra/node-oidc-provider/tls-provider.js``). The refusals are the
provider's own: its UserInfo endpoint checks the binding, and its PAR endpoint
checks the authorization details types.
"""

from dataclasses import dataclass
import inspect
import secrets
import ssl
from typing import Any

import jwt as pyjwt
import pytest

import py_identity_model
from py_identity_model import (
    AuthorizationCodeTokenResponse,
    ClientAuthMethod,
    DPoPKey,
    DPoPSenderConstraint,
    FAPI2ClientProfile,
    MtlsClientAuth,
    MtlsSenderConstraint,
    PrivateKeyJwt,
    RequestObjectKey,
    TokenIntrospectionRequest,
    UserInfoRequest,
    aio,
    certificate_thumbprint_from_file,
    compute_jwk_thumbprint,
    generate_dpop_key,
    generate_pkce_pair,
    parse_authorize_callback_response,
    validate_authorize_callback_state,
)

from .conftest import AuthCodeFlowConfig, TlsProvider, complete_authorization
from .test_mtls import self_signed_cert
from .test_private_key_jwt import PKJWT_ALGORITHM, PKJWT_KID, PKJWT_PRIVATE_KEY


pytestmark = pytest.mark.integration

# Clients registered in infra/node-oidc-provider/tls-provider.js.
CERTIFICATE_BOUND_CLIENT_ID = "test-fapi-certificate-bound"
MTLS_DPOP_CLIENT_ID = "test-fapi-mtls-dpop"
RAR_CLIENT_ID = "test-fapi-rar"
REDIRECT_URI = "https://client.example/callback"

# The one type the fixture supports. The other members are the API's own.
AUTHORIZATION_DETAILS = [
    {
        "type": "payment_initiation",
        "actions": ["initiate", "status"],
        "instructedAmount": {"currency": "EUR", "amount": "123.50"},
    }
]


@dataclass(frozen=True)
class Library:
    """One of the library's two APIs, called the same way from a test."""

    api: Any
    http_client: Any

    async def call(self, function: str, *args: Any, **kwargs: Any) -> Any:
        operation = getattr(self.api, function)
        result = operation(*args, http_client=self.http_client, **kwargs)
        return await result if inspect.isawaitable(result) else result


@pytest.fixture(params=["sync", "async"])
async def library(request, tls_provider):
    config = tls_provider.http_config
    if request.param == "sync":
        with py_identity_model.HTTPClient(config=config) as client:
            yield Library(py_identity_model, client)
    else:
        async with aio.AsyncHTTPClient(config=config) as client:
            yield Library(aio, client)


@dataclass(frozen=True)
class Login:
    """A finished authorization code flow."""

    token: dict[str, Any]
    sub: str


def _private_key_jwt(provider: TlsProvider) -> PrivateKeyJwt:
    assert provider.discovery.issuer is not None
    return PrivateKeyJwt(
        private_key=PKJWT_PRIVATE_KEY,
        algorithm=PKJWT_ALGORITHM,
        kid=PKJWT_KID,
        issuer=provider.discovery.issuer,
    )


async def _log_in(
    library: Library,
    provider: TlsProvider,
    profile: FAPI2ClientProfile,
    *,
    dpop_key: DPoPKey | None = None,
    authorization_details: list[dict[str, Any]] | None = None,
) -> Login:
    """PAR, login and consent, code exchange, ID Token validation."""
    code_verifier, code_challenge = generate_pkce_pair()
    state, nonce = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
    pushed = await library.call(
        "push_authorization_request",
        profile.pushed_authorization_request(
            state=state,
            nonce=nonce,
            code_challenge=code_challenge,
            dpop_key=dpop_key,
            authorization_details=authorization_details,
        ),
    )
    assert pushed.is_successful is True, pushed.error

    callback = parse_authorize_callback_response(
        complete_authorization(
            profile.authorization_url(pushed.request_uri),
            REDIRECT_URI,
            AuthCodeFlowConfig(),
            verify=ssl.create_default_context(cafile=provider.http_config.ca_bundle),
        )
    )
    assert callback.is_successful is True, callback.error
    assert validate_authorize_callback_state(callback, state).is_valid is True
    assert profile.validate_callback_issuer(callback).is_valid is True
    assert callback.code is not None

    response: AuthorizationCodeTokenResponse = await library.call(
        "request_authorization_code_token",
        profile.authorization_code_token_request(
            code=callback.code, code_verifier=code_verifier, dpop_key=dpop_key
        ),
    )
    assert response.is_successful is True, response.error
    assert response.token is not None
    claims = await library.call(
        "validate_id_token",
        response.token["id_token"],
        profile.id_token_validation_config(),
        issuer=profile.issuer,
        nonce=nonce,
    )
    return Login(token=response.token, sub=claims["sub"])


async def _confirmation(
    library: Library, provider: TlsProvider, profile: FAPI2ClientProfile, login: Login
) -> dict[str, str]:
    """The issued token's ``cnf``, from introspection (the token is opaque)."""
    assert provider.discovery.introspection_endpoint is not None
    response = await library.call(
        "introspect_token",
        TokenIntrospectionRequest(
            address=provider.discovery.introspection_endpoint,
            client_id=profile.client_id,
            token=login.token["access_token"],
            private_key_jwt=profile.private_key_jwt,
            mtls=profile.mtls,
        ),
    )
    assert response.is_successful is True, response.error
    assert response.claims["active"] is True
    return response.claims["cnf"]


async def _userinfo(
    library: Library, provider: TlsProvider, login: Login, **proof: Any
) -> Any:
    assert provider.discovery.userinfo_endpoint is not None
    return await library.call(
        "get_userinfo",
        UserInfoRequest(
            address=provider.discovery.userinfo_endpoint,
            token=login.token["access_token"],
            expected_sub=login.sub,
            **proof,
        ),
    )


@pytest.fixture
def other_certificate(tmp_path) -> MtlsClientAuth:
    """A certificate the token is not bound to."""
    certificate, private_key = self_signed_cert()
    certificate_path = tmp_path / "other.crt"
    private_key_path = tmp_path / "other.key"
    certificate_path.write_bytes(certificate)
    private_key_path.write_bytes(private_key)
    return MtlsClientAuth(
        certificate_path=str(certificate_path), private_key_path=str(private_key_path)
    )


async def test_private_key_jwt_client_gets_a_certificate_bound_token(
    library, tls_provider, other_certificate
):
    profile = FAPI2ClientProfile(
        discovery=tls_provider.discovery,
        client_id=CERTIFICATE_BOUND_CLIENT_ID,
        redirect_uri=REDIRECT_URI,
        client_auth=_private_key_jwt(tls_provider),
        sender_constraint=MtlsSenderConstraint(
            certificate_path=tls_provider.certificate_path,
            private_key_path=tls_provider.private_key_path,
        ),
    )

    login = await _log_in(library, tls_provider, profile)

    assert await _confirmation(library, tls_provider, profile, login) == {
        "x5t#S256": certificate_thumbprint_from_file(tls_provider.certificate_path)
    }
    refused = await _userinfo(library, tls_provider, login, mtls=other_certificate)
    assert refused.is_successful is False
    assert "invalid_token" in refused.error
    accepted = await _userinfo(
        library, tls_provider, login, mtls=profile.binding_certificate
    )
    assert accepted.is_successful is True, accepted.error


async def test_mtls_client_gets_a_dpop_bound_token(library, tls_provider):
    profile = FAPI2ClientProfile(
        discovery=tls_provider.discovery,
        client_id=MTLS_DPOP_CLIENT_ID,
        redirect_uri=REDIRECT_URI,
        client_auth=MtlsClientAuth(
            certificate_path=tls_provider.certificate_path,
            private_key_path=tls_provider.private_key_path,
            auth_method=ClientAuthMethod.SELF_SIGNED_TLS_CLIENT_AUTH,
        ),
        sender_constraint=DPoPSenderConstraint(),
    )
    dpop_key = generate_dpop_key()

    login = await _log_in(library, tls_provider, profile, dpop_key=dpop_key)

    assert login.token["token_type"] == "DPoP"
    assert await _confirmation(library, tls_provider, profile, login) == {
        "jkt": compute_jwk_thumbprint(dpop_key.public_jwk)
    }
    refused = await _userinfo(
        library, tls_provider, login, dpop_key=generate_dpop_key()
    )
    assert refused.is_successful is False
    assert "invalid_token" in refused.error
    accepted = await _userinfo(library, tls_provider, login, dpop_key=dpop_key)
    assert accepted.is_successful is True, accepted.error


@pytest.fixture(params=["form field", "signed request object"])
def rar_profile(request, tls_provider) -> FAPI2ClientProfile:
    signed = request.param == "signed request object"
    return FAPI2ClientProfile(
        discovery=tls_provider.discovery,
        client_id=RAR_CLIENT_ID,
        redirect_uri=REDIRECT_URI,
        client_auth=_private_key_jwt(tls_provider),
        request_object_key=(
            RequestObjectKey(
                private_key=PKJWT_PRIVATE_KEY, algorithm=PKJWT_ALGORITHM, kid=PKJWT_KID
            )
            if signed
            else None
        ),
    )


async def test_authorization_details_reach_the_provider(
    library, tls_provider, rar_profile
):
    login = await _log_in(
        library,
        tls_provider,
        rar_profile,
        dpop_key=generate_dpop_key(),
        authorization_details=AUTHORIZATION_DETAILS,
    )

    # Granted as requested, in the token response and in the access token
    # (RFC 9396 §7 and §9.1).
    assert login.token["authorization_details"] == AUTHORIZATION_DETAILS
    claims = pyjwt.decode(
        login.token["access_token"], options={"verify_signature": False}
    )
    assert claims["authorization_details"] == AUTHORIZATION_DETAILS


async def test_unknown_authorization_details_type_is_refused(library, rar_profile):
    _, code_challenge = generate_pkce_pair()

    pushed = await library.call(
        "push_authorization_request",
        rar_profile.pushed_authorization_request(
            state=secrets.token_urlsafe(32),
            code_challenge=code_challenge,
            dpop_key=generate_dpop_key(),
            authorization_details=[{"type": "unknown_to_the_provider"}],
        ),
    )

    assert pushed.is_successful is False
    # RFC 9396 §5.
    assert "invalid_authorization_details" in pushed.error
