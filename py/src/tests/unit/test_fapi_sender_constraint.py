"""``FAPI2ClientProfile.sender_constraint``: token binding apart from client auth.

FAPI 2.0 Security Profile §5.3.3.1 lets a client authenticate with
``private_key_jwt`` or mTLS and, separately, bind its tokens with DPoP or mTLS.
"""

import asyncio
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from ipaddress import ip_address
import json
from pathlib import Path
import ssl
from threading import Thread
from typing import Any
from urllib.parse import parse_qs

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
)
from cryptography.x509.oid import NameOID
import pytest

from py_identity_model import (
    AuthorizationCodeTokenRequest,
    DPoPSenderConstraint,
    FAPI2ClientProfile,
    FAPIProfileError,
    FAPIViolationCode,
    HTTPClient,
    HTTPConfig,
    MtlsClientAuth,
    MtlsSenderConstraint,
    PushedAuthorizationRequest,
    RefreshTokenRequest,
    SignedPushedAuthorizationRequest,
    TokenErrorKind,
    push_authorization_request,
    refresh_token,
    request_authorization_code_token,
)
from py_identity_model.aio import (
    AsyncHTTPClient,
)
from py_identity_model.aio import (
    push_authorization_request as async_push_authorization_request,
)
from py_identity_model.aio import (
    refresh_token as async_refresh_token,
)
from py_identity_model.aio import (
    request_authorization_code_token as async_request_authorization_code_token,
)
from py_identity_model.core.token_binding import TokenBinding

from .test_fapi_profile import (
    CLIENT_ID,
    DPOP_KEY,
    MTLS_PAR_ENDPOINT,
    MTLS_TOKEN_ENDPOINT,
    PAR_ENDPOINT,
    REDIRECT_URI,
    RS256_DPOP_KEY,
    TOKEN_ENDPOINT,
    _discovery,
    _mtls,
    _par,
    _pkj,
    _profile,
    _profile_from,
    _request_object_key,
)


# The same files as ``_mtls()``: one TLS connection presents one certificate.
CERTIFICATE = MtlsSenderConstraint(
    certificate_path="client.pem", private_key_path="client.key"
)
BOUND_CERTIFICATE = MtlsClientAuth(
    certificate_path="client.pem", private_key_path="client.key"
)


def _jwt_with_mtls_tokens(**kwargs: Any) -> FAPI2ClientProfile:
    return _profile(client_auth=_pkj(), sender_constraint=CERTIFICATE, **kwargs)


def _mtls_with_dpop_tokens(**kwargs: Any) -> FAPI2ClientProfile:
    return _profile(
        client_auth=_mtls(), sender_constraint=DPoPSenderConstraint(), **kwargs
    )


def _build_all(profile: FAPI2ClientProfile, dpop_key: Any) -> dict[str, Callable]:
    return {
        "par": lambda: profile.pushed_authorization_request(
            state="state", code_challenge="challenge", nonce="nonce", dpop_key=dpop_key
        ),
        "token": lambda: profile.authorization_code_token_request(
            code="code", code_verifier="verifier", dpop_key=dpop_key
        ),
        "refresh": lambda: profile.refresh_token_request(
            refresh_token="rt", dpop_key=dpop_key
        ),
    }


def _codes(build: Callable[[], object]) -> list[FAPIViolationCode]:
    with pytest.raises(FAPIProfileError) as exc_info:
        build()
    return exc_info.value.codes


BUILDERS = ["par", "token", "refresh"]


@pytest.mark.unit
class TestDerivedDefault:
    """Unset, or set to what the client auth implies: the requests are the same."""

    @pytest.mark.parametrize("builder", BUILDERS)
    @pytest.mark.parametrize(
        ("client_auth", "constraint", "dpop_key"),
        [(_pkj(), DPoPSenderConstraint(), DPOP_KEY), (_mtls(), CERTIFICATE, None)],
        ids=["private_key_jwt-dpop", "mtls-mtls"],
    )
    def test_explicit_matches_derived(self, client_auth, constraint, dpop_key, builder):
        derived = _profile(client_auth=client_auth)
        explicit = _profile(client_auth=client_auth, sender_constraint=constraint)
        assert (
            _build_all(explicit, dpop_key)[builder]()
            == _build_all(derived, dpop_key)[builder]()
        )

    def test_binding_certificate(self):
        assert _profile().binding_certificate is None
        assert _profile(client_auth=_mtls()).binding_certificate == _mtls()


@pytest.mark.unit
class TestPrivateKeyJwtWithMtlsBoundTokens:
    def test_binding_certificate(self):
        profile = _jwt_with_mtls_tokens()
        assert profile.binding_certificate == BOUND_CERTIFICATE
        assert profile.private_key_jwt == _pkj()
        assert profile.mtls is None

    def test_password_reaches_the_certificate(self):
        constraint = MtlsSenderConstraint(
            certificate_path="client.pem",
            private_key_path="client.key",
            password="key-password",
        )
        profile = _profile(sender_constraint=constraint)
        assert profile.binding_certificate == MtlsClientAuth(
            certificate_path="client.pem",
            private_key_path="client.key",
            password="key-password",
        )

    def test_par_is_plain(self):
        """RFC 8705 §5: the alias is for a client doing mutual TLS there."""
        request = _build_all(_jwt_with_mtls_tokens(), None)["par"]()
        assert request == _par(dpop_key=None)

    def test_signed_par_is_plain(self):
        profile = _jwt_with_mtls_tokens(request_object_key=_request_object_key())
        request = _build_all(profile, None)["par"]()
        assert isinstance(request, SignedPushedAuthorizationRequest)
        assert request.address == PAR_ENDPOINT
        assert request.private_key_jwt == _pkj()
        assert (request.mtls, request.dpop_key) == (None, None)

    def test_token_request(self):
        assert _build_all(_jwt_with_mtls_tokens(), None)["token"]() == (
            AuthorizationCodeTokenRequest(
                address=MTLS_TOKEN_ENDPOINT,
                client_id=CLIENT_ID,
                code="code",
                redirect_uri=REDIRECT_URI,
                code_verifier="verifier",
                private_key_jwt=_pkj(),
                mtls=BOUND_CERTIFICATE,
            )
        )

    def test_refresh_request(self):
        assert _build_all(_jwt_with_mtls_tokens(), None)["refresh"]() == (
            RefreshTokenRequest(
                address=MTLS_TOKEN_ENDPOINT,
                client_id=CLIENT_ID,
                refresh_token="rt",
                private_key_jwt=_pkj(),
                mtls=BOUND_CERTIFICATE,
            )
        )

    @pytest.mark.parametrize("builder", BUILDERS)
    def test_dpop_key_refused(self, builder):
        build = _build_all(_jwt_with_mtls_tokens(), DPOP_KEY)[builder]
        assert _codes(build) == [FAPIViolationCode.MTLS_WITH_DPOP]

    def test_par_parameters_still_checked(self):
        profile = _jwt_with_mtls_tokens()
        assert _codes(
            lambda: profile.pushed_authorization_request(
                state="state", code_challenge="", nonce="n" * 65
            )
        ) == [
            FAPIViolationCode.PKCE_CHALLENGE_MISSING,
            FAPIViolationCode.NONCE_TOO_LONG,
        ]

    def test_no_alias_uses_the_token_endpoint(self):
        profile = _profile_from(
            _discovery(mtls_endpoint_aliases=None), sender_constraint=CERTIFICATE
        )
        assert profile.token_endpoint == TOKEN_ENDPOINT


@pytest.mark.unit
class TestMtlsClientAuthWithDPoPBoundTokens:
    def test_binding_certificate(self):
        profile = _mtls_with_dpop_tokens()
        assert profile.binding_certificate is None
        assert profile.mtls == _mtls()

    def test_par(self):
        request = _build_all(_mtls_with_dpop_tokens(), DPOP_KEY)["par"]()
        assert isinstance(request, PushedAuthorizationRequest)
        assert request == _par(
            address=MTLS_PAR_ENDPOINT, private_key_jwt=None, mtls=_mtls()
        )

    def test_token_request(self):
        assert _build_all(_mtls_with_dpop_tokens(), DPOP_KEY)["token"]() == (
            AuthorizationCodeTokenRequest(
                address=MTLS_TOKEN_ENDPOINT,
                client_id=CLIENT_ID,
                code="code",
                redirect_uri=REDIRECT_URI,
                code_verifier="verifier",
                mtls=_mtls(),
                dpop_key=DPOP_KEY,
                require_dpop_token_type=True,
            )
        )

    def test_refresh_request(self):
        assert _build_all(_mtls_with_dpop_tokens(), DPOP_KEY)["refresh"]() == (
            RefreshTokenRequest(
                address=MTLS_TOKEN_ENDPOINT,
                client_id=CLIENT_ID,
                refresh_token="rt",
                mtls=_mtls(),
                dpop_key=DPOP_KEY,
                require_dpop_token_type=True,
            )
        )

    @pytest.mark.parametrize("builder", BUILDERS)
    def test_missing_dpop_key_refused(self, builder):
        """The client certificate authenticates here; it binds nothing."""
        build = _build_all(_mtls_with_dpop_tokens(), None)[builder]
        assert _codes(build) == [FAPIViolationCode.SENDER_CONSTRAINT_MISSING]

    @pytest.mark.parametrize("builder", BUILDERS)
    def test_non_fapi_dpop_algorithm_refused(self, builder):
        build = _build_all(_mtls_with_dpop_tokens(), RS256_DPOP_KEY)[builder]
        assert _codes(build) == [FAPIViolationCode.ALGORITHM_NOT_ALLOWED]

    @pytest.mark.parametrize("builder", BUILDERS)
    def test_unadvertised_dpop_algorithm_refused(self, builder):
        profile = _profile_from(
            _discovery(dpop_signing_alg_values_supported=["PS256"]),
            client_auth=_mtls(),
            sender_constraint=DPoPSenderConstraint(),
        )
        build = _build_all(profile, DPOP_KEY)[builder]
        assert _codes(build) == [FAPIViolationCode.SERVER_DPOP_ALG_UNSUPPORTED]


NO_DPOP: dict[str, Any] = {"dpop_signing_alg_values_supported": None}
NO_BOUND_TOKENS: dict[str, Any] = {"tls_client_certificate_bound_access_tokens": None}


@pytest.mark.unit
class TestServerSupport:
    """The server must offer the chosen binding, and only that one."""

    def test_dpop_not_advertised_refused(self):
        with pytest.raises(FAPIProfileError) as exc_info:
            _profile_from(
                _discovery(**NO_DPOP),
                client_auth=_mtls(),
                sender_constraint=DPoPSenderConstraint(),
            )
        assert exc_info.value.codes == [FAPIViolationCode.SERVER_DPOP_ALG_UNSUPPORTED]
        assert "private_key_jwt" not in str(exc_info.value)

    def test_certificate_bound_tokens_not_advertised_refused(self):
        with pytest.raises(FAPIProfileError) as exc_info:
            _profile_from(_discovery(**NO_BOUND_TOKENS), sender_constraint=CERTIFICATE)
        assert exc_info.value.codes == [
            FAPIViolationCode.SERVER_SENDER_CONSTRAINT_UNSUPPORTED
        ]
        assert "mTLS client" not in str(exc_info.value)

    def test_mtls_auth_with_dpop_needs_no_certificate_bound_tokens(self):
        profile = _profile_from(
            _discovery(**NO_BOUND_TOKENS),
            client_auth=_mtls(),
            sender_constraint=DPoPSenderConstraint(),
        )
        assert profile.binding_certificate is None

    def test_private_key_jwt_with_mtls_needs_no_dpop_or_mtls_auth(self):
        profile = _profile_from(
            _discovery(
                **NO_DPOP, token_endpoint_auth_methods_supported=["private_key_jwt"]
            ),
            sender_constraint=CERTIFICATE,
        )
        assert profile.binding_certificate == BOUND_CERTIFICATE


@pytest.mark.unit
class TestInvalidConstraint:
    @pytest.mark.parametrize(
        "value",
        ["", False, "dpop", TokenBinding.NONE, TokenBinding.DPOP, DPOP_KEY, _mtls()],
        ids=lambda v: type(v).__name__ + str(getattr(v, "value", "")),
    )
    def test_wrong_type_refused(self, value):
        assert _codes(lambda: _profile(sender_constraint=value)) == [
            FAPIViolationCode.SENDER_CONSTRAINT_TYPE_INVALID
        ]

    @pytest.mark.parametrize(
        "change",
        [
            {"certificate_path": "other.pem"},
            {"private_key_path": "other.key"},
            {"password": "other"},
        ],
        ids=lambda c: next(iter(c)),
    )
    def test_second_certificate_refused(self, change):
        """One TLS connection presents one certificate."""
        fields: dict[str, Any] = {
            "certificate_path": "client.pem",
            "private_key_path": "client.key",
            **change,
        }
        constraint = MtlsSenderConstraint(**fields)
        assert _codes(
            lambda: _profile(client_auth=_mtls(), sender_constraint=constraint)
        ) == [FAPIViolationCode.SENDER_CONSTRAINT_CERTIFICATE_MISMATCH]

    def test_repr_hides_the_key_path_and_password(self):
        constraint = MtlsSenderConstraint(
            certificate_path="client.pem",
            private_key_path="secret-path.key",
            password="key-password",
        )
        assert repr(constraint) == "MtlsSenderConstraint(certificate_path='client.pem')"


# --- On the wire: respx cannot do a TLS handshake, so this uses a real server.


@dataclass(frozen=True)
class _Seen:
    path: str
    certificate: bytes | None
    form: dict[str, list[str]]
    dpop: bool


@dataclass
class _Server:
    base: str
    ca_bundle: str
    client_auth: MtlsClientAuth
    client_certificate: bytes
    seen: list[_Seen] = field(default_factory=list)
    token_type: str = "Bearer"

    def discovery(self) -> Any:
        return _discovery(
            token_endpoint=f"{self.base}/token",
            pushed_authorization_request_endpoint=f"{self.base}/par",
            mtls_endpoint_aliases={
                "token_endpoint": f"{self.base}/mtls/token",
                "pushed_authorization_request_endpoint": f"{self.base}/mtls/par",
            },
        )


def _write_certificate(directory: Path, name: str) -> tuple[str, str, bytes]:
    """A self-signed certificate; returns its path, its key's path and its DER."""
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = datetime.now(UTC)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False
        )
        .add_extension(
            x509.SubjectAlternativeName([x509.IPAddress(ip_address("127.0.0.1"))]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    certificate_path = directory / f"{name}.pem"
    key_path = directory / f"{name}.key"
    certificate_path.write_bytes(certificate.public_bytes(Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
    )
    return (
        str(certificate_path),
        str(key_path),
        certificate.public_bytes(Encoding.DER),
    )


@pytest.fixture
def server(tmp_path: Path) -> Iterator[_Server]:
    """An authorization server that records the certificate each request brings."""
    server_certificate, server_key, _ = _write_certificate(tmp_path, "server")
    client_certificate, client_key, client_der = _write_certificate(tmp_path, "client")

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            assert isinstance(self.connection, ssl.SSLSocket)
            body = self.rfile.read(int(self.headers["Content-Length"])).decode()
            state.seen.append(
                _Seen(
                    path=self.path,
                    certificate=self.connection.getpeercert(binary_form=True),
                    form=parse_qs(body),
                    dpop="DPoP" in self.headers,
                )
            )
            is_par = self.path.endswith("/par")
            payload = json.dumps(
                {"request_uri": "urn:example:1", "expires_in": 60}
                if is_par
                else {"access_token": "at", "token_type": state.token_type}
            ).encode()
            self.send_response(201 if is_par else 200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_request(self, code: object = "-", size: object = "-") -> None:
            """Keep the test output quiet."""

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(server_certificate, server_key)
    context.load_verify_locations(client_certificate)
    context.verify_mode = ssl.CERT_OPTIONAL
    httpd.socket = context.wrap_socket(httpd.socket, server_side=True)
    state = _Server(
        base=f"https://127.0.0.1:{httpd.server_port}",
        ca_bundle=server_certificate,
        client_auth=MtlsClientAuth(
            certificate_path=client_certificate, private_key_path=client_key
        ),
        client_certificate=client_der,
    )
    thread = Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    yield state
    httpd.shutdown()
    httpd.server_close()
    thread.join()


def _send_sync(requests: dict[str, Callable], ca_bundle: str) -> list[Any]:
    with HTTPClient(config=HTTPConfig(ca_bundle=ca_bundle)) as client:
        return [
            push_authorization_request(requests["par"](), http_client=client),
            request_authorization_code_token(requests["token"](), http_client=client),
            refresh_token(requests["refresh"](), http_client=client),
        ]


def _send_async(requests: dict[str, Callable], ca_bundle: str) -> list[Any]:
    async def send() -> list[Any]:
        async with AsyncHTTPClient(config=HTTPConfig(ca_bundle=ca_bundle)) as client:
            return [
                await async_push_authorization_request(
                    requests["par"](), http_client=client
                ),
                await async_request_authorization_code_token(
                    requests["token"](), http_client=client
                ),
                await async_refresh_token(requests["refresh"](), http_client=client),
            ]

    return asyncio.run(send())


@pytest.mark.unit
@pytest.mark.parametrize("send", [_send_sync, _send_async], ids=["sync", "async"])
class TestOnTheWire:
    def test_private_key_jwt_with_mtls_bound_tokens(self, server, send):
        certificate = server.client_auth
        profile = _profile_from(
            server.discovery(),
            sender_constraint=MtlsSenderConstraint(
                certificate_path=certificate.certificate_path,
                private_key_path=certificate.private_key_path,
            ),
        )
        responses = send(_build_all(profile, None), server.ca_bundle)

        assert [r.is_successful for r in responses] == [True, True, True]
        assert [(s.path, s.certificate, s.dpop) for s in server.seen] == [
            ("/par", None, False),
            ("/mtls/token", server.client_certificate, False),
            ("/mtls/token", server.client_certificate, False),
        ]
        assert ["client_assertion" in s.form for s in server.seen] == [True] * 3

    def test_mtls_client_auth_with_dpop_bound_tokens(self, server, send):
        server.token_type = "DPoP"
        profile = _profile_from(
            server.discovery(),
            client_auth=server.client_auth,
            sender_constraint=DPoPSenderConstraint(),
        )
        responses = send(_build_all(profile, DPOP_KEY), server.ca_bundle)

        assert [r.is_successful for r in responses] == [True, True, True]
        assert [(s.path, s.certificate, s.dpop) for s in server.seen] == [
            ("/mtls/par", server.client_certificate, True),
            ("/mtls/token", server.client_certificate, True),
            ("/mtls/token", server.client_certificate, True),
        ]
        assert ["client_assertion" in s.form for s in server.seen] == [False] * 3

    def test_mtls_client_auth_with_dpop_refuses_a_bearer_token(self, server, send):
        profile = _profile_from(
            server.discovery(),
            client_auth=server.client_auth,
            sender_constraint=DPoPSenderConstraint(),
        )
        responses = send(_build_all(profile, DPOP_KEY), server.ca_bundle)
        _, token, refreshed = responses
        assert (token.error_kind, refreshed.error_kind) == (
            TokenErrorKind.DPOP_TOKEN_TYPE_MISMATCH,
            TokenErrorKind.DPOP_TOKEN_TYPE_MISMATCH,
        )
