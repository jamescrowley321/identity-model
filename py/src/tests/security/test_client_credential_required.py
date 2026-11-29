"""Fail-closed control test: the client credentials grant never goes out unauthenticated.

``core.client_auth.apply_client_auth(..., require_credential=True)`` is how the
client credentials grant (RFC 6749 §4.4.2: the client MUST authenticate)
applies client authentication. A request that resolves to no credential must
raise ClientAuthMethodError (MISSING_CREDENTIAL) with a fixed message and leave
the form untouched. Without ``require_credential`` the public path stays.
"""

from dataclasses import dataclass

import pytest

from py_identity_model.core.client_auth import apply_client_auth
from py_identity_model.core.client_auth_method import ClientAuthMethod
from py_identity_model.core.models import MtlsClientAuth, PrivateKeyJwt
from py_identity_model.exceptions import (
    ClientAuthMethodError,
    ClientAuthMethodErrorReason,
)


@dataclass
class _Request:
    address: str = "https://op.example/token"
    client_id: str = "client-1"
    private_key_jwt: PrivateKeyJwt | None = None
    mtls: MtlsClientAuth | None = None
    client_auth_method: ClientAuthMethod | None = None


@pytest.mark.unit
@pytest.mark.parametrize(
    ("method", "secret", "expected_method", "credential", "message"),
    [
        (
            None,
            None,
            ClientAuthMethod.NONE,
            "client_secret, private_key_jwt or mtls",
            "client_auth_method 'none' requires client_secret, private_key_jwt or mtls",
        ),
        (
            ClientAuthMethod.NONE,
            "s3cret",
            ClientAuthMethod.NONE,
            "client_secret, private_key_jwt or mtls",
            "client_auth_method 'none' requires client_secret, private_key_jwt or mtls",
        ),
        (
            None,
            "",
            ClientAuthMethod.CLIENT_SECRET_BASIC,
            "client_secret",
            "client_auth_method 'client_secret_basic' requires client_secret",
        ),
    ],
    ids=["omitted", "explicit-none", "empty-secret"],
)
def test_no_credential_is_refused_with_a_fixed_message(
    method: ClientAuthMethod | None,
    secret: str | None,
    expected_method: ClientAuthMethod,
    credential: str,
    message: str,
) -> None:
    params: dict[str, str] = {"grant_type": "client_credentials"}
    with pytest.raises(ClientAuthMethodError) as exc:
        apply_client_auth(
            params,
            _Request(client_auth_method=method),
            client_secret=secret,
            require_credential=True,
        )

    assert (
        exc.value.reason,
        exc.value.method,
        exc.value.credential,
        str(exc.value),
    ) == (
        ClientAuthMethodErrorReason.MISSING_CREDENTIAL,
        expected_method,
        credential,
        message,
    )
    assert params == {"grant_type": "client_credentials"}


@pytest.mark.unit
def test_a_secret_satisfies_the_requirement() -> None:
    params: dict[str, str] = {"grant_type": "client_credentials"}
    auth = apply_client_auth(
        params, _Request(), client_secret="s3cret", require_credential=True
    )
    assert (params, auth) == (
        {"grant_type": "client_credentials"},
        ("client-1", "s3cret"),
    )


@pytest.mark.unit
@pytest.mark.parametrize(
    ("method", "secret"),
    [(None, None), (ClientAuthMethod.NONE, "s3cret")],
    ids=["omitted", "explicit-none"],
)
def test_without_the_requirement_a_public_request_is_built(
    method: ClientAuthMethod | None, secret: str | None
) -> None:
    params: dict[str, str] = {"grant_type": "authorization_code"}
    auth = apply_client_auth(
        params, _Request(client_auth_method=method), client_secret=secret
    )
    assert (params, auth) == (
        {"grant_type": "authorization_code", "client_id": "client-1"},
        None,
    )
