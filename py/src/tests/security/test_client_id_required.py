"""Fail-closed control test: an empty client_id is never sent.

``core.client_auth.apply_client_auth`` is the one place every
client-authenticating request passes before it is sent. An empty client_id
identifies no client (RFC 6749 §2.3.1) and a parameter sent without a value
counts as omitted (§3.2), so it must raise InvalidArgumentError (MISSING), with
a fixed message naming the parameter and the RFC, and leave the form untouched
whatever the method.
"""

from dataclasses import dataclass

import pytest

from py_identity_model.core.client_auth import apply_client_auth
from py_identity_model.core.client_auth_method import ClientAuthMethod
from py_identity_model.core.models import MtlsClientAuth, PrivateKeyJwt
from py_identity_model.exceptions import InvalidArgumentError, InvalidArgumentKind


@dataclass
class _Request:
    address: str = "https://op.example/token"
    client_id: str = ""
    private_key_jwt: PrivateKeyJwt | None = None
    mtls: MtlsClientAuth | None = None
    client_auth_method: ClientAuthMethod | None = None


@pytest.mark.unit
@pytest.mark.parametrize(
    ("method", "secret"),
    [
        (None, "s3cret"),
        (None, None),
        (ClientAuthMethod.CLIENT_SECRET_BASIC, "s3cret"),
        (ClientAuthMethod.CLIENT_SECRET_POST, "s3cret"),
        (ClientAuthMethod.NONE, None),
    ],
    ids=["default-secret", "default-public", "basic", "post", "none"],
)
def test_empty_client_id_is_refused_with_a_fixed_message(
    method: ClientAuthMethod | None, secret: str | None
) -> None:
    params: dict[str, str] = {"grant_type": "client_credentials"}
    with pytest.raises(InvalidArgumentError) as exc:
        apply_client_auth(
            params, _Request(client_auth_method=method), client_secret=secret
        )

    assert (exc.value.argument, exc.value.kind, str(exc.value)) == (
        "client_id",
        InvalidArgumentKind.MISSING,
        "client_id must not be empty (RFC 6749 §2.3.1)",
    )
    assert params == {"grant_type": "client_credentials"}
