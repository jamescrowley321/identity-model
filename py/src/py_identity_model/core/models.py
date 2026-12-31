"""
Shared data models for py-identity-model.

This module contains all dataclasses and models used by both sync and async implementations.
"""

from __future__ import annotations

from base64 import urlsafe_b64decode
from dataclasses import dataclass, field, fields
from enum import Enum
import json
from typing import TYPE_CHECKING, Any, ClassVar

from ..exceptions import (
    ClientAuthMethodError,
    ClientAuthMethodErrorReason,
    ConfigurationException,
    FailedResponseAccessError,
    InvalidArgumentError,
    InvalidArgumentKind,
    SuccessfulResponseAccessError,
)
from .authorization_details import normalize_authorization_details
from .client_auth_method import ClientAuthMethod
from .token_binding import TokenBinding


if TYPE_CHECKING:
    from collections.abc import Callable, Mapping, Sequence

    from .discovery_policy import DiscoveryPolicy
    from .dpop import DPoPKey
    from .dpop_verify import DPoPVerificationOptions


REQUIRED_DPOP_WITHOUT_OPTIONS_MESSAGE = (
    "required_binding=DPOP needs dpop=DPoPVerificationOptions(replay_cache=...); "
    "without it every token is refused (RFC 9449 §11.1)"
)


# ============================================================================
# Guarded Response Mixin
# ============================================================================


class _GuardedResponseMixin:
    """Mixin that guards field access based on response success state.

    Subclasses declare _guarded_fields as a frozenset of field names.
    Accessing a guarded field when is_successful is False raises
    FailedResponseAccessError with the original error message.
    Accessing 'error' when is_successful is True raises
    SuccessfulResponseAccessError.
    """

    _guarded_fields: ClassVar[frozenset[str]] = frozenset()

    _error_fields: ClassVar[frozenset[str]] = frozenset({"error", "error_description"})

    def __getattribute__(self, name: str):
        guarded = object.__getattribute__(self, "_guarded_fields")
        if name in guarded:
            is_successful = object.__getattribute__(self, "is_successful")
            if not is_successful:
                error = object.__getattribute__(self, "error")
                raise FailedResponseAccessError(name, error)
        elif name in object.__getattribute__(self, "_error_fields"):
            is_successful = object.__getattribute__(self, "is_successful")
            if is_successful:
                raise SuccessfulResponseAccessError(name)
        return object.__getattribute__(self, name)


# ============================================================================
# Base Request / Response Classes
# ============================================================================


def _require_value(request: object, name: str, value: str) -> None:
    """Refuse an empty required request field with a typed configuration error.

    RFC 6749 §3.2: a parameter sent without a value is treated as omitted, so
    an empty REQUIRED field is a missing one, raised before any request.
    """
    if not value:
        raise InvalidArgumentError(
            name,
            InvalidArgumentKind.MISSING,
            f"{type(request).__name__}.{name} must not be empty",
        )


@dataclass(frozen=True, kw_only=True)
class BaseRequest:
    """Base class for all API requests.

    Every request targets an endpoint URL via the *address* field.
    Subclasses add endpoint-specific parameters.
    """

    address: str


@dataclass(frozen=True, kw_only=True, repr=False, eq=False)
class BaseResponse(_GuardedResponseMixin):
    """Base class for all API responses with success/error state.

    Inherits field-access guarding from ``_GuardedResponseMixin``.
    Subclasses override ``_guarded_fields`` and add data fields.
    Check ``is_successful`` before accessing data or error fields.

    .. note::

       ``dataclasses.asdict()`` and ``astuple()`` trigger the field-access
       guards and will raise.  Use ``vars(response)`` instead for dict
       conversion.
    """

    _guarded_fields: ClassVar[frozenset[str]] = frozenset()
    _secret_fields: ClassVar[frozenset[str]] = frozenset()

    is_successful: bool
    error: str | None = None

    __hash__ = None  # type: ignore[assignment]  # fields hold dicts and lists

    def __repr__(self) -> str:
        """Safe repr that bypasses field-access guards and redacts secrets."""
        cls_name = type(self).__name__
        parts: list[str] = []
        for f in fields(self):
            val = object.__getattribute__(self, f.name)
            if f.name in self._secret_fields and val is not None:
                parts.append(f"{f.name}='[REDACTED]'")
            else:
                parts.append(f"{f.name}={val!r}")
        return f"{cls_name}({', '.join(parts)})"

    def __eq__(self, other: object) -> bool:
        """Safe equality that bypasses field-access guards."""
        if type(self) is not type(other):
            return NotImplemented
        return self.__dict__ == other.__dict__


# ============================================================================
# JSON Web Key (JWK) Models - RFC 7517
# ============================================================================


class JsonWebKeyParameterNames(Enum):
    """Parameter names as defined in RFC 7517"""

    # Required for all keys
    KTY = "kty"

    # Optional for all keys
    USE = "use"
    KEY_OPS = "key_ops"
    ALG = "alg"
    KID = "kid"

    # Optional JWK parameters
    X5U = "x5u"
    X5C = "x5c"
    X5T = "x5t"
    X5T_S256 = "x5t#S256"

    # Parameters for Elliptic Curve Keys
    CRV = "crv"
    X = "x"
    Y = "y"
    D = "d"

    # Parameters for RSA Keys
    N = "n"
    E = "e"
    P = "p"
    Q = "q"
    DP = "dp"
    DQ = "dq"
    QI = "qi"
    OTH = "oth"

    # Parameters for Symmetric Keys
    K = "k"

    def __str__(self) -> str:
        """Return the string value of the enum"""
        return self.value


class JsonWebAlgorithmsKeyTypes(Enum):
    EllipticCurve = "EC"
    RSA = "RSA"
    Octet = "oct"


@dataclass(frozen=True, kw_only=True)
class JsonWebKey:
    """
    A JSON Web Key (JWK) as defined in RFC 7517.
    The 'kty' (key type) parameter is required for all key types.
    Other parameters are required based on the key type.
    """

    # Required parameter for all keys
    kty: str

    # Optional parameters for all keys
    use: str | None = None
    key_ops: list[str] | None = None
    alg: str | None = None
    kid: str | None = None

    # Optional JWK parameters
    x5u: str | None = None
    x5c: list[str] | None = None
    x5t: str | None = None
    x5t_s256: str | None = None

    # Parameters for Elliptic Curve Keys
    crv: str | None = None
    x: str | None = None
    y: str | None = None
    d: str | None = None  # Private key

    # Parameters for RSA Keys
    n: str | None = None  # Modulus
    e: str | None = None  # Exponent
    # RSA Private key parameters
    p: str | None = None
    q: str | None = None
    dp: str | None = None
    dq: str | None = None
    qi: str | None = None
    oth: list[dict[str, str]] | None = None

    # Parameters for Symmetric Keys
    k: str | None = None

    def __post_init__(self):
        """Validate the JWK after initialization"""
        # An empty ``kid`` or ``use`` means the member is absent.
        if self.kid == "":
            object.__setattr__(self, "kid", None)
        if self.use == "":
            object.__setattr__(self, "use", None)
        if not self.kty:
            raise ConfigurationException(
                "The 'kty' (Key Type) parameter is required",
            )

        self._validate_key_parameters()

    def _validate_ec_key(self):
        """Validate EC key parameters per RFC 7518"""
        if not all([self.crv, self.x, self.y]):
            raise ConfigurationException(
                "EC keys require 'crv', 'x', and 'y' parameters",
            )

        valid_curves = ["P-256", "P-384", "P-521", "secp256k1"]
        if self.crv not in valid_curves:
            raise ConfigurationException(
                f"Unsupported curve: {self.crv}. Supported curves: {valid_curves}",
            )

    def _validate_rsa_key(self):
        """Validate RSA key parameters"""
        if not all([self.n, self.e]):
            raise ConfigurationException(
                "RSA keys require 'n' and 'e' parameters",
            )

    def _validate_symmetric_key(self):
        """Validate symmetric key parameters"""
        if self.k is None:
            raise ConfigurationException(
                "Symmetric keys require 'k' parameter",
            )

    def _validate_use_parameter(self):
        """Validate 'use' parameter per RFC 7517 Section 4.2.

        Any string is accepted: ``sig`` marks a signing key, and any other
        value (``enc``, a URI, or an unregistered value) marks a key that
        never verifies a signature (see ``is_signing_key``).
        """
        if self.use is not None and not isinstance(self.use, str):
            raise ConfigurationException(
                f"Invalid 'use' parameter: {self.use!r}. Must be a string",
            )

    def _validate_key_ops_parameter(self):
        """Validate 'key_ops' parameter per RFC 7517 Section 4.3.

        Unregistered operation values are accepted (§4.3 allows them); only
        a value that is not a list of strings is rejected.
        """
        if self.key_ops is None:
            return
        if not isinstance(self.key_ops, list) or not all(
            isinstance(op, str) for op in self.key_ops
        ):
            raise ConfigurationException(
                f"Invalid 'key_ops' parameter: {self.key_ops!r}. "
                "Must be a list of strings",
            )

    def _validate_key_parameters(self):
        """Validate required parameters based on the key type"""
        # Validate key type specific parameters
        if self.kty == "EC":
            self._validate_ec_key()
        elif self.kty == "RSA":
            self._validate_rsa_key()
        elif self.kty == "oct":
            self._validate_symmetric_key()

        # Validate 'use' and 'key_ops' parameters
        self._validate_use_parameter()
        self._validate_key_ops_parameter()
        # RFC 7517 §4.3 says 'use' and 'key_ops' SHOULD NOT be used together;
        # a key carrying both is accepted.

    @classmethod
    def from_json(cls, json_str: str) -> JsonWebKey:
        """Create a JWK from a JSON string"""
        if not json_str or not json_str.strip():
            raise ConfigurationException("JSON string cannot be empty")

        try:
            data = json.loads(json_str)

            # Validate that the parsed JSON is a dictionary
            if not isinstance(data, dict):
                raise ConfigurationException(
                    "Invalid JWK format: JSON must be an object, not a "
                    + type(data).__name__,
                )

            # Dynamically get valid field names from the JsonWebKey dataclass
            valid_fields = {field.name for field in fields(cls)}

            # Map JWK parameter names to Python field names
            mapped_data: dict[str, Any] = {}
            for k, v in data.items():
                if k == JsonWebKeyParameterNames.X5T_S256.value:
                    mapped_data["x5t_s256"] = v
                elif k == "key_ops" and isinstance(v, str):
                    # Ensure key_ops is a list
                    mapped_data[k] = [v]
                elif k == "x5c" and isinstance(v, str):
                    # Ensure x5c is a list
                    mapped_data[k] = [v]
                elif k == "oth" and isinstance(v, str):
                    # Ensure oth is a list (though a string oth is unusual)
                    mapped_data[k] = [
                        {"r": v},
                    ]  # Convert to expected dict format
                else:
                    mapped_data[k] = v

            # Filter to only include valid fields
            filtered_data = {k: v for k, v in mapped_data.items() if k in valid_fields}

            return cls(**filtered_data)
        except json.JSONDecodeError as e:
            raise ConfigurationException("Invalid JSON format") from e
        except (TypeError, AttributeError) as e:
            raise ConfigurationException(
                f"Invalid JWK format: {e!s}",
            ) from e

    def to_json(self) -> str:
        """Convert the JWK to a JSON string"""
        data = {}
        for k, v in self.__dict__.items():
            if v is not None:
                # Map Python field names back to JWK parameter names
                if k == "x5t_s256":
                    data[JsonWebKeyParameterNames.X5T_S256.value] = v
                else:
                    data[k] = v
        return json.dumps(data)

    @property
    def has_private_key(self) -> bool:
        """Check if the key contains private key parts"""
        if self.kty == "RSA":
            return all([self.d, self.p, self.q, self.dp, self.dq, self.qi])
        if self.kty == "EC":
            return self.d is not None
        return False

    @property
    def key_size(self) -> int:
        """Calculate the key size in bits"""
        if self.kty == "RSA":
            return len(self._decode_base64url(self.n)) * 8 if self.n else 0
        if self.kty == "EC":
            return len(self._decode_base64url(self.x)) * 8 if self.x else 0
        if self.kty == "oct":
            return len(self._decode_base64url(self.k)) * 8 if self.k else 0
        return 0

    @staticmethod
    def _decode_base64url(input_str: str | None) -> bytes:
        """Decode a base64url-encoded string"""
        if not input_str:
            return b""
        padding = "=" * (4 - len(input_str) % 4)
        return urlsafe_b64decode(input_str + padding)

    def as_dict(self):
        """Convert the JWK to a dictionary with all available properties.

        Python attribute names are mapped back to their RFC 7517 JWK member
        names (e.g. ``x5t_s256`` -> ``x5t#S256``) so the result round-trips
        through :meth:`from_json` and :func:`jwks_from_dict`. Providers such as
        Keycloak emit ``x5t#S256`` in their JWKS; without this mapping the
        dictionary form used ``x5t_s256`` and silently dropped the thumbprint
        on re-parse.

        **Absent members are omitted (contract):** only members with a non-``None``
        value appear in the result. This makes the mapping safe to hand to
        libraries — notably PyJWT's ``Algorithm.from_jwk`` — that classify a JWK
        as public vs. private by key *name presence* rather than value: a public
        key never carries a null ``d`` (or other private member) that would be
        misread as a private key. Use :attr:`has_private_key` for the value-based
        public/private test.
        """
        data = {}
        for key, value in self.__dict__.items():
            if value is None:
                continue
            # Map Python field names back to JWK parameter names
            if key == "x5t_s256":
                data[JsonWebKeyParameterNames.X5T_S256.value] = value
            else:
                data[key] = value
        return data


# ============================================================================
# Discovery Document Models - OpenID Connect Discovery 1.0
# ============================================================================


@dataclass(frozen=True, kw_only=True)
class DiscoveryDocumentRequest:
    """Request for fetching an OpenID Connect discovery document.

    Attributes:
        issuer: The issuer identifier (e.g. ``https://example.com``), not the
            discovery document URL. The library builds the URL from it under
            ``policy.location``: OpenID Connect Discovery 1.0 §4.1 by default,
            or RFC 8414 §3.1. The document's ``issuer`` must equal this value
            exactly (§4.3), so ``https://example.com`` and
            ``https://example.com/`` are different issuers. A value ending
            with a well-known path is a configuration error.
        policy: Optional discovery policy for configuring validation
            behavior. When ``None``, strict defaults apply.
    """

    issuer: str
    policy: DiscoveryPolicy | None = None


class DiscoveryErrorKind(Enum):
    """Why discovery failed, set on ``DiscoveryDocumentResponse.error_kind``."""

    UNEXPECTED_STATUS = "unexpected_status"
    """The endpoint returned a non-success HTTP status; see ``status_code``."""
    INVALID_JSON = "invalid_json"
    """The response body could not be decoded as a JSON object."""
    MISSING_FIELDS = "missing_fields"
    """A required-field check failed; see ``missing_fields``."""
    HTTPS_REQUIRED = "https_required"
    """A URL violated the policy's HTTPS requirement."""
    ISSUER_MISMATCH = "issuer_mismatch"
    """The document's issuer differs from the requested issuer."""
    INVALID_CONFIGURATION = "invalid_configuration"
    """Another URL or configuration check failed."""
    INVALID_DOCUMENT = "invalid_document"
    """Another discovery document check failed."""
    NETWORK_ERROR = "network_error"
    """The HTTP transport failed."""
    UNEXPECTED_ERROR = "unexpected_error"
    """An unclassified exception occurred."""


@dataclass(frozen=True, kw_only=True, repr=False, eq=False)
class DiscoveryDocumentResponse(BaseResponse):
    """Response from an OpenID Connect discovery document fetch.

    Check ``is_successful`` before accessing data fields. Accessing guarded
    fields on a failed response raises
    ``FailedResponseAccessError``.
    """

    _guarded_fields: ClassVar[frozenset[str]] = frozenset(
        {
            "issuer",
            "jwks_uri",
            "authorization_endpoint",
            "token_endpoint",
            "response_types_supported",
            "subject_types_supported",
            "id_token_signing_alg_values_supported",
            "userinfo_endpoint",
            "registration_endpoint",
            "scopes_supported",
            "response_modes_supported",
            "grant_types_supported",
            "acr_values_supported",
            "id_token_encryption_alg_values_supported",
            "id_token_encryption_enc_values_supported",
            "userinfo_signing_alg_values_supported",
            "userinfo_encryption_alg_values_supported",
            "userinfo_encryption_enc_values_supported",
            "request_object_signing_alg_values_supported",
            "request_object_encryption_alg_values_supported",
            "request_object_encryption_enc_values_supported",
            "token_endpoint_auth_methods_supported",
            "token_endpoint_auth_signing_alg_values_supported",
            "display_values_supported",
            "claim_types_supported",
            "claims_supported",
            "claims_locales_supported",
            "ui_locales_supported",
            "claims_parameter_supported",
            "request_parameter_supported",
            "request_uri_parameter_supported",
            "require_request_uri_registration",
            "service_documentation",
            "op_policy_uri",
            "op_tos_uri",
            "introspection_endpoint",
            "code_challenge_methods_supported",
            "pushed_authorization_request_endpoint",
            "require_pushed_authorization_requests",
            "end_session_endpoint",
            "backchannel_logout_supported",
            "backchannel_logout_session_supported",
            "authorization_response_iss_parameter_supported",
            "authorization_signing_alg_values_supported",
            "authorization_encryption_alg_values_supported",
            "authorization_encryption_enc_values_supported",
            "mtls_endpoint_aliases",
            "tls_client_certificate_bound_access_tokens",
            "dpop_signing_alg_values_supported",
            "introspection_signing_alg_values_supported",
        }
    )

    # Structured diagnostics; the error string remains available for display.
    error_kind: DiscoveryErrorKind | None = None
    status_code: int | None = None
    missing_fields: tuple[str, ...] = ()
    # Set with ISSUER_MISMATCH: the issuer the request was built from and the
    # one the document returned.
    requested_issuer: str | None = None
    returned_issuer: str | None = None

    # Core OpenID Connect endpoints
    issuer: str | None = None
    jwks_uri: str | None = None
    authorization_endpoint: str | None = None
    token_endpoint: str | None = None

    # Required properties from OpenID Connect Discovery 1.0 specification
    response_types_supported: list[str] | None = None
    subject_types_supported: list[str] | None = None
    id_token_signing_alg_values_supported: list[str] | None = None

    # Common optional properties
    userinfo_endpoint: str | None = None
    registration_endpoint: str | None = None
    introspection_endpoint: str | None = None
    scopes_supported: list[str] | None = None
    response_modes_supported: list[str] | None = None
    grant_types_supported: list[str] | None = None
    acr_values_supported: list[str] | None = None

    # Cryptographic algorithm support
    id_token_encryption_alg_values_supported: list[str] | None = None
    id_token_encryption_enc_values_supported: list[str] | None = None
    userinfo_signing_alg_values_supported: list[str] | None = None
    userinfo_encryption_alg_values_supported: list[str] | None = None
    userinfo_encryption_enc_values_supported: list[str] | None = None
    request_object_signing_alg_values_supported: list[str] | None = None
    request_object_encryption_alg_values_supported: list[str] | None = None
    request_object_encryption_enc_values_supported: list[str] | None = None

    # Token endpoint authentication
    token_endpoint_auth_methods_supported: list[str] | None = None
    token_endpoint_auth_signing_alg_values_supported: list[str] | None = None

    # Display and UI
    display_values_supported: list[str] | None = None
    claim_types_supported: list[str] | None = None
    claims_supported: list[str] | None = None
    claims_locales_supported: list[str] | None = None
    ui_locales_supported: list[str] | None = None

    # PKCE support (RFC 8414)
    code_challenge_methods_supported: list[str] | None = None

    # Pushed Authorization Requests (RFC 9126 §5)
    pushed_authorization_request_endpoint: str | None = None
    require_pushed_authorization_requests: bool | None = None

    # Feature support flags
    claims_parameter_supported: bool | None = None
    request_parameter_supported: bool | None = None
    request_uri_parameter_supported: bool | None = None
    require_request_uri_registration: bool | None = None

    # Authorization-response issuer parameter support (RFC 9207 §3)
    authorization_response_iss_parameter_supported: bool | None = None

    # JWT-Secured Authorization Response Mode (JARM §5) algorithm support
    authorization_signing_alg_values_supported: list[str] | None = None
    authorization_encryption_alg_values_supported: list[str] | None = None
    authorization_encryption_enc_values_supported: list[str] | None = None

    # JWT introspection response signing (RFC 9701 §7)
    introspection_signing_alg_values_supported: list[str] | None = None

    # Mutual-TLS support (RFC 8705 §3.3 / §5)
    mtls_endpoint_aliases: dict | None = None
    tls_client_certificate_bound_access_tokens: bool | None = None

    # RP-Initiated Logout support (OpenID Connect RP-Initiated Logout 1.0 §2)
    end_session_endpoint: str | None = None

    # Back-Channel Logout support (OpenID Connect Back-Channel Logout 1.0 §3)
    backchannel_logout_supported: bool | None = None
    backchannel_logout_session_supported: bool | None = None

    # Documentation and policy
    service_documentation: str | None = None
    op_policy_uri: str | None = None
    op_tos_uri: str | None = None

    # HTTP cache metadata (not a guarded field — always accessible)
    cache_control: str | None = None

    # DPoP support (RFC 9449 §5.1).
    dpop_signing_alg_values_supported: list[str] | None = None


# ============================================================================
# JWKS Models - RFC 7517
# ============================================================================


@dataclass(frozen=True, kw_only=True)
class JwksRequest(BaseRequest):
    """Request for fetching a JSON Web Key Set.

    Attributes:
        address: The JWKS endpoint URL (typically from ``DiscoveryDocumentResponse.jwks_uri``).
        policy: Optional discovery policy for pre-flight URL scheme
            validation. When ``None``, strict defaults apply
            (HTTPS required outside loopback).
    """

    policy: DiscoveryPolicy | None = None


class JwksErrorKind(Enum):
    """Why a JWKS fetch failed, set on ``JwksResponse.error_kind``."""

    UNEXPECTED_STATUS = "unexpected_status"
    """The endpoint returned a non-success HTTP status; see ``status_code``."""
    NETWORK_ERROR = "network_error"
    """The HTTP transport failed."""
    INVALID_CONFIGURATION = "invalid_configuration"
    """The JWKS URL failed a URL or policy check."""
    INVALID_JSON = "invalid_json"
    """The response body could not be decoded as JSON."""
    INVALID_DOCUMENT = "invalid_document"
    """The JWK Set is too large, has the wrong content type, or has no usable
    key."""
    UNEXPECTED_ERROR = "unexpected_error"
    """An unclassified exception occurred."""


@dataclass(frozen=True, kw_only=True, repr=False, eq=False)
class JwksResponse(BaseResponse):
    """Response from a JWKS endpoint fetch.

    Check ``is_successful`` before accessing ``keys``.
    """

    _guarded_fields: ClassVar[frozenset[str]] = frozenset({"keys"})

    error_kind: JwksErrorKind | None = field(default=None, kw_only=True)
    status_code: int | None = field(default=None, kw_only=True)
    keys: list[JsonWebKey] | None = None
    cache_control: str | None = None


# ============================================================================
# Client Authentication - private_key_jwt (RFC 7523, OIDC Core 1.0 Section 9)
# ============================================================================


@dataclass(frozen=True, kw_only=True)
class PrivateKeyJwt:
    """``private_key_jwt`` client authentication parameters (RFC 7523).

    Immutable: use :func:`dataclasses.replace` to derive a changed copy.

    When supplied on a client-authenticating request, the client is
    authenticated by a signed JWT assertion (OpenID Connect Core 1.0
    Section 9) instead of a client secret.  It takes precedence over
    ``client_secret`` when both are present.

    Attributes:
        private_key: PEM-encoded private key used to sign the assertion
            (``bytes`` or ``str``).
        algorithm: Asymmetric signing algorithm (default ``"PS256"``).
            FAPI 2.0 requires ``PS256``, ``ES256`` or ``EdDSA``.
        kid: Optional key ID placed in the assertion JWT header to aid the
            authorization server's key lookup.
        issuer: Required.  The authorization server's issuer
            identifier (the discovery document's ``issuer``).  It is the
            assertion's sole ``aud`` value, a single string: RFC 10070 §4
            requires the issuer identifier and forbids the token endpoint URL
            for client authentication (also FAPI 2.0 Security Profile
            §5.3.3.1).  ``None``, a non-string, an empty value, or one with
            leading or trailing whitespace raises
            :class:`~py_identity_model.exceptions.InvalidArgumentError`.
        lifetime: Assertion validity in seconds (default 300).
    """

    # repr suppressed: the raw PEM signing key must never leak into logs,
    # exception messages, or crash-reporter frame captures. Mirrors the
    # ``repr=False`` treatment of secret-bearing request models below.
    private_key: str | bytes = field(repr=False)
    algorithm: str = "PS256"
    kid: str | None = None
    lifetime: int = 300
    issuer: str

    def __post_init__(self) -> None:
        if self.issuer is None:
            kind = InvalidArgumentKind.MISSING
        elif not isinstance(self.issuer, str):
            kind = InvalidArgumentKind.INVALID_TYPE
        elif not self.issuer.strip():
            kind = InvalidArgumentKind.MISSING
        elif self.issuer != self.issuer.strip():
            kind = InvalidArgumentKind.INVALID_VALUE
        else:
            return
        raise InvalidArgumentError(
            "issuer",
            kind,
            "PrivateKeyJwt.issuer must be the authorization server's issuer "
            f"identifier (RFC 10070 §4), got {self.issuer!r}",
        )


@dataclass(frozen=True, kw_only=True)
class RequestObjectKey:
    """Key for signing JAR request objects (RFC 9101).

    Immutable: use :func:`dataclasses.replace` to derive a changed copy.

    Used by ``FAPI2ClientProfile`` to send the authorization request to the
    PAR endpoint as a signed request object (FAPI 2.0 Message Signing
    §5.3.2).

    Attributes:
        private_key: PEM-encoded private key used to sign the request object
            (``bytes`` or ``str``).
        algorithm: Asymmetric signing algorithm (default ``"PS256"``).
            FAPI 2.0 requires ``PS256``, ``ES256`` or ``EdDSA``.
        kid: Optional key ID placed in the request object's JWT header.
        lifetime: Seconds between the request object's ``nbf`` and ``exp``
            (default 300).  FAPI 2.0 Message Signing §5.3.2 allows at most
            3600.
    """

    # repr suppressed for the same reason as ``PrivateKeyJwt.private_key``.
    private_key: str | bytes = field(repr=False)
    algorithm: str = "PS256"
    kid: str | None = None
    lifetime: int = 300


@dataclass(frozen=True, kw_only=True)
class MtlsClientAuth:
    """Mutual-TLS client authentication parameters (RFC 8705).

    Immutable: use :func:`dataclasses.replace` to derive a changed copy.

    When supplied on a client-authenticating request, the client is
    authenticated by presenting an X.509 certificate at the TLS layer
    (``tls_client_auth`` or ``self_signed_tls_client_auth``) instead of a
    client secret. ``client_id`` is carried in the request body and no
    ``Authorization`` header is sent (RFC 8705 §2). It takes precedence over
    ``client_secret`` but sits below ``private_key_jwt`` when both are present.

    The certificate is presented at the TLS layer, so the sync/async HTTP
    wrappers build a short-lived, cert-configured client for the request.

    Attributes:
        certificate_path: Filesystem path to the PEM-encoded client
            certificate. A path, not PEM content: the TLS layer
            (``ssl.SSLContext.load_cert_chain``) loads the certificate from a
            file.
        private_key_path: Filesystem path to the PEM-encoded private key.
            ``repr`` is suppressed so the key path never leaks into logs or
            crash reports.
        password: Optional password for an encrypted private key. Secret —
            ``repr`` suppressed.
        auth_method: The RFC 8705 §2 method:
            :attr:`ClientAuthMethod.TLS_CLIENT_AUTH` (default, PKI-based) or
            :attr:`ClientAuthMethod.SELF_SIGNED_TLS_CLIENT_AUTH`. Any other
            method raises :class:`~py_identity_model.exceptions.ClientAuthMethodError`.
    """

    certificate_path: str
    private_key_path: str = field(repr=False)
    password: str | None = field(default=None, repr=False)
    auth_method: ClientAuthMethod = ClientAuthMethod.TLS_CLIENT_AUTH

    def __post_init__(self) -> None:
        if not isinstance(self.auth_method, ClientAuthMethod):
            raise ClientAuthMethodError(
                ClientAuthMethodErrorReason.NOT_A_CLIENT_AUTH_METHOD,
                self.auth_method,
            )
        if not self.auth_method.is_mtls:
            raise ClientAuthMethodError(
                ClientAuthMethodErrorReason.NOT_AN_MTLS_METHOD, self.auth_method
            )


# ============================================================================
# Token Client Models
# ============================================================================


@dataclass(frozen=True, kw_only=True)
class ClientCredentialsTokenRequest(BaseRequest):
    """Request for an OAuth 2.0 client credentials token.

    Attributes:
        address: The token endpoint URL.
        client_id: The client identifier.
        client_secret: The client secret (optional when authenticating with
            ``private_key_jwt``).
        scope: Space-delimited list of requested scopes (optional).
        private_key_jwt: ``private_key_jwt`` authentication parameters.  When
            set, takes precedence over ``client_secret`` (RFC 7523).
        client_auth_method: How to authenticate the client. ``None`` (default)
            picks by precedence: ``private_key_jwt``, then ``mtls``, then
            ``client_secret`` as HTTP Basic, else public. An explicit method
            needs its own credential and is the only one sent; see
            :class:`ClientAuthMethod`. ``mtls``, when set, is
            always presented at the TLS layer, because it also binds tokens
            to the certificate (RFC 8705 §3) whichever method authenticates.
    """

    client_id: str
    client_secret: str | None = field(default=None, repr=False)
    scope: str | None = None
    private_key_jwt: PrivateKeyJwt | None = None
    mtls: MtlsClientAuth | None = None
    client_auth_method: ClientAuthMethod | None = None


@dataclass(frozen=True, kw_only=True, repr=False, eq=False)
class ClientCredentialsTokenResponse(BaseResponse):
    """Response from a client credentials token request.

    Check ``is_successful`` before accessing ``token``.
    """

    _guarded_fields: ClassVar[frozenset[str]] = frozenset({"token"})
    _secret_fields: ClassVar[frozenset[str]] = frozenset({"token"})

    error_kind: TokenErrorKind | None = field(default=None, kw_only=True)
    token: dict | None = None


# ============================================================================
# Authorization Code Token Models
# ============================================================================


@dataclass(frozen=True, kw_only=True)
class AuthorizationCodeTokenRequest(BaseRequest):
    """Request for exchanging an authorization code for tokens.

    Attributes:
        address: The token endpoint URL.
        client_id: The client identifier.
        code: The authorization code received from the callback. Empty
            raises :class:`~py_identity_model.exceptions.InvalidArgumentError`
            (``MISSING``) when the request is built (RFC 6749 §4.1.3, §3.2).
        redirect_uri: The same redirect URI used in the authorization request.
        code_verifier: PKCE code verifier (required when PKCE was used).
        client_secret: Client secret (optional for public clients per RFC 7636).
        scope: Space-delimited list of requested scopes (optional).
        private_key_jwt: ``private_key_jwt`` authentication parameters.  When
            set, takes precedence over ``client_secret`` (RFC 7523).
        dpop_key: When set, the token request is DPoP-bound (RFC 9449): a DPoP
            proof for the token endpoint is attached and the ``use_dpop_nonce``
            challenge is honored with a single retry.  FAPI 2.0 sender
            constraining.
        require_dpop_token_type: Discard a successful response whose
            ``token_type`` is not ``DPoP``: it fails with
            :attr:`TokenErrorKind.DPOP_TOKEN_TYPE_MISMATCH`, and the tokens the
            server issued are kept on the response's ``rejected_token``.  RFC
            9449 §5 leaves this to the application: the client "MUST discard
            the response in this case if this protection is deemed important
            for the security of the application; otherwise, the client may
            continue as in a regular OAuth interaction."  Off by default;
            ``FAPI2ClientProfile`` sets it.  Requires ``dpop_key``.
        client_auth_method: How to authenticate the client. ``None`` (default)
            picks by precedence: ``private_key_jwt``, then ``mtls``, then
            ``client_secret`` as HTTP Basic, else public. An explicit method
            needs its own credential and is the only one sent; see
            :class:`ClientAuthMethod`. ``mtls``, when set, is
            always presented at the TLS layer, because it also binds tokens
            to the certificate (RFC 8705 §3) whichever method authenticates.
    """

    client_id: str
    code: str = field(repr=False)
    redirect_uri: str
    code_verifier: str | None = field(default=None, repr=False)
    client_secret: str | None = field(default=None, repr=False)
    scope: str | None = None
    private_key_jwt: PrivateKeyJwt | None = None
    dpop_key: DPoPKey | None = None
    mtls: MtlsClientAuth | None = None
    client_auth_method: ClientAuthMethod | None = None
    require_dpop_token_type: bool = False

    def __post_init__(self) -> None:
        # RFC 6749 §4.1.3: code is REQUIRED, and §3.2: a parameter sent
        # without a value counts as omitted. Refused when the request is built,
        # so neither the sync nor the aio call can send code=.
        _require_value(self, "code", self.code)
        if self.require_dpop_token_type and self.dpop_key is None:
            raise InvalidArgumentError(
                "dpop_key",
                InvalidArgumentKind.MISSING,
                "require_dpop_token_type needs a dpop_key",
            )


class TokenErrorKind(Enum):
    """Why a token response failed, set on the response's ``error_kind``."""

    DPOP_TOKEN_TYPE_MISMATCH = "dpop_token_type_mismatch"
    """A request with ``require_dpop_token_type`` got a ``token_type`` other
    than ``DPoP`` (RFC 9449 §5). The issued tokens are on the response's
    ``rejected_token``."""

    INVALID_TOKEN_RESPONSE = "invalid_token_response"
    """A success response that is not a JSON object with non-empty string
    ``access_token`` and ``token_type`` members (RFC 6749 §5.1), and, on a
    token exchange response, ``issued_token_type`` (RFC 8693 §2.2.1). On the
    authorization code and refresh token responses a JSON object body is kept
    on ``rejected_token``."""


@dataclass(frozen=True, kw_only=True, repr=False, eq=False)
class AuthorizationCodeTokenResponse(BaseResponse):
    """Response from an authorization code token exchange.

    Check ``is_successful`` before accessing ``token``.
    The token dict typically contains ``access_token``, ``token_type``,
    ``expires_in``, ``refresh_token``, and optionally ``id_token``.

    ``rejected_token`` holds the tokens of a response refused with
    :attr:`TokenErrorKind.DPOP_TOKEN_TYPE_MISMATCH`, so the caller can still
    use or revoke them; it is ``None`` otherwise.
    """

    _guarded_fields: ClassVar[frozenset[str]] = frozenset({"token"})
    _secret_fields: ClassVar[frozenset[str]] = frozenset({"token", "rejected_token"})

    error_kind: TokenErrorKind | None = None
    rejected_token: dict | None = None
    token: dict | None = None


# ============================================================================
# Refresh Token Models - RFC 6749 Section 6
# ============================================================================


@dataclass(frozen=True, kw_only=True)
class RefreshTokenRequest(BaseRequest):
    """Request for refreshing an OAuth 2.0 access token.

    Attributes:
        address: The token endpoint URL.
        client_id: The client identifier.
        refresh_token: The refresh token received from a prior authorization.
        scope: Optional space-delimited scopes (must be subset of original grant).
        client_secret: Client secret (optional for public clients).
        dpop_key: When set, the refresh request is DPoP-bound (RFC 9449 §5): a
            DPoP proof for the token endpoint is attached, so the refreshed
            access token stays bound to the key (FAPI 2.0 Security Profile
            §5.3.3.1), and the ``use_dpop_nonce`` challenge is honored with a
            single retry.
        require_dpop_token_type: Discard a successful response whose
            ``token_type`` is not ``DPoP``: it fails with
            :attr:`TokenErrorKind.DPOP_TOKEN_TYPE_MISMATCH`, and the tokens the
            server issued, including any rotated refresh token, are kept on
            the response's ``rejected_token``.  RFC 9449 §5 leaves this to the
            application: the client "MUST discard the response in this case if
            this protection is deemed important for the security of the
            application; otherwise, the client may continue as in a regular
            OAuth interaction."  Off by default; ``FAPI2ClientProfile`` sets
            it.  Requires ``dpop_key``.
        client_auth_method: How to authenticate the client. ``None`` (default)
            picks by precedence: ``private_key_jwt``, then ``mtls``, then
            ``client_secret`` as HTTP Basic, else public. An explicit method
            needs its own credential and is the only one sent; see
            :class:`ClientAuthMethod`. ``mtls``, when set, is
            always presented at the TLS layer, because it also binds tokens
            to the certificate (RFC 8705 §3) whichever method authenticates.
    """

    client_id: str
    refresh_token: str = field(repr=False)
    scope: str | None = None
    client_secret: str | None = field(default=None, repr=False)
    private_key_jwt: PrivateKeyJwt | None = None
    mtls: MtlsClientAuth | None = None
    client_auth_method: ClientAuthMethod | None = None
    dpop_key: DPoPKey | None = None
    require_dpop_token_type: bool = False

    def __post_init__(self) -> None:
        if self.require_dpop_token_type and self.dpop_key is None:
            raise InvalidArgumentError(
                "dpop_key",
                InvalidArgumentKind.MISSING,
                "require_dpop_token_type needs a dpop_key",
            )


@dataclass(frozen=True, kw_only=True, repr=False, eq=False)
class RefreshTokenResponse(BaseResponse):
    """Response from a refresh token grant.

    Check ``is_successful`` before accessing ``token``.
    The token dict typically contains a new ``access_token`` and may
    include a new ``refresh_token``.

    ``rejected_token`` holds the tokens of a response refused with
    :attr:`TokenErrorKind.DPOP_TOKEN_TYPE_MISMATCH`, including any rotated
    refresh token, so the caller can still use or revoke them; it is
    ``None`` otherwise.
    """

    _guarded_fields: ClassVar[frozenset[str]] = frozenset({"token"})
    _secret_fields: ClassVar[frozenset[str]] = frozenset({"token", "rejected_token"})

    error_kind: TokenErrorKind | None = None
    rejected_token: dict | None = None
    token: dict | None = None


# ============================================================================
# Token Introspection Models - RFC 7662
# ============================================================================


@dataclass(frozen=True, kw_only=True)
class SignedIntrospectionOptions:
    """Request a JWT introspection response and verify it (RFC 9701).

    The client sends ``Accept: application/token-introspection+jwt`` and
    accepts only a ``token-introspection+jwt`` response signed by the
    authorization server with an allowed algorithm and issued to the client's
    ``client_id`` (RFC 9701 §5).

    *issuer* is required; *jwks* selects the mode:

    * **Discovery** (no *jwks*): the ``jwks_uri`` and
      ``introspection_signing_alg_values_supported`` come from the discovery
      document for *issuer*, whose ``issuer`` must equal it exactly. The keys
      are fetched through the validation cache, and a ``kid`` the cached keys
      don't have triggers one refresh, so key rotation is picked up as it is
      by ``validate_token``.
    * **Manual** (*jwks*): the keys are fixed, with no refresh.

    Attributes:
        issuer: The authorization server's issuer identifier, not its
            discovery document URL: the expected ``iss``, and in discovery
            mode the issuer the discovery URL is built from.
        jwks: The authorization server's signing keys, from ``get_jwks``
            (manual mode).
        algorithms: Allowed signing algorithms. ``None`` (default) allows the
            algorithms the discovery document advertises in
            ``introspection_signing_alg_values_supported`` that are in
            ``DEFAULT_ALLOWED_ALGORITHMS`` (RS256/384/512, PS256/384/512,
            ES256/384/512, EdDSA), or all of ``DEFAULT_ALLOWED_ALGORITHMS``
            when nothing is advertised or in manual mode. An advertised value
            that is not a list allows nothing. For FAPI 2.0 (Message Signing
            §5.5.2) pass ``FAPI2_ALLOWED_SIGNING_ALGORITHMS``. ``none`` and
            ``HS*`` are refused.
        discovery_policy: How the discovery document and ``jwks_uri`` are
            vetted, and where the document is fetched from. ``None``
            (default) is a strict :class:`DiscoveryPolicy`. Discovery mode
            only.
        leeway: Clock-skew tolerance in seconds for ``iat``, as
            ``TokenValidationConfig.leeway``. ``None`` (default) means none.
    """

    issuer: str
    jwks: JwksResponse | None = None
    algorithms: frozenset[str] | None = None
    discovery_policy: DiscoveryPolicy | None = None
    leeway: float | None = None

    def __post_init__(self) -> None:
        if not self.issuer:
            raise InvalidArgumentError(
                "issuer",
                InvalidArgumentKind.MISSING,
                "SignedIntrospectionOptions requires issuer",
            )
        if self.jwks is not None and self.discovery_policy is not None:
            raise InvalidArgumentError(
                "discovery_policy",
                InvalidArgumentKind.CONFLICT,
                "discovery_policy requires discovery mode (no jwks)",
            )
        if self.leeway is not None and self.leeway < 0:
            raise InvalidArgumentError(
                "leeway",
                InvalidArgumentKind.INVALID_VALUE,
                "leeway must not be negative",
            )
        if self.algorithms is not None and (
            not self.algorithms
            or any(
                alg.lower() == "none" or alg.upper().startswith("HS")
                for alg in self.algorithms
            )
        ):
            raise InvalidArgumentError(
                "algorithms",
                InvalidArgumentKind.INVALID_VALUE,
                "algorithms must be a non-empty set of asymmetric algorithms",
            )


@dataclass(frozen=True, kw_only=True)
class TokenIntrospectionRequest(BaseRequest):
    """Request for OAuth 2.0 Token Introspection (RFC 7662).

    Attributes:
        address: The introspection endpoint URL.
        token: The token to introspect. Empty raises
            :class:`~py_identity_model.exceptions.InvalidArgumentError`
            (``MISSING``) when the request is built (RFC 7662 §2.1).
        client_id: The client identifier for authentication.
        token_type_hint: Optional hint — ``"access_token"`` or ``"refresh_token"``.
        client_secret: Client secret for authentication (optional for public clients).
        signed_response: Request and verify a signed JWT response (RFC 9701).
        client_auth_method: How to authenticate the client. ``None`` (default)
            picks by precedence: ``private_key_jwt``, then ``mtls``, then
            ``client_secret`` as HTTP Basic, else public. An explicit method
            needs its own credential and is the only one sent; see
            :class:`ClientAuthMethod`. ``mtls``, when set, is
            always presented at the TLS layer, because it also binds tokens
            to the certificate (RFC 8705 §3) whichever method authenticates.
    """

    token: str = field(repr=False)
    client_id: str
    token_type_hint: str | None = None
    client_secret: str | None = field(default=None, repr=False)
    private_key_jwt: PrivateKeyJwt | None = None
    mtls: MtlsClientAuth | None = None
    client_auth_method: ClientAuthMethod | None = None
    signed_response: SignedIntrospectionOptions | None = None

    def __post_init__(self) -> None:
        # RFC 7662 §2.1: token is REQUIRED; RFC 6749 §3.2: an empty value
        # counts as omitted. Refused when built, so token= is never sent.
        _require_value(self, "token", self.token)


class IntrospectionErrorKind(Enum):
    """Why a signed introspection response was refused (RFC 9701 §5), set on
    ``TokenIntrospectionResponse.error_kind``."""

    MALFORMED = "malformed"
    """Not a ``application/token-introspection+jwt`` JWT, or its
    ``token_introspection`` claim is missing or has no boolean ``active``."""
    INVALID_TYPE = "invalid_type"
    """The JWT ``typ`` is not ``token-introspection+jwt``."""
    UNSUPPORTED_ALGORITHM = "unsupported_algorithm"
    """The JWT ``alg`` is not allowed (see ``SignedIntrospectionOptions.algorithms``)."""
    SIGNATURE = "signature"
    """No signing key matches, or the signature does not verify."""
    CLAIM_VALIDATION = "claim_validation"
    """``iss``, ``aud`` or ``iat`` is missing or wrong."""


@dataclass(frozen=True, kw_only=True, repr=False, eq=False)
class TokenIntrospectionResponse(BaseResponse):
    """Response from a token introspection endpoint (RFC 7662).

    Check ``is_successful`` before accessing ``claims``.
    The ``claims`` dict contains at minimum ``active: bool``.
    When ``active`` is ``True``, additional claims like ``scope``,
    ``client_id``, ``username``, ``exp``, ``iat``, ``sub``, ``aud``,
    ``iss``, and ``jti`` may be present.

    For a signed response (RFC 9701), ``claims`` is the verified
    ``token_introspection`` object and ``jwt_claims`` holds the verified
    claims of the response JWT around it (``iss``, ``aud``, ``iat``, ...),
    without ``token_introspection``. ``jwt_claims`` is ``None`` for a plain
    JSON response.
    """

    _guarded_fields: ClassVar[frozenset[str]] = frozenset({"claims", "jwt_claims"})

    error_kind: IntrospectionErrorKind | None = None
    claims: dict | None = None
    jwt_claims: dict | None = None


# ============================================================================
# Pushed Authorization Request Models - RFC 9126
# ============================================================================


@dataclass(frozen=True, kw_only=True)
class PushedAuthorizationRequest(BaseRequest):
    """Request for OAuth 2.0 Pushed Authorization Request (RFC 9126).

    Pushes authorization parameters to the PAR endpoint and receives
    a ``request_uri`` for use in the authorization URL.

    The parameters are sent as plain form fields (RFC 9126 §2.1).  To send
    them inside a signed request object (RFC 9101), use
    :class:`SignedPushedAuthorizationRequest` instead.

    Attributes:
        address: The pushed authorization request endpoint URL.
        client_id: The client identifier.
        redirect_uri: The registered redirect URI.  Required and non-empty.
        scope: Space-delimited scopes (default ``"openid"``).
        response_type: OAuth 2.0 response type (default ``"code"``).
        state: CSRF protection value.
        nonce: OpenID Connect nonce.
        code_challenge: PKCE code challenge.
        code_challenge_method: PKCE method (``"S256"`` or ``"plain"``).
        client_secret: Client secret (optional for public clients).
        private_key_jwt: ``private_key_jwt`` authentication parameters.  When
            set, takes precedence over ``client_secret`` (RFC 7523).
        dpop_key: When set, the PAR is DPoP-bound (RFC 9449): a DPoP proof for
            the PAR endpoint is attached and the ``use_dpop_nonce`` challenge is
            honored with a single retry.  FAPI 2.0 sender constraining.
        response_mode: OAuth 2.0 ``response_mode`` to push (e.g. ``"jwt"`` /
            ``"query.jwt"`` for JWT-Secured Authorization Response Mode, JARM).
            Omitted from the pushed parameters when ``None``.
        authorization_details: Rich Authorization Requests (RFC 9396): the
            access to ask for, as a list of objects that each have a string
            ``type``; the API behind that ``type`` defines the other members.
            Pass the list itself, not a JSON string.  It is checked and copied
            here, and sent as one JSON-encoded form field.  ``None`` sends no
            parameter.  Left out of ``repr``, because details can name
            accounts and amounts.
        client_auth_method: How to authenticate the client. ``None`` (default)
            picks by precedence: ``private_key_jwt``, then ``mtls``, then
            ``client_secret`` as HTTP Basic, else public. An explicit method
            needs its own credential and is the only one sent; see
            :class:`ClientAuthMethod`. ``mtls``, when set, is
            always presented at the TLS layer, because it also binds tokens
            to the certificate (RFC 8705 §3) whichever method authenticates.
    """

    client_id: str
    redirect_uri: str
    scope: str = "openid"
    response_type: str = "code"
    state: str | None = None
    nonce: str | None = None
    code_challenge: str | None = None
    code_challenge_method: str | None = None
    client_secret: str | None = field(default=None, repr=False)
    private_key_jwt: PrivateKeyJwt | None = None
    dpop_key: DPoPKey | None = None
    mtls: MtlsClientAuth | None = None
    client_auth_method: ClientAuthMethod | None = None
    response_mode: str | None = None
    # hash=False: the entries are dicts. Equality still compares them.
    authorization_details: Sequence[Mapping[str, Any]] | None = field(
        default=None, repr=False, hash=False
    )

    def __post_init__(self) -> None:
        if self.authorization_details is not None:
            object.__setattr__(
                self,
                "authorization_details",
                normalize_authorization_details(self.authorization_details),
            )


@dataclass(frozen=True, kw_only=True)
class SignedPushedAuthorizationRequest(BaseRequest):
    """A pushed authorization request sent as a signed request object.

    RFC 9126 §3: the form carries only ``client_id``, ``request`` and client
    authentication.  Every authorization parameter (``redirect_uri``,
    ``scope``, ``response_type``, ``state``, ``nonce``, PKCE,
    ``response_mode``, ``authorization_details``) is a claim of the request
    object, so this type has no
    fields for them.

    Attributes:
        address: The pushed authorization request endpoint URL.
        client_id: The client identifier.
        request: The signed request object (RFC 9101 §2.1), e.g. from
            ``create_request_object`` (FAPI 2.0 Message Signing §5.3.2).  A
            blank value raises
            :class:`~py_identity_model.exceptions.ConfigurationException`.
        client_secret: Client secret (optional for public clients).
        private_key_jwt: ``private_key_jwt`` authentication parameters.
        dpop_key: When set, the PAR is DPoP-bound (RFC 9449), as on
            :class:`PushedAuthorizationRequest`.
        mtls: Mutual-TLS client authentication parameters (RFC 8705).
        client_auth_method: How to authenticate the client, as on
            :class:`PushedAuthorizationRequest`.
    """

    client_id: str
    # repr suppressed: the client secret and the signed request object must
    # not leak into logs or exception diagnostics.
    request: str = field(repr=False)
    client_secret: str | None = field(default=None, repr=False)
    private_key_jwt: PrivateKeyJwt | None = None
    dpop_key: DPoPKey | None = None
    mtls: MtlsClientAuth | None = None
    client_auth_method: ClientAuthMethod | None = None

    def __post_init__(self) -> None:
        self.check_request()

    def check_request(self) -> None:
        """Raise when ``request`` is blank or not a string.

        Also run before sending, because the field can be reassigned.
        """
        if not isinstance(self.request, str) or not self.request.strip():
            raise ConfigurationException(
                "SignedPushedAuthorizationRequest.request must be a signed "
                "request object (RFC 9126 §3)"
            )


@dataclass(frozen=True, kw_only=True, repr=False, eq=False)
class PushedAuthorizationResponse(BaseResponse):
    """Response from a pushed authorization request endpoint (RFC 9126).

    Check ``is_successful`` before accessing ``request_uri``.
    Use ``request_uri`` in the authorization URL instead of inline parameters.
    """

    _guarded_fields: ClassVar[frozenset[str]] = frozenset({"request_uri", "expires_in"})
    _secret_fields: ClassVar[frozenset[str]] = frozenset({"request_uri"})

    request_uri: str | None = None
    expires_in: int | None = None


# ============================================================================
# Device Authorization Grant Models - RFC 8628
# ============================================================================


@dataclass(frozen=True, kw_only=True)
class DeviceAuthorizationRequest(BaseRequest):
    """Request for OAuth 2.0 Device Authorization (RFC 8628).

    Attributes:
        address: The device authorization endpoint URL.
        client_id: The client identifier.
        scope: Space-delimited scopes (default ``"openid"``).
        client_secret: Client secret (optional for public clients).
        client_auth_method: How to authenticate the client. ``None`` (default)
            picks by precedence: ``private_key_jwt``, then ``mtls``, then
            ``client_secret`` as HTTP Basic, else public. An explicit method
            needs its own credential and is the only one sent; see
            :class:`ClientAuthMethod`. ``mtls``, when set, is
            always presented at the TLS layer, because it also binds tokens
            to the certificate (RFC 8705 §3) whichever method authenticates.
    """

    client_id: str
    scope: str = "openid"
    client_secret: str | None = field(default=None, repr=False)
    private_key_jwt: PrivateKeyJwt | None = None
    mtls: MtlsClientAuth | None = None
    client_auth_method: ClientAuthMethod | None = None


@dataclass(frozen=True, kw_only=True, repr=False, eq=False)
class DeviceAuthorizationResponse(BaseResponse):
    """Response from the device authorization endpoint (RFC 8628).

    Check ``is_successful`` before accessing guarded fields.
    Display ``user_code`` and ``verification_uri`` to the user,
    then poll with :class:`DeviceTokenRequest`.
    """

    _guarded_fields: ClassVar[frozenset[str]] = frozenset(
        {
            "device_code",
            "user_code",
            "verification_uri",
            "verification_uri_complete",
            "expires_in",
            "interval",
        }
    )
    # ``device_code`` is the RFC 8628 polling credential; ``user_code`` /
    # ``verification_uri`` are meant to be shown to the user, so only the
    # device_code is redacted.
    _secret_fields: ClassVar[frozenset[str]] = frozenset({"device_code"})

    device_code: str | None = None
    user_code: str | None = None
    verification_uri: str | None = None
    verification_uri_complete: str | None = None
    expires_in: int | None = None
    interval: int | None = None


@dataclass(frozen=True, kw_only=True)
class DeviceTokenRequest(BaseRequest):
    """Request for polling the token endpoint during device flow (RFC 8628).

    Attributes:
        address: The token endpoint URL.
        client_id: The client identifier.
        device_code: The device code from :class:`DeviceAuthorizationResponse`.
        client_secret: Client secret (optional for public clients).
        client_auth_method: How to authenticate the client. ``None`` (default)
            picks by precedence: ``private_key_jwt``, then ``mtls``, then
            ``client_secret`` as HTTP Basic, else public. An explicit method
            needs its own credential and is the only one sent; see
            :class:`ClientAuthMethod`. ``mtls``, when set, is
            always presented at the TLS layer, because it also binds tokens
            to the certificate (RFC 8705 §3) whichever method authenticates.
    """

    client_id: str
    device_code: str = field(repr=False)
    client_secret: str | None = field(default=None, repr=False)
    private_key_jwt: PrivateKeyJwt | None = None
    mtls: MtlsClientAuth | None = None
    client_auth_method: ClientAuthMethod | None = None


@dataclass(frozen=True, kw_only=True, repr=False, eq=False)
class DeviceTokenResponse(BaseResponse):
    """Response from a device token poll (RFC 8628).

    Check ``is_successful`` before accessing ``token``.
    When ``is_successful`` is ``False``, check ``error_code``:

    - ``"authorization_pending"`` - user hasn't authorized yet, poll again
    - ``"slow_down"`` - add 5 seconds to the polling interval (RFC 8628 §3.5)
    - ``"expired_token"`` - device code expired, restart flow
    - ``"access_denied"`` - user denied authorization

    ``error_code`` and ``interval`` are always accessible regardless
    of ``is_successful``.
    """

    _guarded_fields: ClassVar[frozenset[str]] = frozenset({"token"})
    _secret_fields: ClassVar[frozenset[str]] = frozenset({"token"})

    token: dict | None = None
    error_code: str | None = None
    interval: int | None = None


# ============================================================================
# Token Exchange Models - RFC 8693
# ============================================================================


@dataclass(frozen=True, kw_only=True)
class TokenExchangeRequest(BaseRequest):
    """Request for OAuth 2.0 Token Exchange (RFC 8693).

    Attributes:
        address: The token endpoint URL.
        client_id: The client identifier.
        subject_token: Token representing the subject of the exchange.
        subject_token_type: URI indicating the subject token type
            (use constants from :mod:`py_identity_model.core.token_type`).
        actor_token: Token representing the actor (for delegation).
        actor_token_type: URI indicating the actor token type
            (required when ``actor_token`` is provided).
        resource: Target service URI.
        audience: Logical name of the target service.
        scope: Space-delimited requested scopes.
        requested_token_type: Desired type of the issued token.
        client_secret: Client secret (optional for public clients).
        client_auth_method: How to authenticate the client. ``None`` (default)
            picks by precedence: ``private_key_jwt``, then ``mtls``, then
            ``client_secret`` as HTTP Basic, else public. An explicit method
            needs its own credential and is the only one sent; see
            :class:`ClientAuthMethod`. ``mtls``, when set, is
            always presented at the TLS layer, because it also binds tokens
            to the certificate (RFC 8705 §3) whichever method authenticates.
    """

    client_id: str
    subject_token: str = field(repr=False)
    subject_token_type: str
    actor_token: str | None = field(default=None, repr=False)
    actor_token_type: str | None = None
    resource: str | None = None
    audience: str | None = None
    scope: str | None = None
    requested_token_type: str | None = None
    client_secret: str | None = field(default=None, repr=False)
    private_key_jwt: PrivateKeyJwt | None = None
    mtls: MtlsClientAuth | None = None
    client_auth_method: ClientAuthMethod | None = None


@dataclass(frozen=True, kw_only=True, repr=False, eq=False)
class TokenExchangeResponse(BaseResponse):
    """Response from a token exchange request (RFC 8693).

    Check ``is_successful`` before accessing ``token`` or
    ``issued_token_type``.  The ``token`` dict contains standard
    OAuth 2.0 token fields (``access_token``, ``token_type``, etc.).

    A success response without non-empty string ``access_token``,
    ``token_type`` and ``issued_token_type`` members (RFC 6749 §5.1,
    RFC 8693 §2.2.1), or one that is not a JSON object, fails with
    ``error_kind`` :attr:`TokenErrorKind.INVALID_TOKEN_RESPONSE`; an OAuth
    error response leaves ``error_kind`` ``None``.
    """

    _guarded_fields: ClassVar[frozenset[str]] = frozenset(
        {"token", "issued_token_type"}
    )
    _secret_fields: ClassVar[frozenset[str]] = frozenset({"token"})

    error_kind: TokenErrorKind | None = None
    token: dict | None = None
    issued_token_type: str | None = None


# ============================================================================
# Token Revocation Models - RFC 7009
# ============================================================================


@dataclass(frozen=True, kw_only=True)
class TokenRevocationRequest(BaseRequest):
    """Request for OAuth 2.0 Token Revocation (RFC 7009).

    Attributes:
        address: The revocation endpoint URL.
        token: The token to revoke. Empty raises
            :class:`~py_identity_model.exceptions.InvalidArgumentError`
            (``MISSING``) when the request is built (RFC 7009 §2.1).
        client_id: The client identifier for authentication.
        token_type_hint: Optional hint — ``"access_token"`` or ``"refresh_token"``.
        client_secret: Client secret for authentication (optional for public clients).
        client_auth_method: How to authenticate the client. ``None`` (default)
            picks by precedence: ``private_key_jwt``, then ``mtls``, then
            ``client_secret`` as HTTP Basic, else public. An explicit method
            needs its own credential and is the only one sent; see
            :class:`ClientAuthMethod`. ``mtls``, when set, is
            always presented at the TLS layer, because it also binds tokens
            to the certificate (RFC 8705 §3) whichever method authenticates.
    """

    token: str = field(repr=False)
    client_id: str
    token_type_hint: str | None = None
    client_secret: str | None = field(default=None, repr=False)
    private_key_jwt: PrivateKeyJwt | None = None
    mtls: MtlsClientAuth | None = None
    client_auth_method: ClientAuthMethod | None = None

    def __post_init__(self) -> None:
        # RFC 7009 §2.1: token is REQUIRED; an empty one would revoke nothing
        # while a server's HTTP 200 (§2.2) reads as success. Refused when built.
        _require_value(self, "token", self.token)


@dataclass(frozen=True, kw_only=True, repr=False, eq=False)
class TokenRevocationResponse(BaseResponse):
    """Response from a token revocation endpoint (RFC 7009).

    A successful revocation returns ``is_successful=True`` with no data
    fields.  Per RFC 7009, the server responds with 200 even if the token
    was already invalid.
    """


# ============================================================================
# UserInfo Models - OpenID Connect Core 1.0 Section 5.3
# ============================================================================


class UserInfoTokenPlacement(Enum):
    """Where a UserInfo request carries the access token.

    A request uses exactly one of these (RFC 6750 §2).
    """

    AUTHORIZATION_HEADER = "authorization_header"
    """``GET`` with the token in the ``Authorization`` header (RFC 6750 §2.1),
    the method OIDC Core 1.0 §5.3.1 recommends."""

    FORM_BODY = "form_body"
    """``POST`` with the token as the form-encoded ``access_token`` body
    parameter and no ``Authorization`` header (RFC 6750 §2.2)."""


@dataclass(frozen=True, kw_only=True)
class UserInfoRequest(BaseRequest):
    """Request for the OpenID Connect UserInfo endpoint.

    Attributes:
        address: The UserInfo endpoint URL.
        token: A valid access token with ``openid`` scope.  An empty token
            raises :class:`~py_identity_model.exceptions.InvalidArgumentError`
            (``InvalidArgumentKind.MISSING``) when the request is built.
        expected_sub: The ``sub`` of the ID token the access token was issued
            with.  Required, keyword-only and non-empty (an empty value raises
            :class:`~py_identity_model.exceptions.InvalidArgumentError` when the
            request is built): OIDC Core 1.0 §5.3.2 says the
            UserInfo ``sub`` MUST exactly match the ID token's ``sub``, so a
            response whose ``sub`` differs fails with
            :attr:`UserInfoErrorKind.SUB_MISMATCH`.  A signed or encrypted
            (``application/jwt``) response cannot be checked here and fails
            with :attr:`UserInfoErrorKind.UNVERIFIABLE_SUB`, keeping the JWT
            on ``unverified_jwt``.  To use it, verify it with
            ``validate_token`` (``py_identity_model`` or
            ``py_identity_model.aio``) against the issuer's JWKS, with
            ``audience`` set to your client_id and the OP issuer as the
            expected ``iss`` (``perform_disco=True`` with the discovery URL
            does both), then compare the validated ``sub`` with the ID
            token's before using any claim.
        dpop_key: When set, the UserInfo request is DPoP-bound (RFC 9449): the
            access token is presented with ``Authorization: DPoP <token>`` and
            a resource-request DPoP proof (carrying the ``ath`` access-token
            hash) is attached, honoring the ``use_dpop_nonce`` challenge with a
            single retry.  Required to use a sender-constrained access token at
            the resource server (FAPI 2.0).
        mtls: When set, the UserInfo/resource request presents this client
            certificate at the TLS layer (RFC 8705) — required to use an mTLS
            certificate-bound access token at the resource server.
        token_placement: Where the access token is sent, a
            :class:`UserInfoTokenPlacement`.  The default is the
            ``Authorization`` header.  Use
            :attr:`UserInfoTokenPlacement.FORM_BODY` only when the header
            cannot reach the endpoint (RFC 6750 §2.2).  Anything else raises
            :class:`~py_identity_model.exceptions.InvalidArgumentError`
            (``InvalidArgumentKind.INVALID_TYPE``) when the request is built.
            ``FORM_BODY`` with a ``dpop_key`` is refused the same way
            (``InvalidArgumentKind.CONFLICT``): a DPoP-bound token is sent in
            the header with the ``DPoP`` scheme (RFC 9449 §7.1).
    """

    token: str = field(repr=False)
    expected_sub: str = field(kw_only=True)
    dpop_key: DPoPKey | None = None
    mtls: MtlsClientAuth | None = None
    token_placement: UserInfoTokenPlacement = (
        UserInfoTokenPlacement.AUTHORIZATION_HEADER
    )

    def __post_init__(self) -> None:
        # Refused when the request is built, so no request is ever sent with
        # an empty value. RFC 6750 §2.1: a Bearer token has at least one
        # character. OIDC Core 1.0 §5.3.2: an empty expected_sub can never be
        # an ID token sub.
        for name, value in (("token", self.token), ("expected_sub", self.expected_sub)):
            if not value:
                raise InvalidArgumentError(
                    name,
                    InvalidArgumentKind.MISSING,
                    f"UserInfoRequest.{name} must not be empty",
                )
        if not isinstance(self.token_placement, UserInfoTokenPlacement):
            raise InvalidArgumentError(
                "token_placement",
                InvalidArgumentKind.INVALID_TYPE,
                "UserInfoRequest.token_placement must be a UserInfoTokenPlacement, "
                f"got {type(self.token_placement).__name__}",
            )
        if (
            self.token_placement is UserInfoTokenPlacement.FORM_BODY
            and self.dpop_key is not None
        ):
            raise InvalidArgumentError(
                "token_placement",
                InvalidArgumentKind.CONFLICT,
                "UserInfoRequest.token_placement FORM_BODY cannot be used with "
                "dpop_key: a DPoP-bound token is sent in the Authorization header "
                "(RFC 9449 §7.1)",
            )


class UserInfoErrorKind(Enum):
    """Why a UserInfo response failed, set on ``UserInfoResponse.error_kind``."""

    MISSING_SUB = "missing_sub"
    """The response has no non-empty string ``sub`` (OIDC Core 1.0 §5.3.2)."""

    SUB_MISMATCH = "sub_mismatch"
    """The response ``sub`` differs from the request's ``expected_sub``, the
    ID token ``sub`` (OIDC Core 1.0 §5.3.2)."""

    UNVERIFIABLE_SUB = "unverifiable_sub"
    """The response is a signed or encrypted JWT (``application/jwt``), whose
    ``sub`` this client cannot verify against ``expected_sub``. The JWT is on
    the response's ``unverified_jwt``: verify a signed one with
    ``validate_token`` against the issuer's JWKS (``audience`` = your
    client_id, ``iss`` = the OP issuer; ``perform_disco=True`` with the
    discovery URL), then compare its ``sub`` with the ID token's before using
    any claim (OIDC Core 1.0 §5.3.2). An encrypted one must be decrypted
    first."""


@dataclass(frozen=True, kw_only=True, repr=False, eq=False)
class UserInfoResponse(BaseResponse):
    """Response from the UserInfo endpoint.

    Check ``is_successful`` before accessing ``claims`` or ``raw``.

    ``unverified_jwt`` holds the JWT of a response refused with
    :attr:`UserInfoErrorKind.UNVERIFIABLE_SUB`, so the caller can verify its
    signature, then compare its ``sub`` with the ID token's before using any
    claim (OIDC Core 1.0 §5.3.2, §5.3.4); it is ``None`` otherwise.
    """

    _guarded_fields: ClassVar[frozenset[str]] = frozenset({"claims", "raw"})
    _secret_fields: ClassVar[frozenset[str]] = frozenset({"unverified_jwt"})

    error_kind: UserInfoErrorKind | None = None
    unverified_jwt: str | None = None
    claims: dict | None = None
    raw: str | None = None


# ============================================================================
# Dynamic Client Registration Models - RFC 7591 / RFC 7592
# ============================================================================


@dataclass(frozen=True, kw_only=True)
class ClientRegistrationRequest(BaseRequest):
    """Request to register a client (RFC 7591 Section 3, OIDC Registration 1.0).

    The optional ``response_types``, ``grant_types``, ``application_type``,
    ``contacts``, ``client_name``, ``logo_uri``, ``client_uri``,
    ``policy_uri``, ``tos_uri``, ``token_endpoint_auth_method``, ``scope``,
    and ``jwks_uri`` fields carry the client metadata of RFC 7591 Section 2.

    Attributes:
        address: The client registration endpoint URL.
        redirect_uris: Redirection URIs registered for the client.
        extra_metadata: Additional metadata merged into the request body
            (e.g. ``sector_identifier_uri``, ``subject_type``) so OIDC-specific
            fields flow without a dedicated attribute.
        initial_access_token: Optional bearer token for a protected
            registration endpoint (RFC 7591 Section 3).
    """

    redirect_uris: list[str]
    response_types: list[str] | None = None
    grant_types: list[str] | None = None
    application_type: str | None = None
    contacts: list[str] | None = None
    client_name: str | None = None
    logo_uri: str | None = None
    client_uri: str | None = None
    policy_uri: str | None = None
    tos_uri: str | None = None
    token_endpoint_auth_method: str | None = None
    scope: str | None = None
    jwks_uri: str | None = None
    extra_metadata: dict | None = None
    initial_access_token: str | None = field(default=None, repr=False)


@dataclass(frozen=True, kw_only=True)
class ClientReadRequest(BaseRequest):
    """Request to read a client configuration (RFC 7592 Section 2.1).

    Attributes:
        address: The client's ``registration_client_uri``.
        registration_access_token: Bearer token issued at registration.
    """

    registration_access_token: str = field(repr=False)


@dataclass(frozen=True, kw_only=True)
class ClientUpdateRequest(BaseRequest):
    """Request to update a client configuration (RFC 7592 Section 2.2).

    The PUT body MUST include ``client_id`` and the full client metadata;
    omitted fields are treated by the server as removed.

    Attributes:
        address: The client's ``registration_client_uri``.
        registration_access_token: Bearer token issued at registration.
        client_id: The registered client identifier (required in the body).
        redirect_uris: Full redirect URI list to persist.
        client_secret: Current client secret, echoed back when required.
        extra_metadata: Additional metadata merged into the request body.
    """

    registration_access_token: str = field(repr=False)
    client_id: str
    redirect_uris: list[str]
    response_types: list[str] | None = None
    grant_types: list[str] | None = None
    application_type: str | None = None
    contacts: list[str] | None = None
    client_name: str | None = None
    logo_uri: str | None = None
    client_uri: str | None = None
    policy_uri: str | None = None
    tos_uri: str | None = None
    token_endpoint_auth_method: str | None = None
    scope: str | None = None
    jwks_uri: str | None = None
    client_secret: str | None = field(default=None, repr=False)
    extra_metadata: dict | None = None


@dataclass(frozen=True, kw_only=True)
class ClientDeleteRequest(BaseRequest):
    """Request to deregister a client (RFC 7592 Section 2.3).

    Attributes:
        address: The client's ``registration_client_uri``.
        registration_access_token: Bearer token issued at registration.
    """

    registration_access_token: str = field(repr=False)


@dataclass(frozen=True, kw_only=True, repr=False, eq=False)
class ClientRegistrationResponse(BaseResponse):
    """Response from the client registration endpoint (RFC 7591 / RFC 7592).

    Returned by register, read, and update operations.  Check
    ``is_successful`` before accessing ``client_id``, ``client_secret``,
    ``registration_access_token`` or ``registration_client_uri``.
    ``metadata`` echoes the full client configuration returned by the server.
    """

    _guarded_fields: ClassVar[frozenset[str]] = frozenset(
        {
            "client_id",
            "client_secret",
            "registration_access_token",
            "registration_client_uri",
        }
    )
    _secret_fields: ClassVar[frozenset[str]] = frozenset(
        {"client_secret", "registration_access_token"}
    )

    client_id: str | None = None
    client_secret: str | None = None
    client_id_issued_at: int | None = None
    client_secret_expires_at: int | None = None
    registration_access_token: str | None = None
    registration_client_uri: str | None = None
    metadata: dict | None = None


@dataclass(frozen=True, kw_only=True, repr=False, eq=False)
class ClientDeleteResponse(BaseResponse):
    """Response from deregistering a client (RFC 7592 Section 2.3).

    A successful deletion returns ``is_successful=True`` with no data fields
    (the server responds with 204 No Content).
    """


# ============================================================================
# Token Validation Models
# ============================================================================


@dataclass(frozen=True, kw_only=True)
class TokenValidationConfig:
    """
    Configuration for JWT token validation.

    Attributes:
        perform_disco: Whether to perform discovery to fetch JWKS and issuer
        key: Public key for JWT verification (manual mode, ``perform_disco=False``).
            Accepts either a :class:`JsonWebKey` — exactly what ``get_jwks``
            returns, so a key can round-trip straight back in — or a plain JWK
            ``dict`` (``{"kty": "RSA", "n": ..., "e": ...}``). ``None``-valued
            members are ignored during conversion, so a public key is never
            misclassified as private.
        audience: Expected audience claim(s) in the token
        algorithms: Allowed signing algorithms (e.g., ``['PS256', 'ES256']``).
            When ``None`` (the default), discovery and manual mode both allow
            ``DEFAULT_ALLOWED_ALGORITHMS``: RS256/384/512, PS256/384/512,
            ES256/384/512 and EdDSA (Go's default; Rust's lacks ES512). The
            set has no HMAC algorithm, so a public key is never used as an
            HMAC secret; ``HS*`` must be listed explicitly. Whatever the
            algorithm, an RSA verification key under 2048 bits (RFC 7518
            §3.3) or an EC key under 224 bits (FAPI 2.0 SP §5.4.1) raises
            ``WeakKeyException``.
        issuer: Expected issuer claim.  A single string or a list of
            accepted issuers. Used with ``perform_disco=False``. In discovery
            mode it is not used: ``iss`` is checked against the discovery
            document's ``issuer``, or against ``token_issuers`` when
            ``validate_token`` is given them.
        subject: Expected ``sub`` claim.  Validated after decoding.
        options: Additional PyJWT decode options (e.g., {'require': ['sub']}).
            They cannot weaken a check: ``verify_signature``, ``verify_exp``,
            ``verify_nbf`` and ``verify_iat`` can never be ``False``;
            ``verify_aud`` cannot be ``False`` while ``audience`` is set, nor
            ``verify_iss`` while an issuer is set or discovered; ``require``
            must be a list of claim names. A violation raises
            ``ConfigurationException``.
        claims_validator: Optional injectable claims validator, run after the
                         standard checks pass. A ``ClaimsValidator`` is any
                         callable ``(claims) -> None`` — sync, or async in the
                         async context — that raises ``ClaimsValidationError``
                         (carrying a structured ``reason``/``claim``) to reject.
                         The decoded claims dict is passed as the only argument.
                         Any raised exception rejects the token; a
                         ``ClaimsValidationError`` (or any
                         ``TokenValidationException``) propagates with its reason
                         intact, other exceptions become a generic failure.
                         Compose several with ``combine_claims_validators`` and
                         reuse ``require_claims`` / ``require_claim_value`` /
                         ``require_scopes``.
        leeway: Clock skew tolerance in seconds for ``exp`` and ``nbf``
            claims.  Useful when clocks between the issuer and this
            server are not perfectly synchronized.
        allowed_issuers: Optional allowlist of approved issuer identifiers.
            **Purely opt-in.** When ``None`` (the default) discovery is assumed
            authoritative and its issuer is used as-is — default behaviour is
            unchanged. When set, the issuer used to validate the token (the
            discovery document's issuer in discovery mode, otherwise ``issuer``)
            MUST be a member, checked *before* the discovery result is trusted.
            Set it only for multi-tenant callers that resolve discovery from an
            untrusted token's ``iss`` — without it an attacker who stands up their
            own tenant and mints a validly-signed token would pass validation.
        token_issuers: Optional list of the ``iss`` values ``validate_token``
            accepts in discovery mode, for one provider that signs tokens with
            several issuer values from one key set (for example a session
            token whose issuer is not a URL). **Opt-in.** When ``None`` (the
            default) ``iss`` must equal the discovery document's ``issuer``.
            When set, ``iss`` must be one of the listed values instead; the
            discovery document still supplies the keys. The list replaces the
            discovery issuer, so list that too to accept it. The ``iss`` check
            is never off. Every listed value is accepted from the keys of the
            discovery document the caller points at, so the list belongs to
            one provider: the discovery document's ``issuer`` must be in the
            list, or be the single entry of ``allowed_issuers``, else
            ``InvalidIssuerException``. ``ConfigurationException`` when the
            list is empty, has a blank or non-string entry, is set with
            ``perform_disco=False`` (use ``issuer``), or is set with an
            ``allowed_issuers`` of more than one entry. ``validate_id_token``
            and ``validate_logout_token`` ignore it: their ``iss`` must equal
            the discovery issuer (OIDC Core §3.1.3.7 step 2, Back-Channel
            Logout 1.0 §2.6).
        discovery_policy: Optional :class:`DiscoveryPolicy` applied to the
            discovery document (and its advertised endpoints) on the cached
            ``validate_token`` path. When ``None`` (the default) a policy is
            derived from ``require_https`` alone — behaviour is unchanged. Set it
            to reach any of the other policy knobs (``validate_issuer``,
            ``validate_endpoints``, ``additional_endpoint_base_addresses``,
            ``authority``, ``allow_loopback_endpoints``, ``allow_http_on_loopback``)
            while still using the built-in discovery/JWKS TTL cache, instead of
            calling ``get_discovery_document`` directly and re-implementing
            caching. When provided, ``discovery_policy`` **takes precedence over**
            ``require_https`` (the policy's own ``require_https`` governs). The
            discovery cache is partitioned by the full policy, so a response
            admitted under a lax policy is never served to a stricter caller.
        required_binding: The sender constraint every access token must carry
            (:class:`TokenBinding`). ``NONE`` (the default) requires no
            binding, but a bound access token is still checked: against
            ``presentation=`` when one is given, and rejected without one (RFC
            9449 §7.2, RFC 8705 §3). ``DPOP`` requires a ``cnf.jkt`` token with
            a valid DPoP proof (RFC 9449 §7.1); ``MTLS`` requires a
            ``cnf["x5t#S256"]`` token and the bound client certificate (RFC
            8705 §3). Either needs ``presentation=`` on ``validate_token``,
            else ``ConfigurationException``. ``validate_id_token`` and
            ``validate_logout_token`` ignore it.
        dpop: :class:`DPoPVerificationOptions` for DPoP proofs (allowed
            algorithms, ``iat`` window, your ``jti`` replay cache). ``None``
            means a DPoP-bound token raises ``ConfigurationException``, so
            ``required_binding=DPOP`` with no ``dpop`` raises it here.
        check_token_kind: Refuse a JWT of another kind (RFC 8725 §3.12). On by
            default. ``validate_token``, ``validate_id_token`` and
            ``validate_logout_token`` each refuse a ``typ`` header that names
            another kind, and the first two refuse a Logout Token by its
            ``events`` claim. ``False`` turns off only those checks, for a
            provider that sends a wrong ``typ``: a token the same issuer signed
            for the same audience for another purpose is then accepted. The
            Logout Token rules (``events`` required, ``nonce`` prohibited)
            always run. Any value but a ``bool`` raises
            ``ConfigurationException`` here.

    Examples:
        >>> # Multi-tenant with clock skew tolerance
        >>> config = TokenValidationConfig(
        ...     perform_disco=True,
        ...     audience="my-api",
        ...     issuer=[
        ...         "https://idp1.example.com",
        ...         "https://idp2.example.com",
        ...     ],
        ...     leeway=30,
        ... )

        >>> # Custom claims validation
        >>> def validate_custom_claims(claims: dict) -> None:
        ...     if claims.get("role") != "admin":
        ...         raise ValueError("User is not an admin")
        >>>
        >>> config = TokenValidationConfig(
        ...     perform_disco=True,
        ...     claims_validator=validate_custom_claims,
        ... )
    """

    perform_disco: bool
    # An ``oct`` or private JWK is a secret, so the key stays out of ``repr``.
    key: dict | JsonWebKey | None = field(default=None, repr=False)
    audience: str | None = None
    algorithms: list[str] | None = None
    issuer: str | list[str] | None = None
    subject: str | None = None
    options: dict | None = None
    claims_validator: Callable | None = None
    require_https: bool = True
    leeway: float | None = None
    allowed_issuers: list[str] | None = None
    token_issuers: list[str] | None = None
    discovery_policy: DiscoveryPolicy | None = None
    required_binding: TokenBinding = TokenBinding.NONE
    dpop: DPoPVerificationOptions | None = None
    check_token_kind: bool = True

    def __post_init__(self) -> None:
        if self.required_binding is TokenBinding.DPOP and self.dpop is None:
            raise ConfigurationException(REQUIRED_DPOP_WITHOUT_OPTIONS_MESSAGE)
        # None or "" from an unset setting must not turn a security check off.
        if not isinstance(self.check_token_kind, bool):
            raise ConfigurationException("check_token_kind must be a bool")


__all__ = [
    # Authorization Code Token
    "AuthorizationCodeTokenRequest",
    "AuthorizationCodeTokenResponse",
    # Base Classes
    "BaseRequest",
    "BaseResponse",
    # Token Client
    "ClientCredentialsTokenRequest",
    "ClientCredentialsTokenResponse",
    # Dynamic Client Registration
    "ClientDeleteRequest",
    "ClientDeleteResponse",
    "ClientReadRequest",
    "ClientRegistrationRequest",
    "ClientRegistrationResponse",
    "ClientUpdateRequest",
    # Device Authorization Grant
    "DeviceAuthorizationRequest",
    "DeviceAuthorizationResponse",
    "DeviceTokenRequest",
    "DeviceTokenResponse",
    # Discovery
    "DiscoveryDocumentRequest",
    "DiscoveryDocumentResponse",
    "JsonWebAlgorithmsKeyTypes",
    "JsonWebKey",
    "JsonWebKeyParameterNames",
    "JwksRequest",
    "JwksResponse",
    # Pushed Authorization Request
    "PushedAuthorizationRequest",
    "PushedAuthorizationResponse",
    # Refresh Token
    "RefreshTokenRequest",
    "RefreshTokenResponse",
    "TokenErrorKind",
    # Token Exchange
    "TokenExchangeRequest",
    "TokenExchangeResponse",
    # Token Introspection
    "TokenIntrospectionRequest",
    "TokenIntrospectionResponse",
    # Token Revocation
    "TokenRevocationRequest",
    "TokenRevocationResponse",
    # Token Validation
    "TokenValidationConfig",
    # UserInfo
    "UserInfoRequest",
    "UserInfoResponse",
]
