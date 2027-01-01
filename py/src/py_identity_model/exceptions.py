"""
Exception hierarchy for py-identity-model.

This module defines a comprehensive exception hierarchy for all errors
that can occur during OAuth 2.0 and OpenID Connect operations.
"""

from __future__ import annotations

from enum import Enum
from typing import TYPE_CHECKING


if TYPE_CHECKING:
    from .core.client_auth_method import ClientAuthMethod


def _rebuild_exception[E: BaseException](cls: type[E], args: tuple[object, ...]) -> E:
    """Rebuild an exception for pickle and copy without calling ``__init__``.

    ``BaseException.__reduce__`` rebuilds with ``cls(*args)``, where ``args``
    is what the class handed to ``Exception.__init__``: the message alone. A
    subclass whose ``__init__`` takes anything else (a ``kind``, a ``kid``, no
    argument at all) then fails to unpickle, or rebuilds a different message.
    ``cls.__new__`` sets ``args`` and runs no ``__init__``; the instance
    attributes come back from the pickled ``__dict__``.
    """
    return cls.__new__(cls, *args)


class PyIdentityModelException(Exception):
    """Base exception for all py-identity-model errors.

    Every subclass can be pickled and copied whatever its ``__init__`` takes:
    the type, ``args`` and every instance attribute are preserved.
    """

    def __init__(self, message: str, details: dict | None = None):
        """
        Initialize a PyIdentityModelException.

        Args:
            message: The error message.
            details: Optional dictionary containing additional error context.
        """
        super().__init__(message)
        self.message = message
        self.details = details or {}

    def __reduce__(self) -> tuple[object, ...]:
        """Pickle and copy by state, never by calling ``__init__`` again."""
        return _rebuild_exception, (type(self), self.args), vars(self).copy()


class ValidationException(PyIdentityModelException):
    """Raised when validation fails."""


class TokenValidationErrorKind(Enum):
    """Stable categories for JWT and ID Token validation failures."""

    UNCLASSIFIED = "id_token_validation"
    ISSUER = "invalid_issuer"
    AUDIENCE = "invalid_audience"
    EXPIRATION = "invalid_expiration"
    ISSUED_AT = "invalid_issued_at"
    SUBJECT = "invalid_subject"
    SIGNATURE = "invalid_signature"
    KEY_SELECTION = "key_selection"
    ALGORITHM = "invalid_algorithm"
    ALGORITHM_NONE = "alg_none"
    NONCE = "nonce_mismatch"
    AT_HASH = "invalid_at_hash"
    C_HASH = "invalid_c_hash"
    AUTH_TIME = "invalid_auth_time"
    TOKEN_TYPE = "invalid_token_type"
    """The JWT is another kind of token (RFC 8725 §3.12)."""


class TokenValidationException(ValidationException):
    """Raised when token validation fails."""

    _default_validation_kind = TokenValidationErrorKind.UNCLASSIFIED

    def __init__(
        self,
        message: str,
        token_part: str | None = None,
        details: dict | None = None,
        *,
        validation_kind: TokenValidationErrorKind | None = None,
    ):
        """
        Initialize a TokenValidationException.

        Args:
            message: The error message.
            token_part: The part of the token that failed validation
                       ('header', 'payload', or 'signature').
            details: Optional dictionary containing additional error context.
            validation_kind: Why token validation rejected the token.
        """
        super().__init__(message, details)
        self.token_part = token_part
        self.validation_kind = validation_kind or self._default_validation_kind


class NumericDateClaim(Enum):
    """A registered JWT claim whose value MUST be a NumericDate: a JSON number
    of seconds since the epoch (RFC 7519 §2)."""

    EXP = "exp"
    """Expiration time (RFC 7519 §4.1.4)."""
    NBF = "nbf"
    """Not before (RFC 7519 §4.1.5)."""
    IAT = "iat"
    """Issued at (RFC 7519 §4.1.6)."""


class NumericDateClaimError(TokenValidationException):
    """Raised when a present ``exp``, ``nbf`` or ``iat`` is not a JSON number.

    RFC 7519 §4.1.4-§4.1.6 and OpenID Connect Core 1.0 §2: the value MUST be a
    number containing a NumericDate. A numeric string is not coerced, a
    boolean is not a number, and ``null`` names no time. ``claim`` says which
    one; ``details["claim"]`` carries its name.
    """

    def __init__(self, claim: NumericDateClaim) -> None:
        self.claim = claim
        super().__init__(
            f"'{claim.value}' claim must be a JSON number (NumericDate)",
            token_part="payload",
            details={"claim": claim.value},
            validation_kind=(
                TokenValidationErrorKind.EXPIRATION
                if claim is NumericDateClaim.EXP
                else TokenValidationErrorKind.ISSUED_AT
            ),
        )


class MalformedTokenException(TokenValidationException):
    """Raised when a token is not a well-formed compact JWS (RFC 7515 §7.1).

    The token does not have three segments, a segment is not valid base64url,
    or the header or payload is not a JSON object. The decoder's own error is
    chained as ``__cause__``.
    """


class SignatureVerificationException(TokenValidationException):
    """Raised when token signature verification fails."""

    _default_validation_kind = TokenValidationErrorKind.SIGNATURE

    def __init__(self, message: str, details: dict | None = None):
        super().__init__(message, token_part="signature", details=details)


class TokenExpiredException(TokenValidationException):
    """Raised when token has expired."""

    _default_validation_kind = TokenValidationErrorKind.EXPIRATION

    def __init__(self, message: str, details: dict | None = None):
        super().__init__(message, token_part="payload", details=details)


class InvalidAudienceException(TokenValidationException):
    """Raised when audience validation fails."""

    _default_validation_kind = TokenValidationErrorKind.AUDIENCE

    def __init__(self, message: str, details: dict | None = None):
        super().__init__(message, token_part="payload", details=details)


class InvalidIssuerException(TokenValidationException):
    """Raised when issuer validation fails."""

    _default_validation_kind = TokenValidationErrorKind.ISSUER

    def __init__(self, message: str, details: dict | None = None):
        super().__init__(message, token_part="payload", details=details)


class KeyNotFoundException(TokenValidationException):
    """Raised when no signing key in the JWK Set can verify a token.

    Only keys whose ``use`` is absent or ``sig`` are signing keys
    (RFC 7517 §4.2); a ``use: enc`` key is never used to verify a signature.
    Raised for a ``kid`` that names no signing key, after the forced JWKS
    refresh a kid miss triggers, and for a token with no ``kid`` when the set
    holds no signing key. ``details["kid"]`` is the header ``kid`` (``None``
    when absent) and ``details["available_kids"]`` the signing keys' ids.
    """

    _default_validation_kind = TokenValidationErrorKind.KEY_SELECTION

    def __init__(self, message: str, kid: str | None, available_kids: list):
        super().__init__(
            message,
            token_part="header",
            details={"kid": kid, "available_kids": available_kids},
        )


class AmbiguousKeyException(TokenValidationException):
    """Raised when a token with no ``kid`` matches more than one JWK.

    With no ``kid`` in the JOSE header, only signing keys (``use`` absent or
    ``sig``, RFC 7517 §4.2) are candidates; they are narrowed to keys whose
    ``alg`` is absent or equals the header ``alg`` (§4.4) and whose ``kty``
    matches it, each of those two steps applied only when it leaves a key.
    More than one key left means the verification key cannot be chosen. This
    is distinct from :class:`KeyNotFoundException`, raised when no signing
    key matches.
    ``details["available_kids"]`` lists the remaining keys' ids and
    ``details["key_count"]`` their number.
    """

    _default_validation_kind = TokenValidationErrorKind.KEY_SELECTION

    def __init__(self, message: str, available_kids: list, key_count: int):
        super().__init__(
            message,
            token_part="header",
            details={"available_kids": available_kids, "key_count": key_count},
        )


class KeyAlgorithmMismatchException(TokenValidationException):
    """Raised when the key chosen to verify a token declares another ``alg``.

    A JWK that declares ``alg`` is meant for that algorithm only
    (RFC 7517 §4.4), so a token whose header ``alg`` differs is not verified
    with it, whether the key was found by ``kid`` or selected without one.
    ``details`` carries the key's ``kid`` and ``key_alg`` and the token's
    ``jwt_alg``.
    """

    _default_validation_kind = TokenValidationErrorKind.KEY_SELECTION


class WeakKeyException(TokenValidationException):
    """Raised when the key chosen to verify a token is below the strength floor.

    An RSA key needs a modulus of at least 2048 bits (RFC 7518 §3.3, §3.5) and
    an EC key a coordinate of at least 224 bits (FAPI 2.0 Security Profile
    §5.4.1). OKP keys have a fixed size and no floor. The key is not skipped:
    choosing it and finding it too weak fails validation, with no JWK Set
    refresh. ``details`` holds the key's ``kid`` (``None`` when absent),
    ``kty``, its size in ``bits`` and the ``min_bits`` it needed.
    """

    _default_validation_kind = TokenValidationErrorKind.KEY_SELECTION

    def __init__(
        self, message: str, kid: str | None, kty: str, bits: int, min_bits: int
    ):
        super().__init__(
            message,
            token_part="header",
            details={"kid": kid, "kty": kty, "bits": bits, "min_bits": min_bits},
        )


class LogoutTokenValidationException(TokenValidationException):
    """Raised when Back-Channel Logout token validation fails.

    Covers the Logout-Token-specific rules from OpenID Connect Back-Channel
    Logout 1.0 §2.4 (required ``events`` member, ``sub``/``sid`` presence, and
    the ``nonce`` prohibition) that sit on top of standard JWT validation.
    """


class IdTokenValidationException(TokenValidationException):
    """Raised when OpenID Connect ID Token profile validation fails.

    Covers the ID-Token-specific rules from OpenID Connect Core 1.0 §3.1.3.7
    and §3.3.2.11 (required ``sub``, the opt-in ``azp`` authorized-party rules,
    ``nonce`` binding, ``auth_time``/``max_age`` freshness, and the
    ``at_hash``/``c_hash`` token/code binding) that sit on top of standard JWT
    validation.

    Subclasses ``TokenValidationException`` (mirroring
    ``LogoutTokenValidationException``) rather than ``ValidationException``
    directly: an ID-Token profile failure is a token-validation failure, so
    callers using the idiomatic ``except TokenValidationException`` fail
    **closed** on it. As a sibling it would escape that handler and fail open.
    """


class UntrustedAudienceException(IdTokenValidationException):
    """Raised when an ID Token carries an audience the client does not trust.

    OpenID Connect Core 1.0 §3.1.3.7 step 3: the ID Token MUST be rejected if
    it contains additional audiences not trusted by the Client. The trusted
    set is the client's ``client_id`` plus any caller-supplied
    ``trusted_audiences``. ``details["untrusted_audiences"]`` lists the
    rejected values.
    """

    _default_validation_kind = TokenValidationErrorKind.AUDIENCE

    def __init__(self, message: str, untrusted_audiences: list):
        super().__init__(
            message,
            token_part="payload",
            details={"untrusted_audiences": untrusted_audiences},
        )


class IdTokenRequiredClaim(Enum):
    """An ID Token claim OpenID Connect Core 1.0 §2 marks REQUIRED and that
    standard JWT validation does not itself require."""

    EXP = "exp"
    """Expiration time (§2; checked in §3.1.3.7 step 9)."""
    IAT = "iat"
    """Issued-at time (§2)."""


class IdTokenMissingClaimError(IdTokenValidationException):
    """Raised when an ID Token lacks a claim OpenID Connect Core 1.0 §2 marks
    REQUIRED. ``claim`` says which one; ``details["claim"]`` carries its name.
    """

    def __init__(self, claim: IdTokenRequiredClaim) -> None:
        self.claim = claim
        super().__init__(
            f"ID token missing required '{claim.value}' claim",
            token_part="payload",
            details={"claim": claim.value},
            validation_kind=(
                TokenValidationErrorKind.EXPIRATION
                if claim is IdTokenRequiredClaim.EXP
                else TokenValidationErrorKind.ISSUED_AT
            ),
        )


class IdTokenNonceError(IdTokenValidationException):
    """Raised when an ID Token's ``nonce`` is not the one the client sent.

    OpenID Connect Core 1.0 §2 and §3.1.3.7 step 11: the claim is absent or
    differs from the nonce sent, or is present when none was sent.
    """

    _default_validation_kind = TokenValidationErrorKind.NONCE

    def __init__(self, message: str) -> None:
        super().__init__(message, token_part="payload")


class RefreshContinuityClaim(Enum):
    """An ID Token claim OpenID Connect Core 1.0 §12.2 requires a refreshed
    ID Token to carry over from the ID Token of the original authentication."""

    ISS = "iss"
    """Issuer: MUST be the same as in the original ID Token."""
    SUB = "sub"
    """Subject: MUST be the same as in the original ID Token."""
    AUD = "aud"
    """Audience: MUST be the same as in the original ID Token."""
    IAT = "iat"
    """Issued at: MUST represent the time the new ID Token is issued, so it
    cannot be earlier than the original's."""
    AUTH_TIME = "auth_time"
    """Authentication time: if the refreshed ID Token carries ``auth_time``,
    it MUST represent the time of the original authentication: a NumericDate
    equal to the original's ``auth_time`` or, when the original carried none,
    no later than the original's ``iat``. A refreshed token that leaves the
    claim out is not checked; a present non-NumericDate value (``null``
    included) fails."""


_CONTINUITY_KIND = {
    RefreshContinuityClaim.ISS: TokenValidationErrorKind.ISSUER,
    RefreshContinuityClaim.SUB: TokenValidationErrorKind.SUBJECT,
    RefreshContinuityClaim.AUD: TokenValidationErrorKind.AUDIENCE,
    RefreshContinuityClaim.IAT: TokenValidationErrorKind.ISSUED_AT,
    RefreshContinuityClaim.AUTH_TIME: TokenValidationErrorKind.AUTH_TIME,
}


class IdTokenRefreshContinuityError(IdTokenValidationException):
    """Raised when an ID Token returned by a refresh breaks continuity with
    the ID Token of the original authentication (OpenID Connect Core 1.0
    §12.2). ``claim`` says which rule failed; ``details["claim"]`` carries its
    name, and ``validation_kind`` the matching :class:`TokenValidationErrorKind`.
    """

    def __init__(self, claim: RefreshContinuityClaim) -> None:
        self.claim = claim
        message = (
            "Refreshed ID token 'iat' is earlier than the original ID token's "
            "'iat' (OIDC Core §12.2)"
            if claim is RefreshContinuityClaim.IAT
            else "Refreshed ID token 'auth_time' is not the time of the original "
            "authentication (OIDC Core §12.2)"
            if claim is RefreshContinuityClaim.AUTH_TIME
            else f"Refreshed ID token '{claim.value}' differs from the original "
            "ID token's (OIDC Core §12.2)"
        )
        super().__init__(
            message,
            token_part="payload",
            details={"claim": claim.value},
            validation_kind=_CONTINUITY_KIND[claim],
        )


class LogoutStateValidationException(ValidationException):
    """Raised when the ``state`` returned to the post-logout redirect URI
    does not match the value sent to the end-session endpoint.

    Covers the RP-Initiated Logout ``state`` round-trip check (OpenID Connect
    RP-Initiated Logout 1.0 §2/§3). It is a plain callback CSRF check — not a
    JWT/token error — so it subclasses ``ValidationException`` directly rather
    than ``TokenValidationException``.
    """


class AuthorizeCallbackException(ValidationException):
    """Raised when authorization callback validation fails."""


class JarmValidationException(AuthorizeCallbackException):
    """Raised when JWT-Secured Authorization Response Mode (JARM) processing fails.

    Covers JARM-specific failures (JARM §4): a missing ``response`` parameter,
    a rejected signing algorithm (``none``/symmetric/not-advertised), or a
    response JWT missing a mandatory ``iss``/``aud``/``exp`` claim. Signature,
    issuer, audience, and expiry mismatches surface as the underlying
    ``TokenValidationException`` subclasses (``SignatureVerificationException``,
    ``InvalidIssuerException``, ``InvalidAudienceException``,
    ``TokenExpiredException``) raised by the shared JWT decoder.

    Subclasses ``AuthorizeCallbackException`` because a JARM failure is an
    authorization-callback processing error.
    """


class CertificateBindingErrorKind(Enum):
    """Why a certificate-bound access token was rejected (RFC 8705 §3)."""

    NOT_BOUND = "not_bound"
    """The token has no ``cnf`` claim with a string ``x5t#S256`` thumbprint,
    but a certificate binding was required or checked."""
    INVALID_THUMBPRINT = "invalid_thumbprint"
    """``cnf["x5t#S256"]`` is not a base64url thumbprint (non-ASCII)."""
    MISMATCH = "mismatch"
    """``cnf["x5t#S256"]`` does not match the presented client certificate."""
    CERTIFICATE_REQUIRED = "certificate_required"
    """No client certificate was presented, but the token is certificate-bound
    or ``required_binding`` is ``mtls``."""
    INVALID_CERTIFICATE = "invalid_certificate"
    """The presented client certificate is not valid PEM or DER X.509."""


_CERTIFICATE_BINDING_MESSAGES = {
    CertificateBindingErrorKind.NOT_BOUND: (
        "Access token is not certificate-bound: no 'cnf' claim with an "
        "'x5t#S256' thumbprint (RFC 8705 §3.1)"
    ),
    CertificateBindingErrorKind.INVALID_THUMBPRINT: (
        "Access token 'cnf[x5t#S256]' is not a valid base64url thumbprint "
        "(RFC 8705 §3.1)"
    ),
    CertificateBindingErrorKind.MISMATCH: (
        "Certificate binding mismatch: token 'cnf[x5t#S256]' does not match the "
        "presented client certificate (RFC 8705 §3)"
    ),
    CertificateBindingErrorKind.CERTIFICATE_REQUIRED: (
        "No client certificate was presented for a certificate-bound access "
        "token or required_binding=mtls (RFC 8705 §3)"
    ),
    CertificateBindingErrorKind.INVALID_CERTIFICATE: (
        "Client certificate is not valid PEM or DER X.509 content (RFC 8705 §3)"
    ),
}


class CertificateBindingError(TokenValidationException):
    """Raised when mTLS certificate-bound access token validation fails.

    Covers the RFC 8705 §3 confirmation-method check: the token's
    ``cnf["x5t#S256"]`` thumbprint must match the client certificate
    presented at the TLS layer. ``kind`` says which rule failed; the message
    is fixed per kind.

    Subclasses ``TokenValidationException`` (not ``ValidationException``
    directly): a certificate-binding failure is a token-validation failure,
    so callers using the idiomatic ``except TokenValidationException`` must
    fail **closed** on it. As a sibling it would escape that handler and
    fail open — the exact replay it is meant to stop.
    """

    def __init__(self, kind: CertificateBindingErrorKind) -> None:
        self.kind = kind
        super().__init__(
            _CERTIFICATE_BINDING_MESSAGES[kind],
            token_part="payload",
            details={"kind": kind.value},
        )


class AccessTokenTypeErrorKind(Enum):
    """The JWT kind a ``typ`` header names that is not an access token.

    Each value is the ``typ`` header value, without the ``application/``
    prefix.
    """

    TOKEN_INTROSPECTION = "token-introspection+jwt"
    """A signed token introspection response (RFC 9701 §5)."""
    LOGOUT = "logout+jwt"
    """A Logout Token (OpenID Connect Back-Channel Logout 1.0 §2.4)."""
    SECURITY_EVENT = "secevent+jwt"
    """A Security Event Token (RFC 8417 §2.3)."""
    DPOP_PROOF = "dpop+jwt"
    """A DPoP proof (RFC 9449 §4.2)."""
    AUTHORIZATION_REQUEST = "oauth-authz-req+jwt"
    """A request object (RFC 9101 §10.8)."""
    CLIENT_AUTHENTICATION = "client-authentication+jwt"
    """A client authentication assertion (draft-ietf-oauth-rfc7523bis)."""


class AccessTokenTypeError(TokenValidationException):
    """Raised when ``validate_token`` gets a JWT whose ``typ`` names another kind.

    A resource server "MUST therefore check the typ JWT header value of
    received JWT-encoded access tokens" (RFC 9701 §8.1), so that a signed
    introspection response, a Logout Token or another JWT the same issuer
    signed for the same audience is not accepted as an access token. ``kind``
    says which JWT kind the ``typ`` named.
    """

    def __init__(self, kind: AccessTokenTypeErrorKind) -> None:
        self.kind = kind
        super().__init__(
            f"JWT typ '{kind.value}' is not an access token (RFC 9701 §8.1)",
            token_part="header",
            details={"typ": kind.value},
            validation_kind=TokenValidationErrorKind.TOKEN_TYPE,
        )


class NetworkException(PyIdentityModelException):
    """Raised when network operations fail."""

    def __init__(
        self,
        message: str,
        url: str | None = None,
        status_code: int | None = None,
        details: dict | None = None,
    ):
        """
        Initialize a NetworkException.

        Args:
            message: The error message.
            url: The URL that was being accessed when the error occurred.
            status_code: The HTTP status code if available.
            details: Optional dictionary containing additional error context.
        """
        super().__init__(message, details)
        self.url = url
        self.status_code = status_code


class DiscoveryException(NetworkException):
    """Raised when the discovery document cannot be fetched.

    A transport failure, a non-success HTTP status (``status_code``) or an
    unclassified failure during the fetch: the provider is unavailable, so
    retrying later may succeed. A document that was fetched but is invalid
    raises :class:`DiscoveryValidationError` instead.
    """


class DiscoveryValidationError(ValidationException):
    """Raised when a fetched discovery document fails validation.

    The document is wrong, not unavailable: retrying returns the same
    document. A ``ValidationException``, never a ``NetworkException``, so a
    retry policy keyed on ``NetworkException`` does not retry it.
    """


class DiscoveryParseError(DiscoveryValidationError):
    """The discovery response could not be decoded as a JSON object."""


class DiscoveryMissingFieldsError(DiscoveryValidationError):
    """Discovery validation rejected these missing fields."""

    def __init__(self, message: str, fields: tuple[str, ...]) -> None:
        super().__init__(message)
        self.fields = fields


class DiscoveryIssuerMismatchError(DiscoveryValidationError):
    """The document's issuer differs from the requested issuer."""

    def __init__(self, requested: str, returned: str) -> None:
        super().__init__(
            f"Discovery document issuer {returned!r} does not match "
            f"the requested issuer {requested!r}"
        )
        self.requested = requested
        self.returned = returned


class JwksException(NetworkException):
    """Raised when the JWK Set cannot be fetched.

    A transport failure, a non-success HTTP status (``status_code``) or an
    unclassified failure during the fetch. A JWK Set that was fetched but is
    unusable raises :class:`JwksValidationError` instead.
    """


class JwksValidationError(ValidationException):
    """Raised when a fetched JWK Set is unusable.

    Too large, the wrong content type, not JSON, or with no usable key. A
    ``ValidationException``, never a ``NetworkException``.
    """


class TokenRequestException(NetworkException):
    """Raised when token request fails."""


class UserInfoException(NetworkException):
    """Raised when UserInfo request fails."""


class ConfigurationException(PyIdentityModelException):
    """Raised when configuration is invalid or incomplete."""


class DiscoveryHTTPSRequiredError(ConfigurationException):
    """A discovery URL violates the HTTPS requirement."""


class DPoPReplayCacheError(ConfigurationException):
    """A DPoP replay cache cannot be used as configured.

    An async cache on a sync path, or a cache whose ``check_and_store`` does
    not return a ``DPoPReplayCheck``. A server fault, not a token defect.
    """


class AzpRequiresClientIdError(ConfigurationException):
    """``validate_azp`` was enabled without a ``client_id`` to compare against.

    OIDC Core 1.0 §3.1.3.7 step 5 compares a present ``azp`` with the
    client's own ``client_id``; with none configured the check cannot run as
    asked, so it is a caller misconfiguration rather than a token defect.
    """

    def __init__(self) -> None:
        super().__init__(
            "validate_azp requires a client_id (the token validation audience) "
            "to compare 'azp' against"
        )


class ClientAuthMethodErrorReason(Enum):
    """Why a client authentication choice is invalid."""

    MISSING_CREDENTIAL = "missing_credential"
    """The chosen method's credential is not set on the request."""

    MTLS_METHOD_MISMATCH = "mtls_method_mismatch"
    """The chosen mTLS method differs from the request's ``mtls.auth_method``."""

    NOT_AN_MTLS_METHOD = "not_an_mtls_method"
    """``MtlsClientAuth.auth_method`` is not an RFC 8705 §2 method."""

    NOT_A_CLIENT_AUTH_METHOD = "not_a_client_auth_method"
    """The value is not a :class:`ClientAuthMethod` member (for example the
    string ``"tls_client_auth"``); ``method`` holds the value passed."""


class ClientAuthMethodError(ConfigurationException):
    """A client authentication method can't be applied as configured.

    Raised before any request is sent, so a misconfigured client never falls
    back to a different method than the one it asked for.

    Attributes:
        reason: Which rule was broken.
        method: The method involved.
        credential: The request field that is missing or conflicting
            (``client_secret``, ``private_key_jwt`` or ``mtls``), if any.
    """

    def __init__(
        self,
        reason: ClientAuthMethodErrorReason,
        method: ClientAuthMethod | object,
        credential: str | None = None,
    ) -> None:
        self.reason = reason
        self.method = method
        self.credential = credential
        name = getattr(method, "value", method)
        messages = {
            ClientAuthMethodErrorReason.MISSING_CREDENTIAL: (
                f"client_auth_method {name!r} requires {credential}"
            ),
            ClientAuthMethodErrorReason.MTLS_METHOD_MISMATCH: (
                f"client_auth_method {name!r} does not match mtls.auth_method"
            ),
            ClientAuthMethodErrorReason.NOT_AN_MTLS_METHOD: (
                f"{name!r} is not an mTLS client authentication method "
                "(use tls_client_auth or self_signed_tls_client_auth)"
            ),
            ClientAuthMethodErrorReason.NOT_A_CLIENT_AUTH_METHOD: (
                f"auth_method must be a ClientAuthMethod, got {method!r} "
                f"({type(method).__name__})"
            ),
        }
        super().__init__(messages[reason])


class InvalidArgumentKind(Enum):
    """Why an argument was refused, set on :attr:`InvalidArgumentError.kind`."""

    MISSING = "missing"
    """A required argument is absent or empty."""
    INVALID_TYPE = "invalid_type"
    """The argument has the wrong type."""
    INVALID_VALUE = "invalid_value"
    """The argument is out of range or malformed."""
    CONFLICT = "conflict"
    """The argument cannot be combined with another one that was given."""


class InvalidArgumentError(ConfigurationException):
    """An argument to a library function or options class is invalid.

    Raised before any request is sent or token is checked: it is a
    programming error, not a protocol outcome.

    Attributes:
        argument: The parameter that was refused.
        kind: Why it was refused.
    """

    def __init__(self, argument: str, kind: InvalidArgumentKind, message: str) -> None:
        super().__init__(message)
        self.argument = argument
        self.kind = kind


class WeakClientSecretError(InvalidArgumentError):
    """A client secret is too short to be the HMAC key for its algorithm.

    OIDC Core 1.0 §3.1.3.7 step 8 / §10.1 make the UTF-8 octets of the
    ``client_secret`` the key of a MAC-signed ID Token, and RFC 7518 §3.2
    requires that key to be at least as long as the hash output: 256, 384 or
    512 bits for HS256, HS384 or HS512. Raised when the key is built, before
    any token is checked; ``argument`` is ``"client_secret"`` and ``kind``
    :attr:`InvalidArgumentKind.INVALID_VALUE`.

    Attributes:
        algorithm: The HS* algorithm the secret was meant for.
        bits: The secret's length in bits (8 per UTF-8 octet).
        min_bits: The length the algorithm needs.
    """

    def __init__(self, algorithm: str, bits: int, min_bits: int) -> None:
        super().__init__(
            "client_secret",
            InvalidArgumentKind.INVALID_VALUE,
            f"client_secret is {bits} bits; {algorithm} needs at least "
            f"{min_bits} (RFC 7518 §3.2)",
        )
        self.algorithm = algorithm
        self.bits = bits
        self.min_bits = min_bits


class DPoPKeyErrorKind(Enum):
    """Why a DPoP key could not be used, set on :attr:`DPoPKeyError.kind`."""

    UNSUPPORTED_ALGORITHM = "unsupported_algorithm"
    """The algorithm is not a :class:`DPoPAlgorithm`."""
    ALGORITHM_REQUIRED = "algorithm_required"
    """A JWK has no ``alg`` and no algorithm was passed."""
    UNSUPPORTED_KEY_TYPE = "unsupported_key_type"
    """The JWK ``kty`` is not ``EC``, ``OKP`` or ``RSA``."""
    INVALID_KEY = "invalid_key"
    """The PEM or JWK could not be loaded as a private key."""
    KEY_ALGORITHM_MISMATCH = "key_algorithm_mismatch"
    """The key cannot sign with the algorithm (wrong type, curve or size)."""
    UNSUPPORTED_CURVE = "unsupported_curve"
    """The EC key's curve has no JWK name."""
    MISSING_THUMBPRINT_MEMBERS = "missing_thumbprint_members"
    """A JWK lacks a string member the RFC 7638 thumbprint needs."""


class DPoPKeyError(ConfigurationException):
    """A DPoP key cannot be loaded, used or thumbprinted.

    Attributes:
        kind: Why the key was refused.
    """

    def __init__(self, kind: DPoPKeyErrorKind, message: str) -> None:
        super().__init__(message)
        self.kind = kind


class WeakSigningKeyError(ConfigurationException):
    """A key the library was asked to sign with is below the strength floor.

    The floor is the one verification keys meet (``WeakKeyException``): an RSA
    key needs at least 2048 bits (RFC 7518 §3.3, §3.5). Raised before anything
    is signed.

    Attributes:
        kty: The key type (``"RSA"``).
        bits: The key's size in bits.
        min_bits: The size it needed.
    """

    def __init__(self, kty: str, bits: int, min_bits: int) -> None:
        self.kty = kty
        self.bits = bits
        self.min_bits = min_bits
        super().__init__(
            f"{kty} signing key is {bits} bits; at least {min_bits} required",
            details={"kty": kty, "bits": bits, "min_bits": min_bits},
        )


class RequestObjectErrorKind(Enum):
    """Why a JAR request object or authorization URL can't be built."""

    FORBIDDEN_CLAIM = "forbidden_claim"
    """``extra_claims`` holds ``request`` or ``request_uri``, which RFC 9101 §4
    forbids inside a request object."""
    NOT_A_JWT = "not_a_jwt"
    """The request object is not a signed JWT whose claims can be read."""
    ENCRYPTED = "encrypted"
    """The request object is a compact JWE, so its ``client_id`` can't be
    read."""
    CLIENT_ID_MISMATCH = "client_id_mismatch"
    """The request object's ``client_id`` is absent or differs from the
    authorization request's ``client_id`` (RFC 9101 §5)."""


_REQUEST_OBJECT_MESSAGES = {
    RequestObjectErrorKind.FORBIDDEN_CLAIM: (
        "request and request_uri must not be included in a request object (RFC 9101 §4)"
    ),
    RequestObjectErrorKind.NOT_A_JWT: "request object is not a signed JWT",
    RequestObjectErrorKind.ENCRYPTED: (
        "request object is encrypted; its client_id can't be checked"
    ),
    RequestObjectErrorKind.CLIENT_ID_MISMATCH: (
        "request object client_id does not match the authorization request "
        "client_id (RFC 9101 §5)"
    ),
}


class RequestObjectError(ConfigurationException):
    """A JAR request object (RFC 9101) can't be built or sent as given.

    ``kind`` says which rule was broken; the message is fixed per kind.
    """

    def __init__(self, kind: RequestObjectErrorKind) -> None:
        self.kind = kind
        super().__init__(_REQUEST_OBJECT_MESSAGES[kind], details={"kind": kind.value})


class ProtocolParameterErrorReason(Enum):
    """Which OAuth request-parameter MUST a request breaks."""

    NOT_ABSOLUTE_URI = "not_absolute_uri"
    """A ``redirect_uri`` or ``resource`` has no scheme (RFC 6749 §3.1.2,
    RFC 8707 §2)."""

    URI_HAS_FRAGMENT = "uri_has_fragment"
    """A ``redirect_uri`` or ``resource`` has a fragment component (RFC 6749
    §3.1.2, RFC 8707 §2)."""

    CLIENT_ID_MISMATCH = "client_id_mismatch"
    """A client update's ``extra_metadata`` names a ``client_id`` other than
    the client's own (RFC 7592 §2.2)."""

    PKCE_REQUIRED = "pkce_required"
    """A public client redeems an authorization code without a
    ``code_verifier`` (RFC 9700 §2.1.1)."""

    QUERY_RESPONSE_MODE_FORBIDDEN = "query_response_mode_forbidden"
    """``response_mode=query`` with a ``response_type`` that returns a
    ``token`` or ``id_token`` from the authorization endpoint (OAuth 2.0
    Multiple Response Type Encoding Practices §3, §5)."""


class ProtocolParameterError(ConfigurationException):
    """A request parameter breaks a protocol MUST.

    Raised before any request is sent.

    Attributes:
        reason: Which rule was broken.
        parameter: The request parameter involved.
    """

    def __init__(self, reason: ProtocolParameterErrorReason, parameter: str) -> None:
        self.reason = reason
        self.parameter = parameter
        messages = {
            ProtocolParameterErrorReason.NOT_ABSOLUTE_URI: (
                f"{parameter} must be an absolute URI"
            ),
            ProtocolParameterErrorReason.URI_HAS_FRAGMENT: (
                f"{parameter} must not include a fragment component"
            ),
            ProtocolParameterErrorReason.CLIENT_ID_MISMATCH: (
                f"{parameter} client_id must equal the request's client_id"
            ),
            ProtocolParameterErrorReason.PKCE_REQUIRED: (
                f"a public client must send a {parameter} (PKCE)"
            ),
            ProtocolParameterErrorReason.QUERY_RESPONSE_MODE_FORBIDDEN: (
                f"{parameter}=query must not be used when response_type "
                "includes token or id_token"
            ),
        }
        super().__init__(messages[reason])


class FailedResponseAccessError(PyIdentityModelException):
    """Raised when accessing data fields on a failed response."""

    def __init__(self, field_name: str, error: str | None = None):
        error_detail = f": {error}" if error else ""
        message = (
            f"Cannot access '{field_name}' on a failed response{error_detail}. "
            f"Check 'is_successful' before accessing response data."
        )
        super().__init__(message)
        self.field_name = field_name


class SuccessfulResponseAccessError(PyIdentityModelException):
    """Raised when accessing the error field on a successful response."""

    def __init__(self, field_name: str = "error"):
        message = (
            f"Cannot access '{field_name}' on a successful response. "
            f"Check 'is_successful' before accessing error details."
        )
        super().__init__(message)
        self.field_name = field_name


__all__ = [
    "AccessTokenTypeError",
    "AccessTokenTypeErrorKind",
    "AmbiguousKeyException",
    "AuthorizeCallbackException",
    "AzpRequiresClientIdError",
    "CertificateBindingError",
    "ClientAuthMethodError",
    "ClientAuthMethodErrorReason",
    "ConfigurationException",
    "DPoPKeyError",
    "DPoPKeyErrorKind",
    "DiscoveryException",
    "DiscoveryHTTPSRequiredError",
    "DiscoveryIssuerMismatchError",
    "DiscoveryMissingFieldsError",
    "DiscoveryParseError",
    "DiscoveryValidationError",
    "FailedResponseAccessError",
    "IdTokenValidationException",
    "InvalidArgumentError",
    "InvalidArgumentKind",
    "InvalidAudienceException",
    "InvalidIssuerException",
    "JarmValidationException",
    "JwksException",
    "JwksValidationError",
    "KeyAlgorithmMismatchException",
    "KeyNotFoundException",
    "LogoutStateValidationException",
    "LogoutTokenValidationException",
    "MalformedTokenException",
    "NetworkException",
    "NumericDateClaim",
    "NumericDateClaimError",
    "ProtocolParameterError",
    "ProtocolParameterErrorReason",
    "PyIdentityModelException",
    "RequestObjectError",
    "RequestObjectErrorKind",
    "SignatureVerificationException",
    "SuccessfulResponseAccessError",
    "TokenExpiredException",
    "TokenRequestException",
    "TokenValidationErrorKind",
    "TokenValidationException",
    "UntrustedAudienceException",
    "UserInfoException",
    "ValidationException",
    "WeakClientSecretError",
    "WeakKeyException",
    "WeakSigningKeyError",
]
