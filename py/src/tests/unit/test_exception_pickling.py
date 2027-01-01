"""Every exception the library defines survives pickle and copy (#1075).

An exception crosses a process boundary pickled: ``multiprocessing`` and
``concurrent.futures.ProcessPoolExecutor`` results, Celery task failures.
``BaseException`` pickles as ``type(exc)(*exc.args)``, which fails (or, worse,
silently rebuilds a different message) for any class whose ``__init__`` takes
something other than the one message it hands to ``super().__init__``.

The classes are discovered, not listed: every module of ``py_identity_model``
and ``fastapi_identity_model`` is imported and every exception class defined
there is checked. A class that adds its own ``__init__`` needs a sample in
``_SAMPLES``; without one its test fails and says so.
"""

from collections.abc import Callable
import copy
import importlib
import inspect
import pickle
import pkgutil
from typing import Any

import pytest

import fastapi_identity_model
from fastapi_identity_model.token_manager import (
    TokenManagerError,
    TokenManagerErrorKind,
)
import py_identity_model
from py_identity_model.core.claims_validation import ClaimsValidationError
from py_identity_model.core.client_auth_method import ClientAuthMethod
from py_identity_model.core.config import ConfigError, ConfigIssue
from py_identity_model.core.dpop_verify import DPoPErrorKind, DPoPValidationError
from py_identity_model.core.fapi import (
    FAPIProfileError,
    FAPIViolation,
    FAPIViolationCode,
)
from py_identity_model.core.introspection_jwt import SignedIntrospectionRefused
from py_identity_model.core.models import IntrospectionErrorKind
from py_identity_model.core.token_binding import (
    IntrospectedTokenError,
    IntrospectedTokenErrorKind,
)
from py_identity_model.exceptions import (
    AccessTokenTypeError,
    AccessTokenTypeErrorKind,
    AmbiguousKeyException,
    AzpRequiresClientIdError,
    CertificateBindingError,
    CertificateBindingErrorKind,
    ClientAuthMethodError,
    ClientAuthMethodErrorReason,
    DiscoveryIssuerMismatchError,
    DiscoveryMissingFieldsError,
    DPoPKeyError,
    DPoPKeyErrorKind,
    FailedResponseAccessError,
    IdTokenMissingClaimError,
    IdTokenNonceError,
    IdTokenRefreshContinuityError,
    IdTokenRequiredClaim,
    InvalidArgumentError,
    InvalidArgumentKind,
    InvalidAudienceException,
    InvalidIssuerException,
    KeyNotFoundException,
    NetworkException,
    NumericDateClaim,
    NumericDateClaimError,
    ProtocolParameterError,
    ProtocolParameterErrorReason,
    PyIdentityModelException,
    RefreshContinuityClaim,
    RequestObjectError,
    RequestObjectErrorKind,
    SignatureVerificationException,
    SuccessfulResponseAccessError,
    TokenExpiredException,
    TokenValidationErrorKind,
    TokenValidationException,
    UntrustedAudienceException,
    WeakClientSecretError,
    WeakKeyException,
    WeakSigningKeyError,
)


_PACKAGES = (py_identity_model, fastapi_identity_model)
_DETAILS = {"reason": "sample", "nested": {"values": [1, 2, 3]}}


def _message_and_details(cls: type[BaseException]) -> BaseException:
    return cls("sample message", dict(_DETAILS))


# One builder per ``__init__``, keyed by the class that defines it. A class
# that inherits its ``__init__`` is built by its parent's builder. Enum
# arguments are never the first member or the class default, so a round trip
# that fell back to a default would be caught.
_SAMPLES: dict[type[BaseException], Callable[[Any], BaseException]] = {
    PyIdentityModelException: _message_and_details,
    SignatureVerificationException: _message_and_details,
    TokenExpiredException: _message_and_details,
    InvalidAudienceException: _message_and_details,
    InvalidIssuerException: _message_and_details,
    TokenValidationException: lambda cls: cls(
        "sample message",
        "header",
        dict(_DETAILS),
        validation_kind=TokenValidationErrorKind.C_HASH,
    ),
    NumericDateClaimError: lambda cls: cls(NumericDateClaim.NBF),
    KeyNotFoundException: lambda cls: cls("no key", "kid-1", ["kid-2", "kid-3"]),
    AmbiguousKeyException: lambda cls: cls("two keys", ["kid-2", "kid-3"], 2),
    WeakKeyException: lambda cls: cls("weak key", "kid-1", "RSA", 1024, 2048),
    UntrustedAudienceException: lambda cls: cls("untrusted", ["other-client"]),
    IdTokenMissingClaimError: lambda cls: cls(IdTokenRequiredClaim.IAT),
    IdTokenNonceError: lambda cls: cls("nonce mismatch"),
    IdTokenRefreshContinuityError: lambda cls: cls(RefreshContinuityClaim.SUB),
    CertificateBindingError: lambda cls: cls(CertificateBindingErrorKind.MISMATCH),
    AccessTokenTypeError: lambda cls: cls(AccessTokenTypeErrorKind.DPOP_PROOF),
    NetworkException: lambda cls: cls(
        "sample message", "https://op.example/jwks", 503, dict(_DETAILS)
    ),
    DiscoveryMissingFieldsError: lambda cls: cls(
        "missing fields", ("issuer", "jwks_uri")
    ),
    DiscoveryIssuerMismatchError: lambda cls: cls(
        "https://requested.example", "https://returned.example"
    ),
    AzpRequiresClientIdError: lambda cls: cls(),
    ClientAuthMethodError: lambda cls: cls(
        ClientAuthMethodErrorReason.MTLS_METHOD_MISMATCH,
        ClientAuthMethod.TLS_CLIENT_AUTH,
        "mtls",
    ),
    InvalidArgumentError: lambda cls: cls(
        "leeway", InvalidArgumentKind.INVALID_VALUE, "leeway must not be negative"
    ),
    WeakClientSecretError: lambda cls: cls("HS256", 168, 256),
    DPoPKeyError: lambda cls: cls(DPoPKeyErrorKind.INVALID_KEY, "key did not load"),
    WeakSigningKeyError: lambda cls: cls("RSA", 1024, 2048),
    RequestObjectError: lambda cls: cls(RequestObjectErrorKind.ENCRYPTED),
    ProtocolParameterError: lambda cls: cls(
        ProtocolParameterErrorReason.URI_HAS_FRAGMENT, "redirect_uri"
    ),
    FailedResponseAccessError: lambda cls: cls("access_token", "invalid_grant"),
    SuccessfulResponseAccessError: lambda cls: cls("error_description"),
    ClaimsValidationError: lambda cls: cls("tenant not allowed", claim="tenant"),
    ConfigError: lambda cls: cls(
        [
            ConfigIssue(setting="http_timeout", message="must be positive"),
            ConfigIssue(setting="jwks_max_keys", message="must be positive"),
        ]
    ),
    DPoPValidationError: lambda cls: cls(list(DPoPErrorKind)[-1]),
    FAPIProfileError: lambda cls: cls(
        [
            FAPIViolation(code=list(FAPIViolationCode)[-1], message="first rule"),
            FAPIViolation(code=list(FAPIViolationCode)[1], message="second rule"),
        ]
    ),
    SignedIntrospectionRefused: lambda cls: cls(
        list(IntrospectionErrorKind)[-1], "signature did not verify"
    ),
    IntrospectedTokenError: lambda cls: cls(
        list(IntrospectedTokenErrorKind)[-1], list(IntrospectionErrorKind)[-1]
    ),
    TokenManagerError: lambda cls: cls(
        list(TokenManagerErrorKind)[-1], "invalid_grant"
    ),
}


def _library_class(obj: object) -> bool:
    return (
        inspect.isclass(obj)
        and issubclass(obj, BaseException)
        and obj.__module__.split(".")[0] in {p.__name__ for p in _PACKAGES}
    )


def _discover() -> list[type[BaseException]]:
    """Every exception class either package defines, in a stable order."""
    found: set[type[BaseException]] = set()
    for package in _PACKAGES:
        modules = [package.__name__] + [
            info.name
            for info in pkgutil.walk_packages(package.__path__, package.__name__ + ".")
        ]
        for name in modules:
            module = importlib.import_module(name)
            found.update(obj for obj in vars(module).values() if _library_class(obj))
    # Classes no module attribute names (nested in another class, say).
    pending = list(found)
    while pending:
        for sub in pending.pop().__subclasses__():
            if _library_class(sub) and sub not in found:
                found.add(sub)
                pending.append(sub)
    return sorted(found, key=lambda c: (c.__module__, c.__qualname__))


_EXCEPTION_CLASSES = _discover()


def _sample(cls: type[BaseException]) -> BaseException:
    owner = next(base for base in cls.__mro__ if "__init__" in vars(base))
    if owner not in _SAMPLES:
        pytest.fail(
            f"{cls.__module__}.{cls.__qualname__} has no sample: add a builder "
            f"for {owner.__qualname__}.__init__ to _SAMPLES"
        )
    return _SAMPLES[owner](cls)


def _properties(exc: BaseException) -> dict[str, object]:
    return {
        name: getattr(exc, name)
        for name, member in inspect.getmembers(type(exc))
        if isinstance(member, property)
    }


def _assert_same(copied: BaseException, original: BaseException) -> None:
    assert type(copied) is type(original)
    assert str(copied) == str(original)
    assert copied.args == original.args
    # Every instance attribute: message, details, token_part, validation_kind,
    # kind/reason enums, claim names, notes.
    assert vars(copied) == vars(original)
    assert _properties(copied) == _properties(original)


_ROUND_TRIPS: dict[str, Callable[[BaseException], BaseException]] = {
    **{
        f"pickle-{protocol}": (
            lambda exc, protocol=protocol: pickle.loads(
                pickle.dumps(exc, protocol=protocol)
            )
        )
        for protocol in range(pickle.HIGHEST_PROTOCOL + 1)
    },
    "deepcopy": copy.deepcopy,
    "copy": copy.copy,
}


def test_discovery_finds_exceptions_in_both_packages():
    """The sweep is not vacuous: it reaches the public module, a ``core``
    module, a non-library base class and the FastAPI package."""
    assert {
        PyIdentityModelException,
        KeyNotFoundException,
        FAPIProfileError,
        SignedIntrospectionRefused,
        TokenManagerError,
    } <= set(_EXCEPTION_CLASSES)


def test_every_sample_builds_a_discovered_class():
    assert set(_SAMPLES) <= set(_EXCEPTION_CLASSES)


@pytest.mark.parametrize("round_trip", _ROUND_TRIPS.values(), ids=_ROUND_TRIPS.keys())
@pytest.mark.parametrize("cls", _EXCEPTION_CLASSES, ids=lambda c: c.__qualname__)
def test_exception_round_trips(
    cls: type[BaseException],
    round_trip: Callable[[BaseException], BaseException],
):
    original = _sample(cls)
    original.add_note("raised while validating a sample token")

    copied = round_trip(original)

    assert copied is not original
    _assert_same(copied, original)


def test_deepcopy_does_not_share_details():
    with_details = 0
    for cls in _EXCEPTION_CLASSES:
        original = _sample(cls)
        if not isinstance(original, PyIdentityModelException) or not original.details:
            continue
        with_details += 1

        copied = copy.deepcopy(original)

        assert copied.details == original.details, cls
        assert copied.details is not original.details, cls
    assert with_details


def test_round_trip_keeps_attributes_set_after_construction():
    original = KeyNotFoundException("no key", "kid-1", ["kid-2"])
    original.details["jwks_uri"] = "https://op.example/jwks"

    copied = pickle.loads(pickle.dumps(original))

    assert copied.details == {
        "kid": "kid-1",
        "available_kids": ["kid-2"],
        "jwks_uri": "https://op.example/jwks",
    }
    assert copied.validation_kind is TokenValidationErrorKind.KEY_SELECTION
    assert copied.token_part == "header"
