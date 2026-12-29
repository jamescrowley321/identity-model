"""
Rich Authorization Requests: checking ``authorization_details`` (RFC 9396).

Pure functions shared by the plain and the signed authorization request.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
import json
import math
from typing import Any, NoReturn

from ..exceptions import InvalidArgumentError, InvalidArgumentKind


_ARGUMENT = "authorization_details"


def _refuse(kind: InvalidArgumentKind, problem: str) -> NoReturn:
    """Raise the typed error.

    ``problem`` names a place, never a value: details can hold account
    numbers and amounts (RFC 9396 §13).
    """
    raise InvalidArgumentError(_ARGUMENT, kind, f"{problem} (RFC 9396 §2)") from None


def _is_array(value: object) -> bool:
    return isinstance(value, Sequence) and not isinstance(
        value, (str, bytes, bytearray, memoryview)
    )


def _json_copy(value: Any, path: str) -> Any:
    """A deep copy of ``value`` made only of JSON types."""
    if isinstance(value, float) and not math.isfinite(value):
        _refuse(InvalidArgumentKind.INVALID_VALUE, f"{path} is not a JSON number")
    if value is None or isinstance(value, (str, int, float)):
        return value
    if isinstance(value, Mapping):
        copy: dict[str, Any] = {}
        for name, member in value.items():
            if not isinstance(name, str):
                _refuse(
                    InvalidArgumentKind.INVALID_TYPE,
                    f"{path} has a member name that is not a string",
                )
            copy[name] = _json_copy(member, f"{path}.{name}")
        return copy
    if _is_array(value):
        return [_json_copy(item, f"{path}[{i}]") for i, item in enumerate(value)]
    _refuse(
        InvalidArgumentKind.INVALID_TYPE,
        f"{path} is a {type(value).__name__}, which JSON cannot carry",
    )


def _copy_entry(entry: object, path: str) -> dict[str, Any]:
    if not isinstance(entry, Mapping):
        _refuse(InvalidArgumentKind.INVALID_TYPE, f"{path} must be an object")
    if "type" not in entry:
        _refuse(InvalidArgumentKind.MISSING, f"{path}.type is required")
    if not isinstance(entry["type"], str):
        _refuse(InvalidArgumentKind.INVALID_TYPE, f"{path}.type must be a string")
    if not entry["type"].strip():
        _refuse(InvalidArgumentKind.INVALID_VALUE, f"{path}.type must not be blank")
    return _json_copy(entry, path)


def normalize_authorization_details(details: object) -> tuple[dict[str, Any], ...]:
    """Check ``authorization_details`` and return an independent copy.

    RFC 9396 §2: an array of objects, each with a string ``type``.  The other
    members are defined by the API behind each ``type`` (§2.2), so they are
    copied unchanged.  An empty array is refused: it asks for nothing, so it
    is more likely a mistake than a request.

    Raises:
        InvalidArgumentError: ``details`` is not such an array, or holds
            something JSON cannot carry.  The message names the place, not
            the value.
    """
    if not isinstance(details, Sequence) or not _is_array(details):
        _refuse(
            InvalidArgumentKind.INVALID_TYPE,
            f"{_ARGUMENT} must be an array of objects, not a {type(details).__name__}",
        )
    if not details:
        _refuse(InvalidArgumentKind.MISSING, f"{_ARGUMENT} must not be empty")
    try:
        return tuple(
            _copy_entry(entry, f"{_ARGUMENT}[{i}]") for i, entry in enumerate(details)
        )
    except RecursionError:
        _refuse(
            InvalidArgumentKind.INVALID_VALUE,
            f"{_ARGUMENT} is nested too deeply or contains itself",
        )


def serialize_authorization_details(details: object) -> str:
    """``authorization_details`` as the JSON text of a form parameter (§2)."""
    return json.dumps(normalize_authorization_details(details), separators=(",", ":"))


__all__ = ["normalize_authorization_details", "serialize_authorization_details"]
