"""Shared machinery for the Python contract gate (identity-stack-planning#164).

Loads ``spec/contract/*.json`` (each file checked against
``contract.schema.json`` first), works out the Python status of every item, and
holds the probes that ``test_contract_drift.py`` and
``test_contract_vectors.py`` both run.

A probe answers one question for one manifest item: does the Python public API
meet the contract the manifest records for it? An input probe asks whether the
call is refused **before any request** when the input is left out (a
constructor or positional argument that cannot be omitted counts) and, where
the manifest defines it, when the input is empty. "Refused" means a typed
configuration error: a ``ConfigurationException`` subclass raised, or a
response whose ``error_kind`` is ``INVALID_CONFIGURATION``. A bare
``ValueError`` is not typed (#1123), and neither is a token or claim rejection
that happens after the keys are fetched.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
import re
import time
from typing import TYPE_CHECKING, Any

import respx

import py_identity_model as pim
from py_identity_model.exceptions import (
    ConfigurationException,
    PyIdentityModelException,
)

from ..token_validation_helpers import generate_rsa_keypair, sign_jwt


if TYPE_CHECKING:
    from collections.abc import Callable, Iterator


_SPEC_MARKER = Path("contract") / "contract.schema.json"


def find_spec_dir(start: Path) -> Path:
    """Return the repo-root ``spec/`` above ``start``, found by its marker.

    A fixed ``parents[N]`` breaks in the mutation-security gate, which runs
    this suite from ``py/mutants/`` (one directory deeper) and resolves to the
    non-existent ``py/spec``.
    """
    for parent in start.parents:
        spec = parent / "spec"
        if (spec / _SPEC_MARKER).is_file():
            return spec
    msg = f"no spec/{_SPEC_MARKER.as_posix()} above {start}"
    raise FileNotFoundError(msg)


_SPEC_DIR = find_spec_dir(Path(__file__).resolve())
CONTRACT_DIR = _SPEC_DIR / "contract"
SCHEMA_PATH = CONTRACT_DIR / "contract.schema.json"
CONFIG_VECTORS_PATH = _SPEC_DIR / "vectors" / "configuration-errors.json"

MATCHES = "matches"


class KnownGap(AssertionError):
    """The Python API does not meet a manifest item marked diverges/missing."""


# --------------------------------------------------------------------------
# Schema check: the draft-07 keywords contract.schema.json uses. No JSON Schema
# library is a dependency of the package, so the subset lives here; an unknown
# keyword fails loudly rather than being skipped.
# --------------------------------------------------------------------------

_TYPES: dict[str, Callable[[Any], bool]] = {
    "object": lambda v: isinstance(v, dict),
    "array": lambda v: isinstance(v, list),
    "string": lambda v: isinstance(v, str),
    "integer": lambda v: isinstance(v, int) and not isinstance(v, bool),
    "boolean": lambda v: isinstance(v, bool),
}
_SKIPPED = frozenset(
    {
        "$schema",
        "$id",
        "description",
        "format",
        "default",
        "properties",
        "then",
        "definitions",
    }
)


@dataclass(frozen=True)
class _At:
    """Where a keyword is being checked: the schema it sits in, the root, the path."""

    schema: dict
    root: dict
    path: str


def _ref(instance: Any, arg: Any, at: _At) -> list[str]:
    target = at.root["definitions"][arg.removeprefix("#/definitions/")]
    return schema_errors(instance, target, at.root, at.path)


def _type(instance: Any, arg: Any, at: _At) -> list[str]:
    return [] if _TYPES[arg](instance) else [f"{at.path}: not {arg}"]


def _required(instance: Any, arg: Any, at: _At) -> list[str]:
    if not isinstance(instance, dict):
        return []
    return [f"{at.path}: missing {k!r}" for k in arg if k not in instance]


def _additional(instance: Any, arg: Any, at: _At) -> list[str]:
    if not isinstance(instance, dict) or arg is not False:
        return []
    extra = set(instance) - set(at.schema.get("properties", {}))
    return [f"{at.path}: unexpected {k!r}" for k in sorted(extra)]


def _items(instance: Any, arg: Any, at: _At) -> list[str]:
    if not isinstance(instance, list):
        return []
    return [
        e
        for i, item in enumerate(instance)
        for e in schema_errors(item, arg, at.root, f"{at.path}[{i}]")
    ]


def _check(
    failed: Callable[[Any, Any], bool], message: str
) -> Callable[[Any, Any, _At], list[str]]:
    def run(instance: Any, arg: Any, at: _At) -> list[str]:
        return (
            [f"{at.path}: " + message.format(value=instance, arg=arg)]
            if failed(instance, arg)
            else []
        )

    return run


def _if(instance: Any, arg: Any, at: _At) -> list[str]:
    if schema_errors(instance, arg, at.root, at.path):
        return []
    return schema_errors(instance, at.schema.get("then", {}), at.root, at.path)


def _all_of(instance: Any, arg: Any, at: _At) -> list[str]:
    return [e for sub in arg for e in schema_errors(instance, sub, at.root, at.path)]


_KEYWORDS: dict[str, Callable[[Any, Any, _At], list[str]]] = {
    "$ref": _ref,
    "type": _type,
    "required": _required,
    "additionalProperties": _additional,
    "items": _items,
    "enum": _check(lambda v, a: v not in a, "{value!r} not in {arg}"),
    "const": _check(lambda v, a: v != a, "{value!r} != {arg!r}"),
    "pattern": _check(
        lambda v, a: isinstance(v, str) and not re.search(a, v),
        "{value!r} does not match {arg}",
    ),
    "minLength": _check(
        lambda v, a: isinstance(v, str) and len(v) < a, "shorter than {arg}"
    ),
    "minItems": _check(
        lambda v, a: isinstance(v, list) and len(v) < a, "fewer than {arg} items"
    ),
    "minimum": _check(lambda v, a: isinstance(v, int) and v < a, "below {arg}"),
    "if": _if,
    "allOf": _all_of,
}


def schema_errors(
    instance: Any, schema: dict, root: dict, path: str = "$"
) -> list[str]:
    """Return every violation of *schema* by *instance* (empty when valid).

    Covers the draft-07 keywords ``contract.schema.json`` uses; an unknown
    keyword is reported rather than skipped, so a schema change that needs a
    new keyword fails here instead of passing unchecked.
    """
    at = _At(schema, root, path)
    if "type" in schema and not _TYPES[schema["type"]](instance):
        return [f"{path}: not {schema['type']}"]
    errors: list[str] = []
    for keyword, arg in schema.items():
        if keyword in _SKIPPED:
            continue
        check = _KEYWORDS.get(keyword)
        errors += (
            check(instance, arg, at)
            if check
            else [f"{path}: schema keyword {keyword!r} is not supported"]
        )
    if isinstance(instance, dict):
        for key, sub in schema.get("properties", {}).items():
            if key in instance:
                errors += schema_errors(instance[key], sub, root, f"{path}.{key}")
    return errors


# --------------------------------------------------------------------------
# Manifest items
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class Item:
    """One manifest item as Python sees it."""

    key: str
    status: str
    note: str
    issues: tuple[int, ...]
    raw: dict


def load_manifests() -> dict[str, dict]:
    """Every manifest file keyed by capability, each checked against the schema."""
    schema = json.loads(SCHEMA_PATH.read_text())
    manifests: dict[str, dict] = {}
    for path in sorted(CONTRACT_DIR.glob("*.json")):
        if path == SCHEMA_PATH:
            continue
        doc = json.loads(path.read_text())
        errors = schema_errors(doc, schema, schema)
        assert not errors, f"{path.name} violates contract.schema.json: {errors}"
        assert doc["capability"] == path.stem, (
            f"{path.name}: capability {doc['capability']!r}"
        )
        names = [raw["name"] for raw in doc["inputs"]]
        duplicates = sorted({n for n in names if names.count(n) > 1})
        assert not duplicates, (
            f"{path.name}: duplicate input {duplicates[0]!r}: a later status "
            "would hide the earlier one"
        )
        manifests[doc["capability"]] = doc
    return manifests


def is_checked_input(item: dict) -> bool:
    """The README's drift rule: every ``always`` or ``must`` input is checked."""
    return item["required"] == "always" or item.get("must", False)


def python_inputs(manifests: dict[str, dict]) -> Iterator[Item]:
    for capability, doc in manifests.items():
        for raw in doc["inputs"]:
            if not is_checked_input(raw):
                continue
            status = raw.get("python_status", {"status": MATCHES})
            yield Item(
                key=f"{capability}/inputs/{raw['name']}",
                status=status["status"],
                note=status.get("note", ""),
                issues=tuple(status.get("issues", ())),
                raw=raw,
            )


def python_entry_points(manifests: dict[str, dict]) -> Iterator[str]:
    for doc in manifests.values():
        for entry in doc["python"]["entry_points"]:
            yield entry["sync"]
            if "aio" in entry:
                yield entry["aio"]


def gap_reason(item: Item) -> str:
    issues = ", ".join(f"#{n}" for n in item.issues) or "no issue recorded"
    return f"{item.key} is {item.status} in Python ({issues}): {item.note}"


# --------------------------------------------------------------------------
# Refusal helpers
# --------------------------------------------------------------------------

_OP = "https://op.example.com"


def cannot_build(build: Callable[[], object]) -> bool:
    """An input left out of a constructor or positional call: TypeError, or a typed refusal, before any request."""
    with respx.mock(assert_all_called=False) as router:
        router.route().respond(200, json={})
        try:
            build()
        except (TypeError, ConfigurationException):
            return not router.calls
        return False


def raises(
    call: Callable[[], object],
    expected: type[Exception],
    *,
    before_request: bool,
    op: bool = False,
) -> bool:
    """The call raises *expected* (and, if *before_request*, sends nothing first).

    For an input whose manifest ``empty`` text names an exception other than a
    configuration error (an empty token: ``MalformedTokenException``). Any
    other ``PyIdentityModelException`` or ``ValueError``, or no exception at
    all, does not meet the contract. With *op*, discovery and JWKS are served
    by a mocked OP, so the exception cannot come from a failed fetch.
    """
    with respx.mock(assert_all_called=False) as router:
        if op:
            jwk, _ = generate_rsa_keypair()
            router.get(f"{_OP}/.well-known/openid-configuration").respond(
                200, json=_DISCO_DOC
            )
            router.get(f"{_OP}/jwks").respond(200, json={"keys": [jwk]})
        router.route().respond(200, json={})
        try:
            call()
        except expected:
            return not (before_request and router.calls)
        except (PyIdentityModelException, ValueError):
            return False
        return False


def refused_before_request(call: Callable[[], object]) -> bool:
    """The call raises a typed configuration error, or returns one, and sends nothing."""
    with respx.mock(assert_all_called=False) as router:
        router.route().respond(200, json={})
        try:
            result = call()
        except ConfigurationException:
            return not router.calls
        except (PyIdentityModelException, ValueError):
            # An untyped refusal (ValueError, #1123) or a rejection that is
            # not a configuration error does not meet the contract. Anything
            # else propagates: it is a bug, not a known gap.
            return False
        kind = getattr(result, "error_kind", None)
        return (
            getattr(result, "is_successful", True) is False
            and getattr(kind, "name", None) == "INVALID_CONFIGURATION"
            and not router.calls
        )


# --------------------------------------------------------------------------
# Configuration-error vectors: one runner per must input, keyed by
# (capability, input), called with the vector's mode ("empty" or "omitted").
# --------------------------------------------------------------------------

_ISSUER = _OP
_CLIENT = "client-1"


def _client_auth(**overrides: Any) -> dict[str, Any]:
    return {
        "address": f"{_OP}/token",
        "client_id": _CLIENT,
        "client_secret": "s3cret",
    } | overrides


def _without(kwargs: dict[str, Any], name: str) -> dict[str, Any]:
    return {k: v for k, v in kwargs.items() if k != name}


def _request_input(
    model: Callable[..., object],
    entry: Callable[[Any], object],
    base: dict[str, Any],
    name: str,
    empty: Any = "",
) -> Callable[[str], bool]:
    """A runner for a request-model field: omitted at construction, or empty."""

    def run(mode: str) -> bool:
        if mode == "omitted":
            return cannot_build(lambda: entry(model(**_without(base, name))))
        return refused_before_request(lambda: entry(model(**(base | {name: empty}))))

    return run


_DISCO_DOC = {
    "issuer": _ISSUER,
    "jwks_uri": f"{_OP}/jwks",
    "authorization_endpoint": f"{_OP}/authorize",
    "token_endpoint": f"{_OP}/token",
    "response_types_supported": ["code"],
    "subject_types_supported": ["public"],
    "id_token_signing_alg_values_supported": ["RS256"],
}


def _id_token_case(name: str) -> Callable[[str], bool]:
    """validate_id_token in discovery mode against a mocked OP that would accept the token.

    The token is valid for the default arguments, so a refusal can only come
    from the input under test; any request reaching the OP counts against it.
    """
    jwk, pem = generate_rsa_keypair()
    now = int(time.time())
    token = sign_jwt(
        pem,
        {"iss": _ISSUER, "aud": _CLIENT, "sub": "user-1", "iat": now, "exp": now + 600},
        {"kid": jwk.get("kid", "")} if jwk.get("kid") else None,
    )

    def call(
        audience: Any = _CLIENT, issuer: Any = _ISSUER, **nonce: Any
    ) -> Callable[[], object]:
        def validate() -> object:
            pim.clear_discovery_cache()
            pim.clear_jwks_cache()
            config = pim.TokenValidationConfig(perform_disco=True, audience=audience)
            return pim.validate_id_token(token, config, issuer, **nonce)

        return validate

    def run(mode: str) -> bool:
        value: Any = "" if mode == "empty" else None
        if name == "issuer":
            return _refused_with_op(call(issuer=value, nonce=None))
        if name in ("client_id", "client_id empty value"):
            return _refused_with_op(call(audience=value, nonce=None))
        # nonce: omitted is the keyword left out; empty is nonce=''.
        if mode == "omitted":
            return cannot_build(call())
        return _refused_with_op(call(nonce=""))

    def _refused_with_op(validate: Callable[[], object]) -> bool:
        with respx.mock(assert_all_called=False) as router:
            disco = router.get(f"{_OP}/.well-known/openid-configuration").respond(
                200, json=_DISCO_DOC
            )
            jwks = router.get(f"{_OP}/jwks").respond(200, json={"keys": [jwk]})
            try:
                validate()
            except ConfigurationException:
                return not disco.called and not jwks.called
            except (PyIdentityModelException, ValueError):
                return False
            return False

    return run


def call_with(
    fn: Callable[..., object], *args: object, **kwargs: object
) -> Callable[[], object]:
    """A deferred call whose arguments the type checker does not match to *fn*.

    Leaving a required argument out is the point of an ``omitted`` probe, so the
    call is built dynamically instead of written out.
    """
    return lambda: fn(*args, **kwargs)


def _authorization_url_redirect(mode: str) -> bool:
    endpoint = f"{_OP}/authorize"
    if mode == "omitted":
        return cannot_build(call_with(pim.build_authorization_url, endpoint, _CLIENT))
    return refused_before_request(
        call_with(pim.build_authorization_url, endpoint, _CLIENT, "")
    )


def _client_credential(mode: str) -> bool:
    base: dict[str, Any] = {"address": f"{_OP}/token", "client_id": _CLIENT}
    request = base if mode == "omitted" else base | {"client_secret": ""}
    return refused_before_request(
        lambda: pim.request_client_credentials_token(
            pim.ClientCredentialsTokenRequest(**request)
        )
    )


def _code_verifier(mode: str) -> bool:
    public: dict[str, Any] = {
        "address": f"{_OP}/token",
        "client_id": _CLIENT,
        "code": "the-code",
        "redirect_uri": "https://rp.example.com/cb",
    }
    request = public if mode == "omitted" else public | {"code_verifier": ""}
    return refused_before_request(
        lambda: pim.request_authorization_code_token(
            pim.AuthorizationCodeTokenRequest(**request)
        )
    )


_EXCHANGE: dict[str, Any] = {
    "address": f"{_OP}/token",
    "client_id": _CLIENT,
    "client_secret": "s3cret",
    "subject_token": "subject",
    "subject_token_type": "urn:ietf:params:oauth:token-type:access_token",
}


def _actor_token_type(mode: str) -> bool:
    request = _EXCHANGE | {"actor_token": "actor"}
    if mode == "empty":
        request |= {"actor_token_type": ""}
    return refused_before_request(
        lambda: pim.exchange_token(pim.TokenExchangeRequest(**request))
    )


_USERINFO: dict[str, Any] = {
    "address": f"{_OP}/userinfo",
    "token": "at",
    "expected_sub": "user-1",
}
_AUTH_CODE = _client_auth(
    code="the-code", redirect_uri="https://rp.example.com/cb", code_verifier="v" * 43
)


def build_vector_runners() -> dict[tuple[str, str], Callable[[str], bool]]:
    """Runner per must input: ``runner(mode) -> True`` when Python meets the vector."""
    id_token = {
        name: _id_token_case(name)
        for name in ("issuer", "client_id", "client_id empty value", "nonce")
    }
    return {
        ("discovery", "issuer"): _request_input(
            pim.DiscoveryDocumentRequest,
            pim.get_discovery_document,
            {"issuer": _ISSUER},
            "issuer",
        ),
        ("authorization-code", "code"): _request_input(
            pim.AuthorizationCodeTokenRequest,
            pim.request_authorization_code_token,
            _AUTH_CODE,
            "code",
        ),
        ("authorization-code", "code_verifier"): _code_verifier,
        ("authorization-url", "redirect_uri"): _authorization_url_redirect,
        ("client-authentication", "client_id"): _request_input(
            pim.ClientCredentialsTokenRequest,
            pim.request_client_credentials_token,
            _client_auth(),
            "client_id",
        ),
        ("client-credentials", "client credential"): _client_credential,
        ("id-token-validation", "issuer"): id_token["issuer"],
        ("id-token-validation", "client_id"): id_token["client_id"],
        ("id-token-validation", "client_id empty value"): id_token[
            "client_id empty value"
        ],
        ("id-token-validation", "nonce"): id_token["nonce"],
        ("introspection", "token"): _request_input(
            pim.TokenIntrospectionRequest,
            pim.introspect_token,
            _client_auth(address=f"{_OP}/introspect", token="t"),
            "token",
        ),
        ("revocation", "token"): _request_input(
            pim.TokenRevocationRequest,
            pim.revoke_token,
            _client_auth(address=f"{_OP}/revoke", token="t"),
            "token",
        ),
        ("token-exchange", "subject_token"): _request_input(
            pim.TokenExchangeRequest, pim.exchange_token, _EXCHANGE, "subject_token"
        ),
        ("token-exchange", "subject_token_type"): _request_input(
            pim.TokenExchangeRequest,
            pim.exchange_token,
            _EXCHANGE,
            "subject_token_type",
        ),
        ("token-exchange", "actor_token_type"): _actor_token_type,
        ("userinfo", "token"): _request_input(
            pim.UserInfoRequest, pim.get_userinfo, _USERINFO, "token"
        ),
        ("userinfo", "expected_sub"): _request_input(
            pim.UserInfoRequest, pim.get_userinfo, _USERINFO, "expected_sub"
        ),
    }


def load_config_vectors() -> dict:
    """Load configuration-errors.json, refusing a vacuous or ambiguous case.

    A case with an empty ``vectors`` list would pass vacuously (``all([])``)
    in both the vector runner and the drift probe built from it. A duplicate
    case id, input or vector name would let a later result overwrite an
    earlier failure.
    """
    data = json.loads(CONFIG_VECTORS_PATH.read_text())
    empty = [case["id"] for case in data["tests"] if not case["vectors"]]
    if empty:
        raise ValueError(f"configuration-errors.json: cases with no vectors: {empty}")
    ids: set[str] = set()
    inputs: dict[tuple[str, str], str] = {}
    for case in data["tests"]:
        case_id = case["id"]
        if case_id in ids:
            raise ValueError(f"configuration-errors.json: duplicate case id {case_id}")
        ids.add(case_id)
        key = (case["contract"]["capability"], case["contract"]["input"])
        if key in inputs:
            raise ValueError(
                f"configuration-errors.json: {inputs[key]} and {case_id} both cover {key}"
            )
        inputs[key] = case_id
        names = [vector["name"] for vector in case["vectors"]]
        for name in names:
            if names.count(name) > 1:
                raise ValueError(
                    f"configuration-errors.json: {case_id}: duplicate vector name {name!r}"
                )
    return data


def vector_modes() -> dict[tuple[str, str], list[str]]:
    """The modes each configuration-errors case runs, keyed by (capability, input)."""
    modes: dict[tuple[str, str], list[str]] = {}
    for case in load_config_vectors()["tests"]:
        key = (case["contract"]["capability"], case["contract"]["input"])
        modes[key] = [vector["mode"] for vector in case["vectors"]]
    return modes
