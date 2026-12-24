"""Drift test: the Python public API against the contract manifest.

Loads every ``spec/contract/*.json`` (checked against the schema first) and
checks the Python column:

* every ``python.entry_points`` ``sync`` and ``aio`` name resolves to a
  callable (Python 5.0 is the reference shape, so these always must pass);
* every ``always`` or ``must`` input is required: leaving it out cannot be
  done or is refused before any request, and so is passing it empty where the
  manifest defines the empty value as an error.

An input whose ``python_status`` is ``diverges`` or ``missing`` is a strict
expected failure: the test fails once Python meets the contract, so the
manifest has to be flipped to ``matches`` in the same change. Every checked
input needs a probe here (a ``must`` input's probe is its configuration-error
vector case) and every probe needs a manifest input.
"""

from __future__ import annotations

import importlib
import json
import re
from typing import TYPE_CHECKING, Any

import httpx
import pytest

import py_identity_model as pim
from py_identity_model.exceptions import MalformedTokenException

from ..token_validation_helpers import generate_rsa_keypair
from . import contract_manifest
from .contract_manifest import (
    MATCHES,
    SCHEMA_PATH,
    KnownGap,
    build_vector_runners,
    call_with,
    cannot_build,
    gap_reason,
    load_manifests,
    python_entry_points,
    python_inputs,
    raises,
    refused_before_request,
    schema_errors,
    vector_modes,
)


if TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path


_OP = "https://op.example.com"
_MANIFESTS = load_manifests()
_ITEMS = {item.key: item for item in python_inputs(_MANIFESTS)}


def _omitted(build: Callable[..., object], base: dict, name: str) -> bool:
    return cannot_build(lambda: build(**{k: v for k, v in base.items() if k != name}))


def _omitted_and_empty(
    build: Callable[..., object],
    entry: Callable[[Any], object],
    base: dict,
    name: str,
) -> bool:
    return _omitted(build, base, name) and refused_before_request(
        lambda: entry(build(**(base | {name: ""})))
    )


_TOKEN_REQ: dict[str, Any] = {
    "address": f"{_OP}/token",
    "client_id": "c",
    "client_secret": "s",
}
_AUTH_CODE: dict[str, Any] = _TOKEN_REQ | {
    "code": "x",
    "redirect_uri": "https://rp.example.com/cb",
}
_REFRESH: dict[str, Any] = _TOKEN_REQ | {"refresh_token": "rt"}
_EXCHANGE: dict[str, Any] = _TOKEN_REQ | {
    "subject_token": "st",
    "subject_token_type": "urn:ietf:params:oauth:token-type:access_token",
}
_USERINFO: dict[str, Any] = {
    "address": f"{_OP}/userinfo",
    "token": "at",
    "expected_sub": "user-1",
}
_AUTHORIZE = (f"{_OP}/authorize", "c", "https://rp.example.com/cb")


def _dpop_method_uri() -> bool:
    key = pim.generate_dpop_key()
    omitted = cannot_build(call_with(pim.create_dpop_proof, key, "GET"))
    empty_method = refused_before_request(
        lambda: pim.create_dpop_proof(key, "", f"{_OP}/r")
    )
    empty_uri = refused_before_request(lambda: pim.create_dpop_proof(key, "GET", ""))
    return omitted and empty_method and empty_uri


def _jwks_address() -> bool:
    return _omitted_and_empty(
        pim.JwksRequest, pim.get_jwks, {"address": f"{_OP}/jwks"}, "address"
    )


def _validation_config_perform_disco() -> bool:
    return cannot_build(call_with(pim.TokenValidationConfig, audience="c"))


def _token_positional(
    validate: Callable[..., object], **kwargs: object
) -> Callable[[], bool]:
    """The token is required: omitted is a TypeError, empty a MalformedTokenException.

    With a static key the empty token is refused before any request. In
    discovery mode the manifest names only the exception (DEC-004): Python
    fetches discovery and JWKS first, so the probe checks the type there.
    """
    jwk, _ = generate_rsa_keypair()
    static = pim.TokenValidationConfig(
        perform_disco=False, audience="c", issuer=_OP, key=jwk, algorithms=["RS256"]
    )
    disco = pim.TokenValidationConfig(perform_disco=True, audience="c")

    def probe() -> bool:
        omitted = cannot_build(
            call_with(validate, token_validation_config=static, **kwargs)
        )
        empty_static = raises(
            call_with(validate, "", static, **kwargs),
            MalformedTokenException,
            before_request=True,
        )

        def empty_disco() -> object:
            pim.clear_discovery_cache()
            pim.clear_jwks_cache()
            return validate("", disco, _OP, **kwargs)

        empty_with_op = raises(
            empty_disco, MalformedTokenException, before_request=False, op=True
        )
        return omitted and empty_static and empty_with_op

    return probe


def _claims_names() -> bool:
    return refused_before_request(pim.require_claims) and refused_before_request(
        pim.require_scopes
    )


def _authorization_url_argument(index: int) -> Callable[[], bool]:
    def probe() -> bool:
        without = _AUTHORIZE[:index] + _AUTHORIZE[index + 1 :]
        return cannot_build(call_with(pim.build_authorization_url, *without))

    return probe


def _authorization_endpoint() -> bool:
    empty = ("", *_AUTHORIZE[1:])
    return _authorization_url_argument(0)() and refused_before_request(
        call_with(pim.build_authorization_url, *empty)
    )


def _dpop_replay_cache() -> bool:
    return cannot_build(call_with(pim.DPoPVerificationOptions))


# Probes for the checked inputs that are not ``must`` (a ``must`` input's probe
# is its configuration-error vector case, added below).
_INPUT_PROBES: dict[str, Callable[[], bool]] = {
    "authorization-code/inputs/address": lambda: _omitted(
        pim.AuthorizationCodeTokenRequest, _AUTH_CODE, "address"
    ),
    # '' is equivalent to an omitted redirect_uri (RFC 6749 §3.2): only leaving it out is checked.
    "authorization-code/inputs/redirect_uri": lambda: _omitted(
        pim.AuthorizationCodeTokenRequest, _AUTH_CODE, "redirect_uri"
    ),
    "authorization-url/inputs/authorization_endpoint": _authorization_endpoint,
    "authorization-url/inputs/client_id": _authorization_url_argument(1),
    "claims-validators/inputs/names / scopes": _claims_names,
    "client-credentials/inputs/address": lambda: _omitted(
        pim.ClientCredentialsTokenRequest, _TOKEN_REQ, "address"
    ),
    "dpop/inputs/method / uri": _dpop_method_uri,
    "dpop/inputs/replay_cache": _dpop_replay_cache,
    "id-token-validation/inputs/id_token": _token_positional(
        pim.validate_id_token, nonce=None
    ),
    "jwks/inputs/address": _jwks_address,
    "jwt-validation/inputs/jwt": _token_positional(pim.validate_token),
    "jwt-validation/inputs/perform_disco": _validation_config_perform_disco,
    "refresh-token/inputs/address": lambda: _omitted(
        pim.RefreshTokenRequest, _REFRESH, "address"
    ),
    "refresh-token/inputs/refresh_token": lambda: _omitted(
        pim.RefreshTokenRequest, _REFRESH, "refresh_token"
    ),
    "token-exchange/inputs/client_id": lambda: _omitted_and_empty(
        pim.TokenExchangeRequest, pim.exchange_token, _EXCHANGE, "client_id"
    ),
    "userinfo/inputs/address": lambda: _omitted(
        pim.UserInfoRequest, _USERINFO, "address"
    ),
}


def _must_probe(runner: Callable[[str], bool], modes: list[str]) -> Callable[[], bool]:
    return lambda: all(runner(mode) for mode in modes)


_RUNNERS = build_vector_runners()
for (_capability, _name), _modes in vector_modes().items():
    _INPUT_PROBES[f"{_capability}/inputs/{_name}"] = _must_probe(
        _RUNNERS[(_capability, _name)], _modes
    )


def _input_params() -> list:
    params = []
    for key, item in sorted(_ITEMS.items()):
        marks = []
        if item.status != MATCHES:
            marks.append(
                pytest.mark.xfail(reason=gap_reason(item), raises=KnownGap, strict=True)
            )
        params.append(pytest.param(key, id=key, marks=marks))
    return params


def test_every_checked_input_has_a_probe() -> None:
    assert sorted(_INPUT_PROBES) == sorted(_ITEMS), (
        "add or drop a probe so each checked manifest input has one"
    )


@pytest.mark.parametrize("key", _input_params())
def test_input_is_required(key: str) -> None:
    probe = _INPUT_PROBES.get(key)
    assert probe is not None, f"{key}: no probe"
    if not probe():
        raise KnownGap(f"{key}: Python does not refuse the call without the input")


@pytest.mark.parametrize("name", sorted(set(python_entry_points(_MANIFESTS))))
def test_entry_point_exists(name: str) -> None:
    module_name, _, attribute = name.rpartition(".")
    target = getattr(importlib.import_module(module_name), attribute, None)
    assert callable(target), f"{name} is not a public callable"


class TestSchemaCheck:
    """The in-test schema check catches what the manifest rules forbid."""

    _schema = json.loads(SCHEMA_PATH.read_text())

    def _input(self, **overrides: object) -> dict:
        doc = json.loads(json.dumps(_MANIFESTS["userinfo"]))
        doc["inputs"] = [doc["inputs"][0] | overrides]
        return doc

    def test_manifest_files_are_valid(self) -> None:
        assert {
            name: schema_errors(doc, self._schema, self._schema)
            for name, doc in _MANIFESTS.items()
        } == {name: [] for name in _MANIFESTS}

    def test_divergence_without_note_is_rejected(self) -> None:
        doc = self._input(go={"name": "x", "status": "diverges"})
        assert schema_errors(doc, self._schema, self._schema) == [
            "$.inputs[0].go: missing 'note'"
        ]

    def test_unknown_status_is_rejected(self) -> None:
        doc = self._input(rust={"status": "partial"})
        assert schema_errors(doc, self._schema, self._schema) == [
            "$.inputs[0].rust.status: 'partial' not in ['matches', 'diverges', 'missing']"
        ]

    def test_unknown_member_is_rejected(self) -> None:
        doc = self._input(extra=True)
        assert schema_errors(doc, self._schema, self._schema) == [
            "$.inputs[0]: unexpected 'extra'"
        ]

    def test_must_input_needs_a_citation(self) -> None:
        doc = self._input(must=True, spec=[])
        assert schema_errors(doc, self._schema, self._schema) == [
            "$.inputs[0].spec: fewer than 1 items"
        ]


class TestManifestLoader:
    """Two inputs with the same name are refused: the later status would hide the earlier."""

    def test_duplicate_input_name_is_refused(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        doc = json.loads(json.dumps(_MANIFESTS["userinfo"]))
        doc["inputs"] = [doc["inputs"][0], doc["inputs"][0]]
        (tmp_path / "userinfo.json").write_text(json.dumps(doc))
        (tmp_path / SCHEMA_PATH.name).write_text(SCHEMA_PATH.read_text())
        monkeypatch.setattr(contract_manifest, "CONTRACT_DIR", tmp_path)
        monkeypatch.setattr(
            contract_manifest, "SCHEMA_PATH", tmp_path / SCHEMA_PATH.name
        )
        name = doc["inputs"][0]["name"]
        with pytest.raises(AssertionError, match=f"duplicate input {name!r}"):
            contract_manifest.load_manifests()


class TestFindSpecDir:
    """spec/ is found by its marker at any depth, not at a fixed parents[N].

    The mutation-security gate runs this suite from ``py/mutants/``, one
    directory deeper than the normal tree, so a fixed depth misses spec/.
    """

    @staticmethod
    def _repo(tmp_path: Path) -> Path:
        schema = tmp_path / "spec" / "contract" / "contract.schema.json"
        schema.parent.mkdir(parents=True)
        schema.write_text("{}")
        return tmp_path / "spec"

    def test_finds_spec_from_the_normal_tree(self, tmp_path: Path) -> None:
        spec = self._repo(tmp_path)
        start = tmp_path / "py" / "src" / "tests" / "unit" / "contract_manifest.py"
        assert contract_manifest.find_spec_dir(start) == spec

    def test_finds_spec_from_the_mutation_sandbox(self, tmp_path: Path) -> None:
        spec = self._repo(tmp_path)
        start = (
            tmp_path
            / "py"
            / "mutants"
            / "src"
            / "tests"
            / "unit"
            / "contract_manifest.py"
        )
        assert contract_manifest.find_spec_dir(start) == spec

    def test_no_spec_dir_is_refused(self, tmp_path: Path) -> None:
        start = tmp_path / "py" / "src" / "tests" / "unit" / "contract_manifest.py"
        with pytest.raises(
            FileNotFoundError, match=re.escape("contract/contract.schema.json")
        ):
            contract_manifest.find_spec_dir(start)


_HELPER_OP = "https://op.example.com"


class TestRefusalHelpers:
    """A refusal counts only when nothing was sent before it."""

    def test_type_error_after_a_request_is_not_a_refusal(self) -> None:
        def build() -> None:
            httpx.get(f"{_HELPER_OP}/x")
            raise TypeError("raised after the request")

        assert cannot_build(build) is False

    def test_type_error_before_any_request_is_a_refusal(self) -> None:
        def build() -> None:
            raise TypeError("missing argument")

        assert cannot_build(build) is True

    def test_expected_exception_after_a_request_is_not_a_refusal(self) -> None:
        def call() -> None:
            httpx.get(f"{_HELPER_OP}/x")
            raise MalformedTokenException("raised after the request")

        assert raises(call, MalformedTokenException, before_request=True) is False
        assert raises(call, MalformedTokenException, before_request=False) is True

    def test_other_exception_is_not_the_expected_refusal(self) -> None:
        def call() -> None:
            raise pim.ConfigurationException("a configuration error")

        assert raises(call, MalformedTokenException, before_request=True) is False

    def test_no_exception_is_not_a_refusal(self) -> None:
        assert raises(lambda: None, MalformedTokenException, before_request=True) is (
            False
        )


class TestTokenProbe:
    """The token probe needs both halves: omitted refused and empty refused as malformed."""

    def test_accepting_an_empty_token_fails_the_probe(self) -> None:
        tokens: list[str] = []

        def validate(jwt: str, token_validation_config: object, *_: object) -> None:
            assert isinstance(token_validation_config, pim.TokenValidationConfig)
            tokens.append(jwt)

        assert _token_positional(validate)() is False
        assert tokens == ["", ""]  # static key, then discovery mode

    def test_a_configuration_error_for_an_empty_token_fails_the_probe(self) -> None:
        def validate(jwt: str, token_validation_config: object, *_: object) -> None:
            raise pim.ConfigurationException(
                f"not the malformed-token error: {jwt!r} {token_validation_config!r}"
            )

        assert _token_positional(validate)() is False

    def test_the_library_passes_the_probe(self) -> None:
        assert _token_positional(pim.validate_token)() is True
        assert _token_positional(pim.validate_id_token, nonce=None)() is True
