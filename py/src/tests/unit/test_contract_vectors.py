"""Python runner for the configuration-error contract vectors.

``spec/vectors/configuration-errors.json`` holds one case per contract input a
spec MUST depends on (``must: true`` in ``spec/contract/*.json``). Each vector
calls the input's public entry point with the input left out or empty and
expects a typed configuration error with no request sent.

The expected result comes from the manifest: an input whose ``python_status``
is ``diverges`` or ``missing`` is a strict expected failure, so this runner
fails once Python meets every vector of the case and the manifest must then be
flipped to ``matches``.
"""

from __future__ import annotations

import json
from typing import TYPE_CHECKING

import pytest

from . import contract_manifest
from .contract_manifest import (
    MATCHES,
    KnownGap,
    build_vector_runners,
    gap_reason,
    load_config_vectors,
    load_manifests,
    python_inputs,
)


if TYPE_CHECKING:
    from pathlib import Path


_MANIFESTS = load_manifests()
_ITEMS = {
    (item.key.split("/", 1)[0], item.raw["name"]): item
    for item in python_inputs(_MANIFESTS)
}
_MUST = {key for key, item in _ITEMS.items() if item.raw.get("must", False)}
_VECTORS = load_config_vectors()
_RUNNERS = build_vector_runners()


def _cases() -> list:
    params = []
    for case in _VECTORS["tests"]:
        key = (case["contract"]["capability"], case["contract"]["input"])
        item = _ITEMS.get(key)
        marks = []
        if item is not None and item.status != MATCHES:
            marks.append(
                pytest.mark.xfail(reason=gap_reason(item), raises=KnownGap, strict=True)
            )
        params.append(pytest.param(case, id=case["id"], marks=marks))
    return params


def test_every_must_input_has_exactly_one_case() -> None:
    cases = [
        (c["contract"]["capability"], c["contract"]["input"]) for c in _VECTORS["tests"]
    ]
    assert sorted(cases) == sorted(_MUST), (
        "configuration-errors.json and the manifest's must inputs differ"
    )


def test_a_case_with_no_vectors_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "configuration-errors.json"
    path.write_text(json.dumps({"tests": [{"id": "CFG-X", "vectors": []}]}))
    monkeypatch.setattr(contract_manifest, "CONFIG_VECTORS_PATH", path)
    with pytest.raises(ValueError, match="CFG-X"):
        load_config_vectors()


def _case(case_id: str, inp: str, names: list[str]) -> dict:
    return {
        "id": case_id,
        "contract": {"capability": "c", "input": inp},
        "vectors": [{"name": name, "mode": "empty"} for name in names],
    }


@pytest.mark.parametrize(
    ("tests", "message"),
    [
        pytest.param(
            [_case("CFG-X", "a", ["empty"]), _case("CFG-X", "b", ["empty"])],
            "duplicate case id CFG-X",
            id="duplicate-id",
        ),
        pytest.param(
            [_case("CFG-X", "a", ["empty"]), _case("CFG-Y", "a", ["empty"])],
            "CFG-X and CFG-Y both cover",
            id="duplicate-input",
        ),
        pytest.param(
            [_case("CFG-X", "a", ["empty", "empty"])],
            "CFG-X: duplicate vector name 'empty'",
            id="duplicate-vector-name",
        ),
    ],
)
def test_duplicates_are_refused(
    tests: list[dict],
    message: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A later vector with the same id or name would hide an earlier failure."""
    path = tmp_path / "configuration-errors.json"
    path.write_text(json.dumps({"tests": tests}))
    monkeypatch.setattr(contract_manifest, "CONFIG_VECTORS_PATH", path)
    with pytest.raises(ValueError, match=message):
        load_config_vectors()


def test_every_case_has_a_python_runner() -> None:
    assert set(_RUNNERS) == _MUST


@pytest.mark.parametrize("case", _cases())
def test_configuration_error_vector(case: dict) -> None:
    key = (case["contract"]["capability"], case["contract"]["input"])
    assert key in _MUST, f"{case['id']}: {key} is not a must input in the manifest"
    for vector in case["vectors"]:
        assert vector["expect"] == {
            "outcome": "reject",
            "error": "configuration",
            "request_sent": False,
        }
        assert vector["mode"] in ("empty", "omitted"), (
            f"{case['id']}: mode {vector['mode']!r}"
        )
    results = {
        vector["name"]: _RUNNERS[key](vector["mode"]) for vector in case["vectors"]
    }
    if not all(results.values()):
        raise KnownGap(f"{case['id']} {key}: vectors met = {results}")
