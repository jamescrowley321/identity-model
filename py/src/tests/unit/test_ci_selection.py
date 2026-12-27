"""The collection guard that keeps every test inside a CI selection (#909)."""

from __future__ import annotations

import pytest

from ..ci_selection import UNSELECTED_TESTS, is_selected, unselected_message


def test_every_collected_test_is_selected_by_a_make_target(request):
    unselected = request.config.stash[UNSELECTED_TESTS]

    assert not unselected, unselected_message(unselected)


@pytest.mark.parametrize(
    ("path", "markers"),
    [
        ("src/tests/security/test_x.py", {"unit"}),
        ("src/tests/load/test_x.py", {"integration", "parametrize"}),
        ("src/tests/benchmarks/test_benchmarks.py", {"benchmark"}),
        ("src/tests/spec_vectors/test_spec_http_vectors.py", set()),
    ],
)
def test_test_reached_by_a_make_target_is_selected(path, markers):
    assert is_selected(path, markers)


@pytest.mark.parametrize(
    ("path", "markers"),
    [
        ("src/tests/security/test_x.py", set()),
        ("src/tests/security/test_x.py", {"parametrize", "asyncio"}),
        ("src/tests/new_area/test_x.py", {"slow"}),
        ("src/tests/security/test_benchmarks.py", {"benchmark"}),
    ],
)
def test_test_reached_by_no_make_target_is_not_selected(path, markers):
    assert not is_selected(path, markers)


def test_message_names_each_module_once_with_its_count():
    message = unselected_message(
        [
            "src/tests/security/test_b.py::test_one",
            "src/tests/security/test_a.py::TestX::test_one",
            "src/tests/security/test_a.py::TestX::test_two[case]",
        ]
    )

    assert message.startswith("3 tests are selected by no make target")
    assert (
        "  src/tests/security/test_a.py (2 tests)\n"
        "  src/tests/security/test_b.py (1 tests)\n"
    ) in message
    assert "pytestmark = pytest.mark.unit" in message
