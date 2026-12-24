"""Which CI selection, if any, picks up a collected test.

CI never runs the whole tree in one invocation: ``make test-unit`` selects
``-m unit``, the provider jobs select ``-m integration``, and two directories
are run by path. A test that none of those reaches is collected and reported
nowhere, so it can assert stale behaviour for as long as nobody runs it by hand
(#909). ``conftest.py`` records every such test at collection time, and
``unit/test_ci_selection.py`` fails the unit run if there is one.
"""

from __future__ import annotations

import pytest


# Markers a make target selects with ``-m``.
SELECTING_MARKERS = frozenset({"unit", "integration"})

# Directories a make target runs by path, whatever the tests are marked:
# ``make benchmark`` and the spec-vector step of the fixture-provider targets.
PATH_SELECTED_DIRS = ("tests/benchmarks/", "tests/spec_vectors/")

# Node ids of the collected tests that nothing selects, set by ``conftest.py``.
UNSELECTED_TESTS = pytest.StashKey[list[str]]()


def is_selected(path: str, markers: set[str]) -> bool:
    """Return whether some make target runs the test.

    Args:
        path: The test file's path, with forward slashes.
        markers: The names of the markers the test carries.

    Returns:
        True if the test carries a selecting marker or is run by path.
    """
    if markers & SELECTING_MARKERS:
        return True
    return any(directory in path for directory in PATH_SELECTED_DIRS)


def unselected_message(node_ids: list[str]) -> str:
    """Build the error shown when tests are selected by nothing.

    Args:
        node_ids: The node ids of the unselected tests.

    Returns:
        The message, naming each file once with its test count.
    """
    counts: dict[str, int] = {}
    for node_id in node_ids:
        module = node_id.split("::", 1)[0]
        counts[module] = counts.get(module, 0) + 1
    lines = [f"  {module} ({count} tests)" for module, count in sorted(counts.items())]
    return (
        f"{len(node_ids)} tests are selected by no make target, so CI would "
        "never run them:\n" + "\n".join(lines) + "\nAdd `pytestmark = "
        "pytest.mark.unit` (or `pytest.mark.integration`) to the module. See "
        "src/tests/ci_selection.py."
    )
