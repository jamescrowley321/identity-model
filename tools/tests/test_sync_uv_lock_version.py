"""Self-test for the uv lockfile sync driver (tools/sync_uv_lock_version.py).

The driver keeps ``py/uv.lock`` in step with a release: python-semantic-release
runs it as ``build_command`` after bumping a workspace member's
``pyproject.toml`` and before the release commit, and stages ``py/uv.lock`` via
``assets``. If it records a version uv disagrees with, every ``uv run`` after
the release rewrites the lock (identity-model#1289), so its PEP 440
normalization, its block targeting and the release configs that wire it in are
pinned here.
"""

from __future__ import annotations

import importlib.util
from pathlib import Path
import tomllib

from packaging.version import Version
import pytest


_REPO_ROOT = Path(__file__).resolve().parents[2]
_DRIVER = _REPO_ROOT / "tools" / "sync_uv_lock_version.py"
_spec = importlib.util.spec_from_file_location("sync_uv_lock_version", _DRIVER)
assert _spec is not None
assert _spec.loader is not None
sync_uv_lock_version = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(sync_uv_lock_version)

normalize_version = sync_uv_lock_version.normalize_version
read_project = sync_uv_lock_version.read_project
lock_version = sync_uv_lock_version.lock_version
sync_lock = sync_uv_lock_version.sync_lock
SyncError = sync_uv_lock_version.SyncError
main = sync_uv_lock_version.main
EXIT_OK = sync_uv_lock_version.EXIT_OK
EXIT_DRIFT = sync_uv_lock_version.EXIT_DRIFT
EXIT_MALFORMED = sync_uv_lock_version.EXIT_MALFORMED

PACKAGE = "fastapi-identity-model"

PYPROJECT = """\
[project]
name = "fastapi-identity-model"
version = "0.4.0-a.1"
dependencies = ["py-identity-model>=5.0.0a1,<6"]

[tool.semantic_release]
version_toml = ["packages/fastapi-identity-model/pyproject.toml:project.version"]
"""

# A third-party package deliberately sits at the version the workspace member
# is moving away from, and the member's name appears in other blocks'
# dependency arrays, so a rewrite keyed on anything but the owning block's
# `name =` line corrupts the file visibly.
LOCK = """\
version = 1
revision = 5
requires-python = ">=3.12"

[[package]]
name = "descope-example"
version = "1.0.0"
source = { editable = "examples/descope" }
dependencies = [
    { name = "fastapi-identity-model" },
]

[package.metadata]
requires-dist = [
    { name = "fastapi-identity-model", editable = "packages/fastapi-identity-model" },
]

[[package]]
name = "fastapi-identity-model"
version = "0.3.0"
source = { editable = "packages/fastapi-identity-model" }
dependencies = [
    { name = "fastapi" },
]

[[package]]
name = "itsdangerous"
version = "0.3.0"
source = { registry = "https://pypi.org/simple" }
"""


def _write_pair(
    tmp_path: Path, pyproject: str = PYPROJECT, lock: str = LOCK
) -> tuple[Path, Path]:
    pyproject_path = tmp_path / "pyproject.toml"
    lock_path = tmp_path / "uv.lock"
    pyproject_path.write_text(pyproject)
    lock_path.write_text(lock)
    return pyproject_path, lock_path


def _argv(pyproject: Path, lock: Path, *extra: str) -> list[str]:
    return ["--pyproject", str(pyproject), "--lock", str(lock), *extra]


def _versions(lock_text: str) -> dict[str, str]:
    return {p["name"]: p["version"] for p in tomllib.loads(lock_text)["package"]}


class TestNormalizeVersion:
    @pytest.mark.parametrize(
        ("psr", "uv"),
        [
            ("0.4.0-a.1", "0.4.0a1"),
            ("5.0.0-a.1", "5.0.0a1"),
            ("4.2.0-rc.1", "4.2.0rc1"),
            ("4.1.2", "4.1.2"),
            ("1.0.0-b.3", "1.0.0b3"),
        ],
    )
    def test_maps_psr_semver_to_the_form_uv_writes(self, psr: str, uv: str) -> None:
        assert normalize_version(psr) == uv

    @pytest.mark.parametrize(
        "version",
        [
            "0.4.0-a.1",
            "1.0.0-alpha.2",
            "1.0.0.beta3",
            "1.0.0-c.1",
            "1.0.0-pre.1",
            "1.0.0preview2",
            "1.0.0rc",
            "1.0.0-1",
            "1.0.0.post2",
            "1.0.0-rev.3",
            "1.0.0r",
            "1.0.0.dev",
            "1.0.0-dev.4",
            "1.0.0a1.post2.dev3",
            "1!2.0.0",
            "v1.2.3",
            "01.002.0003",
            "1.0",
            "1.0.0+Local-Build_7",
            "1.0.0+abc.007",
        ],
    )
    def test_agrees_with_packaging(self, version: str) -> None:
        assert normalize_version(version) == str(Version(version))

    @pytest.mark.parametrize("version", ["", "not-a-version", "1.0.0-x.1", "1..0"])
    def test_rejects_non_pep440_input(self, version: str) -> None:
        with pytest.raises(SyncError, match="not a PEP 440 version"):
            normalize_version(version)


class TestReadProject:
    def test_reads_name_and_version(self) -> None:
        assert read_project(PYPROJECT) == (PACKAGE, "0.4.0-a.1")

    def test_rejects_a_dynamic_version(self) -> None:
        with pytest.raises(SyncError, match="no static"):
            read_project('[project]\nname = "x"\ndynamic = ["version"]\n')

    def test_rejects_invalid_toml(self) -> None:
        with pytest.raises(SyncError, match="not valid TOML"):
            read_project("[project\n")


class TestLockVersion:
    def test_reads_the_package_entry(self) -> None:
        assert lock_version(LOCK, PACKAGE) == "0.3.0"

    def test_ignores_dependency_references(self) -> None:
        """Inline `{ name = ... }` tables in other blocks are not the entry."""
        assert lock_version(LOCK, "descope-example") == "1.0.0"

    def test_raises_for_an_absent_package(self) -> None:
        with pytest.raises(SyncError, match="no \\[\\[package\\]\\] entry"):
            lock_version(LOCK, "nonexistent")

    def test_raises_for_an_entry_without_a_version(self) -> None:
        with pytest.raises(SyncError, match="has no version"):
            lock_version(f'[[package]]\nname = "{PACKAGE}"\n', PACKAGE)

    def test_raises_for_a_duplicated_entry(self) -> None:
        """A workspace member has exactly one entry; two means a fork or a bug."""
        block = f'[[package]]\nname = "{PACKAGE}"\nversion = "1.0.0"\n'
        with pytest.raises(SyncError, match="2 \\[\\[package\\]\\] entries"):
            lock_version(block + "\n" + block, PACKAGE)


class TestSyncLock:
    def test_rewrites_only_the_named_package(self) -> None:
        assert _versions(sync_lock(LOCK, PACKAGE, "0.4.0a1")) == {
            "descope-example": "1.0.0",
            PACKAGE: "0.4.0a1",
            "itsdangerous": "0.3.0",
        }

    def test_leaves_every_other_line_untouched(self) -> None:
        assert sync_lock(LOCK, PACKAGE, "0.4.0a1") == LOCK.replace(
            f'name = "{PACKAGE}"\nversion = "0.3.0"',
            f'name = "{PACKAGE}"\nversion = "0.4.0a1"',
        )

    def test_preserves_the_absence_of_a_trailing_newline(self) -> None:
        assert not sync_lock(LOCK.rstrip("\n"), PACKAGE, "0.4.0a1").endswith("\n")

    def test_is_idempotent(self) -> None:
        once = sync_lock(LOCK, PACKAGE, "0.4.0a1")
        assert sync_lock(once, PACKAGE, "0.4.0a1") == once


class TestMain:
    def test_syncs_the_drift_from_issue_1289(self, tmp_path: Path) -> None:
        """pyproject 0.4.0-a.1 + lock 0.3.0: the exact shape left on release/v5."""
        pyproject, lock = _write_pair(tmp_path)
        assert main(_argv(pyproject, lock)) == EXIT_OK
        assert lock_version(lock.read_text(), PACKAGE) == "0.4.0a1"

    def test_check_passes_when_versions_agree(self, tmp_path: Path) -> None:
        pyproject, lock = _write_pair(
            tmp_path, lock=sync_lock(LOCK, PACKAGE, "0.4.0a1")
        )
        assert main(_argv(pyproject, lock, "--check")) == EXIT_OK

    def test_check_reports_drift_without_writing(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        pyproject, lock = _write_pair(tmp_path)
        assert main(_argv(pyproject, lock, "--check")) == EXIT_DRIFT
        assert lock.read_text() == LOCK
        stderr = capsys.readouterr().err
        assert "0.3.0" in stderr
        assert "0.4.0a1" in stderr

    def test_reports_a_missing_lock_distinctly_from_drift(self, tmp_path: Path) -> None:
        pyproject, lock = _write_pair(tmp_path)
        lock.unlink()
        assert main(_argv(pyproject, lock)) == EXIT_MALFORMED

    def test_reports_a_bad_version_distinctly_from_drift(self, tmp_path: Path) -> None:
        pyproject, lock = _write_pair(
            tmp_path, pyproject=PYPROJECT.replace("0.4.0-a.1", "zero")
        )
        assert main(_argv(pyproject, lock)) == EXIT_MALFORMED
        assert lock.read_text() == LOCK


#: Every Python release track, as (semantic-release config, its pyproject
#: relative to py/, where PSR runs). Both must sync the shared py/uv.lock.
_PY_TRACKS = [
    (_REPO_ROOT / "py" / "pyproject.toml", "pyproject.toml"),
    (
        _REPO_ROOT / "py" / "packages" / "fastapi-identity-model" / "pyproject.toml",
        "packages/fastapi-identity-model/pyproject.toml",
    ),
]


class TestReleaseWiring:
    @pytest.mark.parametrize(("config", "pyproject"), _PY_TRACKS)
    def test_release_commit_carries_the_synced_lock(
        self, config: Path, pyproject: str
    ) -> None:
        """build_command syncs this track's entry; assets stage the lock.

        PSR runs build_command from py/ but `git add`s assets from the repo
        root, so the two paths are deliberately relative to different dirs.
        """
        psr = tomllib.loads(config.read_text())["tool"]["semantic_release"]
        assert psr["build_command"] == (
            f"python3 ../tools/sync_uv_lock_version.py --pyproject {pyproject}"
        )
        assert "py/uv.lock" in psr["assets"]

    @pytest.mark.parametrize(("config", "pyproject"), _PY_TRACKS)
    def test_the_committed_lock_is_in_sync(self, config: Path, pyproject: str) -> None:
        del pyproject
        assert main(["--pyproject", str(config), "--check"]) == EXIT_OK
