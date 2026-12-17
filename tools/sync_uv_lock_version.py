#!/usr/bin/env python3
"""Keep ``py/uv.lock``'s entry for a workspace package in step with its ``pyproject.toml``.

uv records every workspace member in ``py/uv.lock`` with its own version, so a
release commit that bumps only ``project.version`` leaves the lock one version
behind. The next ``uv run`` or ``uv sync`` on that branch rewrites the lock,
and every unrelated change either carries the diff or has to run with
``UV_FROZEN=1``. That is what happened when ``fastapi-identity-model``
0.4.0-a.1 was cut on ``release/v5`` (identity-model#1289); on ``main`` the core
release job papered over it with a follow-up ``chore: sync uv.lock`` commit
that lands after the tag, so the tagged tree still carried the stale lock.

This script is python-semantic-release's ``build_command`` for the core
(``py/pyproject.toml``) and fastapi
(``py/packages/fastapi-identity-model/pyproject.toml``) tracks. PSR runs it
after writing the new version into the manifest but before creating the
release commit, and ``py/uv.lock`` is listed in ``assets``, so the synced lock
lands in that same commit and the tag points at a tree uv already agrees with.
It mirrors ``tools/sync_cargo_lock_version.py``, which does the same for the
Rust crate.

It rewrites only the version line of the package's own ``[[package]]`` block,
rather than running ``uv lock``: a release commit must not pick up a
re-resolution, a lockfile-format bump from a newer uv, or a network failure.
PSR writes versions in its semver form (``0.4.0-a.1``); uv records the PEP 440
normalized form (``0.4.0a1``), so the manifest version is normalized first.

``--check`` runs the same comparison without writing.

Deliberately stdlib-only and uv-free, so it runs under any Python 3.11+ on the
release runner, inside the restricted environment PSR gives ``build_command``.
"""

from __future__ import annotations

import argparse
from pathlib import Path
import re
import sys
import tomllib


#: Repo root, resolved from this file (tools/x.py) rather than the cwd, so the
#: script behaves the same however PSR or a workflow step invokes it.
REPO_ROOT = Path(__file__).resolve().parents[1]

EXIT_OK = 0
EXIT_DRIFT = 1
EXIT_MALFORMED = 2

DEFAULT_PYPROJECT = REPO_ROOT / "py" / "pyproject.toml"
DEFAULT_LOCK = REPO_ROOT / "py" / "uv.lock"

_VERSION_LINE = re.compile(r'^version\s*=\s*"(?P<version>[^"]*)"\s*$')
_NAME_LINE = re.compile(r'^name\s*=\s*"(?P<name>[^"]*)"\s*$')

# PEP 440 Appendix B, the canonical public-version regex (plus local segment).
_PEP440 = re.compile(
    r"""
    ^\s*v?
    (?:(?P<epoch>[0-9]+)!)?
    (?P<release>[0-9]+(?:\.[0-9]+)*)
    (?P<pre>
        [-_.]?
        (?P<pre_l>alpha|a|beta|b|preview|pre|c|rc)
        [-_.]?
        (?P<pre_n>[0-9]+)?
    )?
    (?P<post>
        (?:-(?P<post_n1>[0-9]+))
        |
        (?:
            [-_.]?
            (?P<post_l>post|rev|r)
            [-_.]?
            (?P<post_n2>[0-9]+)?
        )
    )?
    (?P<dev>
        [-_.]?
        (?P<dev_l>dev)
        [-_.]?
        (?P<dev_n>[0-9]+)?
    )?
    (?:\+(?P<local>[a-z0-9]+(?:[-_.][a-z0-9]+)*))?
    \s*$
    """,
    re.VERBOSE | re.IGNORECASE,
)

_PRE_ALIASES = {
    "alpha": "a",
    "a": "a",
    "beta": "b",
    "b": "b",
    "c": "rc",
    "pre": "rc",
    "preview": "rc",
    "rc": "rc",
}


class SyncError(Exception):
    """The manifest or lockfile did not have the shape this script requires."""


def normalize_version(version: str) -> str:
    """Return the PEP 440 normalized form of ``version``, as uv writes it.

    ``0.4.0-a.1`` -> ``0.4.0a1``; ``5.0.0-rc.2`` -> ``5.0.0rc2``.
    """
    match = _PEP440.match(version)
    if match is None:
        raise SyncError(f"{version!r} is not a PEP 440 version")

    parts: list[str] = []
    epoch = int(match.group("epoch") or 0)
    if epoch:
        parts.append(f"{epoch}!")
    parts.append(".".join(str(int(n)) for n in match.group("release").split(".")))
    if match.group("pre"):
        label = _PRE_ALIASES[match.group("pre_l").lower()]
        parts.append(f"{label}{int(match.group('pre_n') or 0)}")
    if match.group("post"):
        number = match.group("post_n1") or match.group("post_n2") or 0
        parts.append(f".post{int(number)}")
    if match.group("dev"):
        parts.append(f".dev{int(match.group('dev_n') or 0)}")
    if match.group("local"):
        local = re.split(r"[-_.]", match.group("local").lower())
        parts.append("+" + ".".join(str(int(p)) if p.isdigit() else p for p in local))
    return "".join(parts)


def read_project(pyproject_text: str) -> tuple[str, str]:
    """Return ``(name, version)`` from a ``pyproject.toml``'s ``[project]`` table."""
    try:
        project = tomllib.loads(pyproject_text).get("project", {})
    except tomllib.TOMLDecodeError as exc:
        raise SyncError(f"pyproject.toml is not valid TOML: {exc}") from exc
    name = project.get("name")
    version = project.get("version")
    if not isinstance(name, str) or not isinstance(version, str):
        raise SyncError("pyproject.toml has no static [project] name and version")
    return name, version


def _package_block(lock_text: str, package: str) -> tuple[int, int]:
    """Return (start, end) line bounds of ``package``'s only ``[[package]]`` block."""
    lines = lock_text.splitlines()
    starts = [i for i, line in enumerate(lines) if line.strip() == "[[package]]"]
    found: list[tuple[int, int]] = []
    for position, start in enumerate(starts):
        end = starts[position + 1] if position + 1 < len(starts) else len(lines)
        # The name is the block's first key; dependency arrays further down
        # also contain `name = ...` only inside inline tables, never bare.
        if any(
            (m := _NAME_LINE.match(line.strip())) and m.group("name") == package
            for line in lines[start:end]
        ):
            found.append((start, end))
    if not found:
        raise SyncError(f"no [[package]] entry for {package!r} in the lockfile")
    if len(found) > 1:
        raise SyncError(
            f"{len(found)} [[package]] entries for {package!r} in the lockfile; "
            "a workspace member has exactly one"
        )
    return found[0]


def lock_version(lock_text: str, package: str) -> str:
    """Return the version ``lock_text`` records for ``package``."""
    start, end = _package_block(lock_text, package)
    for line in lock_text.splitlines()[start:end]:
        match = _VERSION_LINE.match(line.strip())
        if match:
            return match.group("version")
    raise SyncError(f"the [[package]] entry for {package!r} has no version")


def sync_lock(lock_text: str, package: str, version: str) -> str:
    """Return ``lock_text`` with ``package``'s own version set to ``version``.

    Rewrites the version line inside the package's own ``[[package]]`` block
    and nothing else. Preserves the file's trailing newline.
    """
    start, end = _package_block(lock_text, package)
    lines = lock_text.splitlines()
    for index in range(start, end):
        if _VERSION_LINE.match(lines[index].strip()):
            lines[index] = f'version = "{version}"'
            trailer = "\n" if lock_text.endswith("\n") else ""
            return "\n".join(lines) + trailer
    raise SyncError(f"the [[package]] entry for {package!r} has no version")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument(
        "--pyproject",
        type=Path,
        default=DEFAULT_PYPROJECT,
        help="the workspace member's pyproject.toml (default: py/pyproject.toml)",
    )
    parser.add_argument(
        "--lock",
        type=Path,
        default=DEFAULT_LOCK,
        help="the workspace lockfile (default: py/uv.lock)",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="report drift and exit 1 instead of rewriting the lockfile",
    )
    args = parser.parse_args(argv)

    try:
        package, declared = read_project(args.pyproject.read_text())
        expected = normalize_version(declared)
        lock_text = args.lock.read_text()
        recorded = lock_version(lock_text, package)
    except (OSError, SyncError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_MALFORMED

    if recorded == expected:
        print(f"{package} {expected}: uv.lock already in sync")
        return EXIT_OK

    if args.check:
        print(
            f"error: {args.lock} records {package} {recorded} but "
            f"{args.pyproject} declares {declared} ({expected}). The release "
            f"commit must carry both files.",
            file=sys.stderr,
        )
        return EXIT_DRIFT

    args.lock.write_text(sync_lock(lock_text, package, expected))
    print(f"{package}: uv.lock {recorded} -> {expected}")
    return EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
