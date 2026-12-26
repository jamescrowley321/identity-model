"""Each conformance evidence file has exactly one owning CI job (#1082).

``conformance/results/<plan>-latest.json`` is committed, and every job of
``conformance.yml`` runs in a checkout that contains all of them. A job that
uploads ``conformance/results/*-latest.json`` therefore ships the other jobs'
committed files, regenerated long ago against a throwaway localhost suite, as
if this run had produced them. These tests pin the ownership: every evidence
file is written by one job, each job deletes the committed files before it
runs a plan and uploads exactly the files it wrote, and no step other than that
delete names every plan's file at once.
"""

from __future__ import annotations

from collections import Counter
import fnmatch
from pathlib import Path
import re
import shlex
import subprocess

import pytest
import yaml


_REPO_ROOT = Path(__file__).resolve().parents[2]
_WORKFLOW = _REPO_ROOT / ".github" / "workflows" / "conformance.yml"
_README = _REPO_ROOT / "conformance" / "README.md"
_RESULTS = "conformance/results"
_RUNNER = "conformance/run_tests.py"
_UPLOAD_ACTION = "actions/upload-artifact@"
# The one directory an upload may name: a directory ships every file under it,
# so `conformance/results/` would ship the committed evidence and `hosted/`.
_LOGS_DIR = f"{_RESULTS}/logs/"
# Shell operators that end one command and start the next.
_SHELL_PUNCTUATION = ";&|()\n"
_CLEAR_COMMITTED = f"rm -f {_RESULTS}/*-latest.json"
_CATCH_ALL = f"{_RESULTS}/*-latest.json"
_HARNESS_JOB = "conformance-harness"
_MATRIX_HARNESS = "${{ matrix.harness }}"
# The go/rust harness job runs `make conformance-test HARNESS=<h>`, whose runner
# writes `results/<h>-<plan>-latest.json` (run_tests.py default output).
_HARNESS_EVIDENCE = f"{_RESULTS}/{_MATRIX_HARNESS}-*-latest.json"

# The owner of each committed evidence file. A new plan adds its row here, in
# the README's "Committed evidence" table and in exactly one job.
_OWNERS = {
    "basic-rp": "conformance",
    "config-rp": "conformance",
    "form-post-basic-rp": "conformance",
    "fapi2-rp": "conformance-fapi2",
    "fapi2-mtls-rp": "conformance-fapi2",
    "fapi2-message-signing-rp": "conformance-fapi2",
    "dynamic-rp": "conformance-dynamic-logout",
    "rpinitiated-logout-rp": "conformance-dynamic-logout",
    "backchannel-logout-rp": "conformance-dynamic-logout",
    "fastapi-basic-rp": "conformance-fastapi",
    "fastapi-config-rp": "conformance-fastapi",
    "fastapi-form-post-basic-rp": "conformance-fastapi",
}


def _workflow() -> dict:
    return yaml.safe_load(_WORKFLOW.read_text())


def _commands(run: str) -> list[list[str]]:
    """The argv of every command in a step's ``run``, split on shell operators."""
    lexer = shlex.shlex(
        run.replace("\\\n", " "), posix=True, punctuation_chars=_SHELL_PUNCTUATION
    )
    lexer.whitespace = " \t"
    lexer.whitespace_split = True
    commands: list[list[str]] = [[]]
    for token in lexer:
        if set(token) <= set(_SHELL_PUNCTUATION):
            commands.append([])
        else:
            commands[-1].append(token)
    return [argv for argv in commands if argv]


def _runner_outputs(step: dict) -> list[str]:
    """The ``--output`` of every ``run_tests.py`` invocation in a step."""
    run = step.get("run", "")
    if _RUNNER not in run:
        return []
    invocations = [argv for argv in _commands(run) if _RUNNER in argv]
    # A runner named inside a quoted string or a substitution would not be
    # counted as a writer: refuse the shape instead of under-counting it.
    assert len(invocations) == run.count(_RUNNER), (
        f"run_tests.py named outside a plain command: {run!r}"
    )
    outputs = []
    for argv in invocations:
        assert "--output" in argv, f"run_tests.py invocation without --output: {run!r}"
        value_at = argv.index("--output") + 1
        assert value_at < len(argv), f"run_tests.py with an empty --output: {run!r}"
        outputs.append(argv[value_at])
    return outputs


def _outputs(job: dict) -> list[str]:
    return [out for step in job.get("steps", []) for out in _runner_outputs(step)]


def _upload_steps(job: dict) -> list[dict]:
    return [
        step
        for step in job.get("steps", [])
        if step.get("uses", "").startswith(_UPLOAD_ACTION)
    ]


def _upload_paths(job: dict) -> list[str]:
    paths = []
    for step in _upload_steps(job):
        paths += [line.strip() for line in step["with"]["path"].splitlines()]
    return [path for path in paths if path]


def _evidence_paths(job: dict) -> list[str]:
    """Uploaded paths that are files, not directories."""
    return [path for path in _upload_paths(job) if not path.endswith("/")]


def _directory_paths(job: dict) -> list[str]:
    return [path for path in _upload_paths(job) if path.endswith("/")]


def _committed_evidence() -> set[str]:
    """Tracked evidence only: a local harness run leaves untracked outputs."""
    listed = subprocess.run(
        ["git", "ls-files", "--", f"{_RESULTS}/*-latest.json"],
        cwd=_REPO_ROOT,
        capture_output=True,
        text=True,
        check=True,
    ).stdout.splitlines()
    # The pathspec glob crosses `/`; hosted/ belongs to conformance-hosted.yml.
    return {path for path in listed if Path(path).parent.as_posix() == _RESULTS}


def _evidence(plan: str) -> str:
    return f"{_RESULTS}/{plan}-latest.json"


def _report(plan: str) -> str:
    return f"{_RESULTS}/{plan}-report.zip"


def _runner_jobs(workflow: dict) -> dict[str, dict]:
    return {name: job for name, job in workflow["jobs"].items() if _outputs(job)}


def _matrix_harnesses(job: dict) -> list[str]:
    harnesses = job["strategy"]["matrix"]["harness"]
    assert harnesses, "the harness matrix is empty"
    return list(harnesses)


def test_every_evidence_file_has_exactly_one_writer() -> None:
    writers = Counter(
        out for job in _workflow()["jobs"].values() for out in _outputs(job)
    )
    assert {out for out, count in writers.items() if count != 1} == set()


def test_each_job_writes_exactly_the_files_it_owns() -> None:
    expected: dict[str, set[str]] = {}
    for plan, job_name in _OWNERS.items():
        expected.setdefault(job_name, set()).add(_evidence(plan))
    written = {
        name: set(_outputs(job)) for name, job in _runner_jobs(_workflow()).items()
    }
    assert written == expected


def test_every_committed_evidence_file_has_an_owner() -> None:
    assert _committed_evidence() == {_evidence(plan) for plan in _OWNERS}


@pytest.mark.parametrize("job_name", sorted(set(_OWNERS.values())))
def test_job_uploads_only_the_evidence_it_wrote(job_name: str) -> None:
    job = _workflow()["jobs"][job_name]
    assert len(_upload_steps(job)) == 1
    wrote = _outputs(job)
    # The basic job also exports the suite's HTML report for each plan it ran.
    reports = (
        [_report(Path(out).name.removesuffix("-latest.json")) for out in wrote]
        if job_name == "conformance"
        else []
    )
    # Explicit names, no glob: a glob also matches the committed files of
    # every plan whose name fits it, whether or not this job ran that plan.
    assert sorted(_evidence_paths(job)) == sorted(wrote + reports)
    assert _directory_paths(job) == [_LOGS_DIR]


@pytest.mark.parametrize("job_name", sorted(set(_OWNERS.values())))
def test_job_deletes_committed_evidence_before_its_first_plan(job_name: str) -> None:
    steps = _workflow()["jobs"][job_name]["steps"]
    first_plan = next(at for at, step in enumerate(steps) if _runner_outputs(step))
    clears = [
        step
        for step in steps[:first_plan]
        if step.get("run", "").strip() == _CLEAR_COMMITTED
    ]
    assert len(clears) == 1
    # A conditional or failure-tolerant delete can leave the committed files
    # in place for the upload to pick up.
    assert "if" not in clears[0]
    assert "continue-on-error" not in clears[0]


def test_no_step_but_the_delete_names_every_plans_evidence() -> None:
    offenders = [
        (job_name, step.get("name"))
        for job_name, job in _workflow()["jobs"].items()
        for step in job.get("steps", [])
        if _CATCH_ALL in step.get("run", "")
        and step.get("run", "").strip() != _CLEAR_COMMITTED
    ]
    assert offenders == []


def test_harness_job_uploads_only_its_own_prefixed_evidence() -> None:
    workflow = _workflow()
    job = workflow["jobs"][_HARNESS_JOB]
    assert _outputs(job) == []
    assert len(_upload_steps(job)) == 1
    assert _evidence_paths(job) == [_HARNESS_EVIDENCE]
    assert _directory_paths(job) == [_LOGS_DIR]

    others = {
        out for name, other in workflow["jobs"].items() for out in _outputs(other)
    }
    for harness in _matrix_harnesses(job):
        pattern = _HARNESS_EVIDENCE.replace(_MATRIX_HARNESS, harness)
        matched = fnmatch.filter(sorted(_committed_evidence() | others), pattern)
        assert (harness, matched) == (harness, [])


def test_harness_job_deletes_its_evidence_before_running() -> None:
    job = _workflow()["jobs"][_HARNESS_JOB]
    runs = [
        step for step in job["steps"] if "make conformance-test" in step.get("run", "")
    ]
    assert len(runs) == 1
    lines = [line.strip() for line in runs[0]["run"].strip().splitlines()]
    assert lines[0] == f'rm -f {_RESULTS}/"$HARNESS"-*-latest.json'
    assert lines[1].startswith('make conformance-test HARNESS="$HARNESS"')
    assert job["env"]["HARNESS"] == _MATRIX_HARNESS


def test_artifact_names_are_unique() -> None:
    names = []
    for job in _workflow()["jobs"].values():
        for step in _upload_steps(job):
            name = step["with"]["name"]
            if _MATRIX_HARNESS in name:
                names += [
                    name.replace(_MATRIX_HARNESS, harness)
                    for harness in _matrix_harnesses(job)
                ]
            else:
                names.append(name)
    assert [name for name, count in Counter(names).items() if count != 1] == []


def test_local_workflow_never_touches_hosted_evidence() -> None:
    # conformance/results/hosted/ belongs to conformance-hosted.yml.
    assert f"{_RESULTS}/hosted/" not in _WORKFLOW.read_text()


# Job, artifact and files: the README owner table's columns.
_README_COLUMNS = 3


def _readme_owner_rows() -> dict[str, tuple[str, frozenset[str]]]:
    """The README "Committed evidence" table: job → (artifact, plan names)."""
    text = _README.read_text()
    section = text[text.index("### Committed evidence") :]
    section = section[: section.index("\n#", 1)]
    rows = {}
    for line in section.splitlines():
        cells = line.strip().strip("|").split("|")
        # The go/rust row escapes a `|` in its job name and is not evidence.
        if not line.startswith("| `") or len(cells) != _README_COLUMNS:
            continue
        job, artifact, files = (re.findall(r"`([^`]+)`", cell) for cell in cells)
        rows[job[0]] = (artifact[0], frozenset(files))
    return rows


def test_readme_owner_table_matches_the_workflow() -> None:
    jobs = _workflow()["jobs"]
    plans: dict[str, set[str]] = {}
    for plan, job_name in _OWNERS.items():
        plans.setdefault(job_name, set()).add(plan)
    # The basic job's row also names its two file suffixes.
    plans["conformance"] |= {"-latest.json", "-report.zip"}
    expected = {
        job_name: (_upload_steps(jobs[job_name])[0]["with"]["name"], frozenset(names))
        for job_name, names in plans.items()
    }
    assert _readme_owner_rows() == expected
