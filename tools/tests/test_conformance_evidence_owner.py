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

import pytest
import yaml


_REPO_ROOT = Path(__file__).resolve().parents[2]
_WORKFLOW = _REPO_ROOT / ".github" / "workflows" / "conformance.yml"
_README = _REPO_ROOT / "conformance" / "README.md"
_RESULTS = "conformance/results"
_RUNNER = "conformance/run_tests.py"
_UPLOAD_ACTION = "actions/upload-artifact@"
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


def _argv(run: str) -> list[str]:
    return shlex.split(run.replace("\\\n", " "))


def _runner_output(step: dict) -> str | None:
    """The ``--output`` of a step's ``run_tests.py`` invocation, if any."""
    run = step.get("run", "")
    if _RUNNER not in run:
        return None
    argv = _argv(run)
    if _RUNNER not in argv:
        return None
    assert "--output" in argv, f"run_tests.py step without --output: {run!r}"
    value_at = argv.index("--output") + 1
    assert value_at < len(argv), f"run_tests.py step with an empty --output: {run!r}"
    return argv[value_at]


def _outputs(job: dict) -> list[str]:
    return [
        out
        for step in job.get("steps", [])
        if (out := _runner_output(step)) is not None
    ]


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
    """Uploaded paths that are files, not the ``logs/`` directory."""
    return [path for path in _upload_paths(job) if not path.endswith("/")]


def _committed_evidence() -> set[str]:
    return {
        path.relative_to(_REPO_ROOT).as_posix()
        for path in (_REPO_ROOT / _RESULTS).glob("*-latest.json")
    }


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


@pytest.mark.parametrize("job_name", sorted(set(_OWNERS.values())))
def test_job_deletes_committed_evidence_before_its_first_plan(job_name: str) -> None:
    steps = _workflow()["jobs"][job_name]["steps"]
    first_plan = next(
        at for at, step in enumerate(steps) if _runner_output(step) is not None
    )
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
