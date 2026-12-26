"""The OIDF logout RP plans block CI and the release (#473).

RP-Initiated Logout 1.0 and Back-Channel Logout 1.0 conformance is only
evidence while a failing logout plan fails a job that pull requests, pushes to
``release/v5`` and the release workflow all wait on. These tests pin that
wiring so it cannot be loosened (a ``continue-on-error``, a job ``if``, a
shell that masks the runner's exit status, a dropped trigger or ``needs``)
without a test failing.
"""

from __future__ import annotations

import json
import shlex
from pathlib import Path

import pytest
import yaml


_REPO_ROOT = Path(__file__).resolve().parents[2]
_WORKFLOWS = _REPO_ROOT / ".github" / "workflows"
_CONFIGS = _REPO_ROOT / "conformance" / "configs"
_RUNNER = "conformance/run_tests.py"

# Suite plan names (testPlanName) of the logout RP plans the harness runs, from
# openid/client/logout/plan/ at the pinned suite tag.
_LOGOUT_SUITE_PLANS = {
    "rpinitiated-logout-rp": "oidcc-client-rp-initiated-logout-rp-basic",
    "backchannel-logout-rp": "oidcc-client-back-channel-logout-rp-basic",
}


def _workflow(name: str) -> dict:
    return yaml.safe_load((_WORKFLOWS / name).read_text())


def _logout_plan_configs() -> dict[str, str]:
    """Harness plan name → suite plan name, for every logout config."""
    plans = {}
    for path in sorted(_CONFIGS.glob("*.json")):
        suite_plan = json.loads(path.read_text())["plan_name"]
        if "logout" in suite_plan:
            plans[path.stem] = suite_plan
    return plans


def _argv(run: str) -> list[str]:
    return shlex.split(run.replace("\\\n", " "))


def _runner_plan(run: str) -> str | None:
    """The ``--plan`` a step's ``run_tests.py`` invocation passes, if any."""
    if _RUNNER not in run:
        return None
    argv = _argv(run)
    if _RUNNER not in argv:
        return None
    assert "--plan" in argv, f"run_tests.py step without --plan: {run!r}"
    value_at = argv.index("--plan") + 1
    assert value_at < len(argv), f"run_tests.py step with an empty --plan: {run!r}"
    return argv[value_at]


def _blocking_runner_argv(plan: str) -> list[str]:
    """The only ``run`` a logout step may have: the runner, nothing after it.

    Anything else (``|| true``, ``; exit 0``, ``set +e``, an ``echo`` in front)
    can turn a failing plan into a passing step.
    """
    return [
        "python",
        _RUNNER,
        "--plan",
        plan,
        "--output",
        f"conformance/results/{plan}-latest.json",
        "--verbose",
    ]


def _steps_running(
    plan: str, workflow: dict | None = None
) -> list[tuple[str, dict, dict]]:
    if workflow is None:
        workflow = _workflow("conformance.yml")
    return [
        (job_name, job, step)
        for job_name, job in workflow["jobs"].items()
        # A reusable-workflow caller job has `uses` and no steps.
        for step in job.get("steps", [])
        if _runner_plan(step.get("run", "")) == plan
    ]


def _needs(job: dict) -> list[str]:
    """A job's ``needs`` as job ids: Actions accepts a string or a list."""
    needs = job.get("needs", [])
    return [needs] if isinstance(needs, str) else list(needs)


def test_logout_configs_are_the_two_logout_rp_plans() -> None:
    assert _logout_plan_configs() == _LOGOUT_SUITE_PLANS


@pytest.mark.parametrize("plan", sorted(_LOGOUT_SUITE_PLANS))
def test_logout_plan_runs_in_a_blocking_ci_step(plan: str) -> None:
    runs = _steps_running(plan)
    assert [job_name for job_name, _, _ in runs] == ["conformance-dynamic-logout"]
    _, job, step = runs[0]

    # A failing plan exits non-zero; nothing may turn that into a pass.
    assert "continue-on-error" not in job
    assert "continue-on-error" not in step
    # The job runs for every event that triggers the workflow. A `needs` would
    # skip it whenever a needed job is skipped or fails, and a skipped job does
    # not fail the run, so the logout job depends on nothing.
    assert "if" not in job
    assert not _needs(job)
    # The step runs the runner and only the runner, under the default shell
    # (bash -e), so its exit status is the plan's.
    assert _argv(step["run"]) == _blocking_runner_argv(plan)
    assert "shell" not in step
    assert "defaults" not in job
    assert "defaults" not in _workflow("conformance.yml")
    # A step may survive an earlier plan's failure, but never runs when
    # cancelled and never skips on success.
    assert step.get("if", "${{ !cancelled() }}") == "${{ !cancelled() }}"


def test_conformance_runs_on_prs_release_v5_pushes_and_the_release_call() -> None:
    triggers = _workflow("conformance.yml")[True]  # YAML 1.1 reads `on` as True

    assert triggers["pull_request"] is None  # every PR, whatever its base
    assert triggers["push"] == {"branches": ["release/v5"]}
    assert "workflow_call" in triggers


def test_release_waits_on_the_conformance_workflow() -> None:
    jobs = _workflow("release.yml")["jobs"]

    assert jobs["conformance"]["uses"] == "./.github/workflows/conformance.yml"
    assert "conformance" in _needs(jobs["release"])
    # A job `if` (e.g. `always()`) would run the release over a failed or
    # skipped conformance workflow, and one on the call would skip it.
    assert "if" not in jobs["release"]
    assert "if" not in jobs["conformance"]


def test_runner_plan_ignores_steps_that_do_not_run_the_runner() -> None:
    # An unrelated step's shell need not be shlex-parseable.
    assert _runner_plan("echo don't # unbalanced quote") is None


def test_runner_plan_rejects_a_plan_flag_without_a_value() -> None:
    with pytest.raises(AssertionError, match="empty --plan"):
        _runner_plan(f"python {_RUNNER} --plan")


def test_steps_running_skips_reusable_workflow_caller_jobs() -> None:
    workflow = {
        "jobs": {
            "caller": {"uses": "./.github/workflows/other.yml"},
            "runner": {"steps": [{"run": " ".join(_blocking_runner_argv("p"))}]},
        }
    }

    assert [name for name, _, _ in _steps_running("p", workflow)] == ["runner"]


@pytest.mark.parametrize(
    ("needs", "expected"),
    [
        ("conformance", ["conformance"]),
        ("conformance-lite", ["conformance-lite"]),
        (["ci", "conformance"], ["ci", "conformance"]),
    ],
)
def test_needs_is_job_id_membership_not_substring(
    needs: str | list[str], expected: list[str]
) -> None:
    assert _needs({"needs": needs}) == expected
