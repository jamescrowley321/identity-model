"""Runs ``run_tests.run_plan`` without a suite, recording what the RP is sent."""

from __future__ import annotations

from collections.abc import Callable
import json
from pathlib import Path

import pytest
import run_tests


class FakeSuite:
    """The suite API run_plan / run_test_module drive, without a suite."""

    base_url = "http://suite.test"

    def __init__(self, modules: list[str]) -> None:
        self._modules = modules

    def create_plan(self, *args: object, **kwargs: object) -> dict:
        return {"id": "plan-1", "modules": [{"testModule": m} for m in self._modules]}

    def create_test_module(self, test_name: str, plan_id: str) -> dict:
        return {"id": f"id-{test_name}", "url": "https://op.example.com/"}

    def get_test_info(self, module_id: str) -> dict:
        return {"status": "WAITING"}

    def poll_until_done(self, module_id: str) -> dict:
        return {"status": "FINISHED", "result": "PASSED"}

    def get_test_log(self, module_id: str) -> list:
        return []


RunFakePlan = Callable[[list[str], dict], list[dict]]


def fake_plan_runner(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> RunFakePlan:
    """A function that runs ``modules`` with ``extra`` config keys.

    It returns the ``drive_rp_authorize`` arguments of each flow, in order.
    """

    def _run(modules: list[str], extra: dict) -> list[dict]:
        config_path = tmp_path / "plan.json"
        config_path.write_text(
            json.dumps(
                {
                    "plan_name": "oidcc-client-test-plan",
                    "variant": {},
                    "alias": "a",
                    "modules": modules,
                    **extra,
                }
            )
        )
        flows: list[dict] = []

        def _drive(**kwargs: object) -> list[str]:
            flows.append(kwargs)
            return []

        monkeypatch.setattr(
            run_tests, "ConformanceSuiteClient", lambda *a, **k: FakeSuite(modules)
        )
        monkeypatch.setattr(run_tests, "drive_rp_authorize", _drive)
        monkeypatch.setattr(run_tests, "_clear_rp_cache", lambda url: None)
        monkeypatch.setattr(run_tests, "_fetch_rp_result", lambda url, mid: None)
        monkeypatch.setattr(run_tests.time, "sleep", lambda s: None)
        monkeypatch.setattr(
            run_tests,
            "load_manifest",
            lambda profile: {
                m: run_tests.ModuleExpectation(expect="accept") for m in modules
            },
        )
        run_tests.run_plan(str(config_path), profile="comprehensive-rp")
        return flows

    return _run
