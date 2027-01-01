"""Tests for ``--harness`` config/manifest and plan resolution in run_tests.py."""

from __future__ import annotations

from pathlib import Path

import pytest
from run_tests import (
    DEFAULT_PY_PLANS,
    OP_CALLBACK_PROFILES,
    PLANS,
    RP_BASE_URL,
    Harness,
    HarnessError,
    HarnessRun,
    discover_harness_plans,
    harness_plans,
    load_manifest,
    parse_plan_list,
    resolve_harness_run,
    resolve_plans,
    resolve_rp_urls,
)


GO_RP_URL = "http://localhost:8890"
HOSTED = "https://www.certification.openid.net/"
LOCAL = "https://localhost.emobix.co.uk:8443"
PUBLIC = "https://rp.example.com"
OTHER_RP_PLANS = [
    "basic-rp",
    "form-post-basic-rp",
    "config-rp",
    "config-client-secret-post-rp",
    "config-private-key-jwt-rp",
    "config-tls-client-auth-rp",
    "config-self-signed-tls-client-auth-rp",
    "dynamic-rp",
    "rpinitiated-logout-rp",
    "backchannel-logout-rp",
    "refresh-token-rp",
    "comprehensive-rp",
    "comprehensive-form-post-rp",
    "comprehensive-mtls-rp",
]
HARNESS_PLANS = harness_plans()
PLAN_CONFIG = {
    "plan_name": "oidcc-client-basic-certification-test-plan",
    "variant": {"client_registration": "static_client"},
    "alias": "test-rp",
}
PY_PLANS = {name: PLANS[name] for name in HARNESS_PLANS}


def _plans(*names: str, rp_url: object = GO_RP_URL) -> dict[str, dict]:
    """The Python plans, plus an entry with ``rp_url`` under each of ``names``."""
    return {**PY_PLANS, **{name: {**PLAN_CONFIG, "rp_url": rp_url} for name in names}}


def test_python_harness_runs_the_plans_entry_on_the_default_rp_url():
    run = resolve_harness_run(Harness.PY, "basic-rp", plans={"basic-rp": PLAN_CONFIG})

    assert run == HarnessRun(
        config=PLAN_CONFIG,
        profile="basic-rp",
        rp_base_url=RP_BASE_URL,
        rp_log_subdir=Path("basic-rp"),
        default_output=None,
    )


@pytest.mark.parametrize("harness", [Harness.GO, Harness.RUST])
@pytest.mark.parametrize("plan", HARNESS_PLANS)
def test_go_rust_harness_runs_the_prefixed_entry_under_the_plans_own_name(
    tmp_path, harness, plan
):
    plans = _plans(f"{harness}-{plan}", rp_url=GO_RP_URL + "/")

    run = resolve_harness_run(harness, plan, plans=plans, results_dir=tmp_path)

    assert run == HarnessRun(
        config=plans[f"{harness}-{plan}"],
        profile=plan,
        rp_base_url=GO_RP_URL,
        rp_log_subdir=Path(harness, plan),
        default_output=tmp_path / f"{harness}-{plan}-latest.json",
    )


def test_go_hosted_run_writes_under_hosted(tmp_path):
    plans = _plans("go-basic-rp")

    run = resolve_harness_run(
        Harness.GO, "basic-rp", hosted=True, plans=plans, results_dir=tmp_path
    )

    assert run.default_output == tmp_path / "hosted" / "go-basic-rp-latest.json"


def test_rp_url_flag_overrides_config():
    plans = _plans("rust-config-rp")

    run = resolve_harness_run(
        Harness.RUST, "config-rp", "http://rp-rust:8891", plans=plans
    )

    assert run.rp_base_url == "http://rp-rust:8891"


@pytest.mark.parametrize("plan", ["fastapi-basic-rp", "no-such-rp"])
def test_go_harness_rejects_plan_outside_harness_plans(plan):
    plans = _plans(f"go-{plan}")

    with pytest.raises(HarnessError, match="runs only"):
        resolve_harness_run(Harness.GO, plan, plans=plans)


def test_harness_plans_are_every_plan_but_fastapi():
    others = [p for p in HARNESS_PLANS if not p.startswith("fapi2-")]

    assert others == OTHER_RP_PLANS
    assert not [p for p in HARNESS_PLANS if p.startswith(("fastapi-", "go-", "rust-"))]


def test_harness_plans_follow_the_file_order():
    names = ["b-rp", "fastapi-b-rp", "go-b-rp", "rust-a-rp", "a-rp"]

    assert harness_plans(dict.fromkeys(names, PLAN_CONFIG)) == ("b-rp", "a-rp")


def test_discovery_finds_the_harness_entries_in_file_order():
    plans = _plans("go-fapi2-rp", "go-basic-rp", "go-dynamic-rp", "rust-config-rp")

    assert discover_harness_plans(Harness.GO, plans=plans) == [
        "basic-rp",
        "dynamic-rp",
        "fapi2-rp",
    ]
    assert discover_harness_plans(Harness.RUST, plans=plans) == ["config-rp"]


@pytest.mark.parametrize("name", ["go-fastapi-basic-rp", "go-basic-rpp"])
def test_discovery_rejects_a_config_naming_no_runnable_plan(name):
    plans = _plans(name)

    with pytest.raises(HarnessError, match=f"{name} names no plan"):
        discover_harness_plans(Harness.GO, plans=plans)


@pytest.mark.parametrize(
    ("spec", "plans"),
    [
        ("", []),
        ("  ", []),
        ("fapi2-rp", ["fapi2-rp"]),
        ("fapi2-rp fapi2-mtls-rp", ["fapi2-rp", "fapi2-mtls-rp"]),
        ("fapi2-rp,fapi2-mtls-rp", ["fapi2-rp", "fapi2-mtls-rp"]),
        (" basic-rp, config-rp ,basic-rp ", ["basic-rp", "config-rp"]),
    ],
)
def test_parse_plan_list(spec, plans):
    assert parse_plan_list(spec) == plans


def test_python_default_plans_are_the_local_suite_ones():
    assert resolve_plans(Harness.PY, "") == list(DEFAULT_PY_PLANS)
    assert list(DEFAULT_PY_PLANS) == [
        "basic-rp",
        "config-rp",
        "form-post-basic-rp",
        "refresh-token-rp",
        "comprehensive-rp",
        "comprehensive-form-post-rp",
        "comprehensive-mtls-rp",
        "config-client-secret-post-rp",
        "config-private-key-jwt-rp",
        "config-tls-client-auth-rp",
        "config-self-signed-tls-client-auth-rp",
    ]


def test_python_runs_any_named_harness_plan():
    assert resolve_plans(Harness.PY, ",".join(HARNESS_PLANS)) == list(HARNESS_PLANS)


@pytest.mark.parametrize("plan", ["fastapi-basic-rp", "no-such-rp"])
def test_python_rejects_unknown_and_fastapi_plans(plan):
    with pytest.raises(HarnessError, match="unknown plan"):
        resolve_plans(Harness.PY, f"basic-rp {plan}")


@pytest.mark.parametrize("harness", [Harness.GO, Harness.RUST])
def test_go_rust_default_is_every_plan_with_a_config(harness):
    plans = _plans(
        f"{harness}-fapi2-mtls-rp",
        f"{harness}-basic-rp",
        f"{harness}-backchannel-logout-rp",
    )

    assert resolve_plans(harness, "", configs=plans) == [
        "basic-rp",
        "backchannel-logout-rp",
        "fapi2-mtls-rp",
    ]


def test_go_rust_default_without_entries_is_an_error():
    with pytest.raises(HarnessError, match="has no go-<plan> entry"):
        resolve_plans(Harness.GO, "", configs=PY_PLANS)


def test_named_plan_without_its_harness_config_is_an_error():
    plans = _plans("go-basic-rp")

    with pytest.raises(HarnessError, match="has no go-fapi2-rp entry"):
        resolve_plans(Harness.GO, "basic-rp fapi2-rp", configs=plans)


@pytest.mark.parametrize("harness", list(Harness))
@pytest.mark.parametrize("plan", sorted(OP_CALLBACK_PROFILES))
def test_hosted_op_callback_plan_needs_a_public_url_for_every_harness(harness, plan):
    name = plan if harness is Harness.PY else f"{harness}-{plan}"
    plans = _plans(name)

    with pytest.raises(HarnessError, match="needs --rp-public-url"):
        resolve_plans(harness, plan, suite_url=HOSTED, configs=plans)
    assert resolve_plans(
        harness, plan, suite_url=HOSTED, rp_public_url=PUBLIC, configs=plans
    ) == [plan]
    assert resolve_plans(harness, plan, suite_url=LOCAL, configs=plans) == [plan]


@pytest.mark.parametrize("harness", list(Harness))
@pytest.mark.parametrize(
    "plan", ["basic-rp", "fapi2-rp", "fapi2-mtls-rp", "fapi2-message-signing-rp"]
)
def test_hosted_plan_without_op_callbacks_needs_no_public_url(harness, plan):
    name = plan if harness is Harness.PY else f"{harness}-{plan}"
    plans = _plans(name)

    assert resolve_plans(harness, plan, suite_url=HOSTED, configs=plans) == [plan]


@pytest.mark.parametrize("harness", [Harness.GO, Harness.RUST])
def test_hosted_default_skips_discovered_op_callback_plans_without_public_url(
    harness, caplog
):
    plans = _plans(
        f"{harness}-basic-rp",
        f"{harness}-dynamic-rp",
        f"{harness}-fapi2-rp",
        f"{harness}-backchannel-logout-rp",
    )

    assert resolve_plans(harness, "", suite_url=HOSTED, configs=plans) == [
        "basic-rp",
        "fapi2-rp",
    ]
    assert "skipping dynamic-rp, backchannel-logout-rp" in caplog.text
    assert resolve_plans(
        harness, "", suite_url=HOSTED, rp_public_url=PUBLIC, configs=plans
    ) == ["basic-rp", "dynamic-rp", "backchannel-logout-rp", "fapi2-rp"]
    assert resolve_plans(harness, "", suite_url=LOCAL, configs=plans) == [
        "basic-rp",
        "dynamic-rp",
        "backchannel-logout-rp",
        "fapi2-rp",
    ]


def test_hosted_default_with_only_op_callback_plans_is_an_error():
    plans = _plans("go-dynamic-rp")

    with pytest.raises(HarnessError, match="needs --rp-public-url"):
        resolve_plans(Harness.GO, "", suite_url=HOSTED, configs=plans)


def test_hosted_default_still_rejects_a_malformed_public_url():
    plans = _plans("go-basic-rp", "go-dynamic-rp")

    with pytest.raises(HarnessError, match="not an absolute http"):
        resolve_plans(
            Harness.GO,
            "",
            suite_url=HOSTED,
            rp_public_url="ftp://x",
            configs=plans,
        )


def test_rp_urls_are_distinct_per_resolved_plan():
    mtls_url = "https://localhost:8891"
    plans = {
        **_plans("go-basic-rp"),
        "go-config-rp": {**PLAN_CONFIG, "rp_url": GO_RP_URL + "/"},
        "go-fapi2-mtls-rp": {**PLAN_CONFIG, "rp_url": mtls_url},
    }

    assert resolve_rp_urls(
        Harness.GO, ["fapi2-mtls-rp", "basic-rp", "config-rp"], configs=plans
    ) == [mtls_url, GO_RP_URL]


def test_rp_urls_need_no_basic_rp_entry():
    configs = _plans("rust-fapi2-rp")

    plans = resolve_plans(Harness.RUST, "", configs=configs)
    assert resolve_rp_urls(Harness.RUST, plans, configs=configs) == [GO_RP_URL]


def test_missing_go_entry_is_an_error():
    with pytest.raises(HarnessError, match="has no go-basic-rp entry"):
        resolve_harness_run(Harness.GO, "basic-rp", plans=PY_PLANS)


def test_go_entry_without_rp_url_is_an_error():
    plans = {**PY_PLANS, "go-basic-rp": PLAN_CONFIG}

    with pytest.raises(HarnessError, match="needs rp_url"):
        resolve_harness_run(Harness.GO, "basic-rp", plans=plans)


@pytest.mark.parametrize(
    "rp_url", ["localhost:8890", "ftp://x", 8890, "", "http://[::1"]
)
def test_malformed_rp_url_is_an_error(rp_url):
    plans = _plans("go-basic-rp", rp_url=rp_url)

    with pytest.raises(HarnessError, match="rp_url must be"):
        resolve_harness_run(Harness.GO, "basic-rp", plans=plans)


@pytest.mark.parametrize("plan", HARNESS_PLANS)
def test_every_harness_plan_has_a_manifest_entry(plan):
    assert load_manifest(PLANS[plan].get("expects", plan))


@pytest.mark.parametrize("plan", HARNESS_PLANS)
def test_python_configs_resolve_to_port_8888(plan):
    run = resolve_harness_run(Harness.PY, plan)

    assert run.rp_base_url == RP_BASE_URL
