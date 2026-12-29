"""Tests for the runner's per-module verdict and expected-module manifest."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest
import respx
from run_tests import (
    MANIFEST_PATH,
    Expectation,
    ManifestError,
    ModuleExpectation,
    RPEvidence,
    _suite_status,
    assess_module,
    check_plan_modules,
    drive_rp_authorize,
    drive_rp_register,
    load_manifest,
)


RP = "http://localhost:8888"
SUITE = "https://localhost.emobix.co.uk:8443"
ISSUER = f"{SUITE}/test/a/py-idm/"

REJECT_ID_TOKEN = ModuleExpectation(
    expect=Expectation.REJECT, reasons=frozenset({"id_token_validation"})
)
ACCEPT = ModuleExpectation(expect=Expectation.ACCEPT)
REJECTED_ID_TOKEN = {
    "test_id": "m1",
    "status": "error",
    "error": "id_token_validation: Invalid issuer",
}
ACCEPTED = {"test_id": "m1", "status": "success"}


def _drive_negative_flow_ending_in(callback: httpx.Response) -> list[str]:
    """Drive /authorize -> OP -> /callback, with the callback answering ``callback``."""
    respx.get(f"{RP}/authorize").mock(
        return_value=httpx.Response(302, headers={"location": f"{ISSUER}authorize"})
    )
    respx.get(f"{ISSUER}authorize").mock(
        return_value=httpx.Response(
            302, headers={"location": f"{RP}/callback?code=c&state=s"}
        )
    )
    respx.get(f"{RP}/callback").mock(return_value=callback)
    return drive_rp_authorize(
        rp_base_url=RP,
        issuer=ISSUER,
        client_id="conformance-rp",
        client_secret="",
        test_id="m1",
    )


@respx.mock
def test_harness_500_on_negative_module_fails():
    crashes = _drive_negative_flow_ending_in(httpx.Response(500))

    assert crashes == ["RP returned HTTP 500 at /callback"]
    # The suite saw the RP stop and passed the module; the crash overrides it,
    # even though the harness has no recorded result to contradict the suite.
    assert assess_module(
        "PASSED", REJECT_ID_TOKEN, RPEvidence(None, tuple(crashes))
    ) == ("FAILED", "harness crashed: RP returned HTTP 500 at /callback")


@respx.mock
def test_harness_deliberate_502_is_not_a_crash():
    crashes = _drive_negative_flow_ending_in(httpx.Response(502))

    assert crashes == []


@respx.mock
def test_harness_unreachable_is_a_crash():
    respx.get(f"{RP}/authorize").mock(side_effect=httpx.ConnectError("refused"))

    crashes = drive_rp_authorize(
        rp_base_url=RP,
        issuer=ISSUER,
        client_id="conformance-rp",
        client_secret="",
        test_id="m1",
    )

    assert crashes == ["RP request failed at /authorize: refused"]


@respx.mock
def test_correct_rejection_passes():
    crashes = _drive_negative_flow_ending_in(httpx.Response(400))

    assert assess_module(
        "PASSED", REJECT_ID_TOKEN, RPEvidence(REJECTED_ID_TOKEN, tuple(crashes))
    ) == ("PASSED", "")


def test_finished_with_null_result_is_failed():
    assert _suite_status({"status": "FINISHED", "result": None}) == "FAILED"


def test_finished_with_absent_result_is_failed():
    assert _suite_status({"status": "FINISHED"}) == "FAILED"


def test_finished_with_result_keeps_it():
    assert _suite_status({"status": "FINISHED", "result": "PASSED"}) == "PASSED"


def test_unfinished_status_is_kept():
    assert _suite_status({"status": "TIMEOUT", "id": "m1"}) == "TIMEOUT"


def test_null_result_fails_the_module():
    status = _suite_status({"status": "FINISHED", "result": None})

    assert assess_module(status, ACCEPT, RPEvidence(ACCEPTED)) == ("FAILED", "")


def test_negative_without_recorded_rejection_fails():
    assert assess_module("PASSED", REJECT_ID_TOKEN, RPEvidence(None)) == (
        "FAILED",
        "harness recorded no result for this module",
    )


def test_negative_the_rp_accepted_fails():
    assert assess_module("PASSED", REJECT_ID_TOKEN, RPEvidence(ACCEPTED)) == (
        "FAILED",
        "expected the RP to reject; harness recorded no rejection",
    )


def test_negative_rejected_for_wrong_reason_fails():
    wrong_reason = {"status": "error", "error": "token_exchange: invalid_grant"}

    assert assess_module("PASSED", REJECT_ID_TOKEN, RPEvidence(wrong_reason)) == (
        "FAILED",
        "RP rejected for 'token_exchange', expected one of ['id_token_validation']",
    )


def test_positive_the_rp_rejected_fails():
    assert assess_module("PASSED", ACCEPT, RPEvidence(REJECTED_ID_TOKEN)) == (
        "FAILED",
        "expected the RP to accept; harness recorded "
        "'id_token_validation: Invalid issuer'",
    )


def test_positive_with_success_passes():
    assert assess_module("PASSED", ACCEPT, RPEvidence(ACCEPTED)) == ("PASSED", "")


def test_suite_failure_is_kept():
    assert assess_module("FAILED", ACCEPT, RPEvidence(ACCEPTED)) == ("FAILED", "")


@pytest.mark.parametrize("status", ["SKIPPED", "WARNING"])
def test_unlisted_skip_or_warning_fails(status):
    assert assess_module(status, ACCEPT, RPEvidence(ACCEPTED)) == (
        "FAILED",
        f"suite status {status} is not allowlisted for this module",
    )


def test_allowlisted_skip_passes():
    expectation = ModuleExpectation(
        expect=Expectation.REJECT,
        reasons=frozenset({"id_token_validation"}),
        allowed_statuses=(("SKIPPED", "alg=none is never accepted"),),
    )

    assert assess_module("SKIPPED", expectation, RPEvidence(REJECTED_ID_TOKEN)) == (
        "SKIPPED",
        "",
    )


def test_allowlisted_skip_does_not_cover_warning():
    expectation = ModuleExpectation(
        expect=Expectation.ACCEPT,
        allowed_statuses=(("SKIPPED", "reason"),),
    )

    assert assess_module("WARNING", expectation, RPEvidence(ACCEPTED)) == (
        "FAILED",
        "suite status WARNING is not allowlisted for this module",
    )


def test_expect_none_skips_harness_evidence():
    expectation = ModuleExpectation(expect=Expectation.NONE)

    assert assess_module("PASSED", expectation, RPEvidence(None)) == ("PASSED", "")


MANIFEST = {"m-a": ACCEPT, "m-b": REJECT_ID_TOKEN}


def test_plan_matching_manifest_has_no_problems():
    assert check_plan_modules(["m-b", "m-a"], MANIFEST) == []


def test_missing_module_is_reported():
    assert check_plan_modules(["m-a"], MANIFEST) == [
        "expected modules missing from plan: m-b"
    ]


def test_unexpected_module_is_reported():
    assert check_plan_modules(["m-a", "m-b", "m-c"], MANIFEST) == [
        "unexpected modules in plan: m-c"
    ]


def test_duplicate_module_is_reported():
    assert check_plan_modules(["m-a", "m-b", "m-a"], MANIFEST) == [
        "modules listed more than once: m-a"
    ]


def _write_manifest(tmp_path: Path, plan_entry: dict) -> Path:
    path = tmp_path / "expected_modules.json"
    path.write_text(json.dumps({"plan": plan_entry}))
    return path


def test_load_manifest_parses_entries(tmp_path):
    path = _write_manifest(
        tmp_path,
        {
            "m-a": {"expect": "accept"},
            "m-b": {
                "expect": "reject",
                "reasons": ["id_token_validation"],
                "allow": {"SKIPPED": "why"},
            },
        },
    )

    assert load_manifest("plan", path) == {
        "m-a": ACCEPT,
        "m-b": ModuleExpectation(
            expect=Expectation.REJECT,
            reasons=frozenset({"id_token_validation"}),
            allowed_statuses=(("SKIPPED", "why"),),
        ),
    }


@pytest.mark.parametrize(
    ("entry", "message"),
    [
        ({"expect": "reject"}, "plan/m: a reject module must list its reasons"),
        (
            {"expect": "accept", "reasons": ["x"]},
            "plan/m: only reject modules take reasons",
        ),
        (
            {"expect": "accept", "allow": {"FAILED": "no"}},
            "plan/m: 'FAILED' cannot be allowlisted",
        ),
        (
            {"expect": "accept", "allow": {"SKIPPED": " "}},
            "plan/m: allowlisted SKIPPED needs a reason",
        ),
        ({"expect": "maybe"}, "plan/m: invalid expect 'maybe'"),
        (None, "plan/m: entry must be an object"),
        (
            {"expect": "reject", "reasons": "id_token_validation"},
            "plan/m: reasons must be a list of strings",
        ),
        (
            {"expect": "accept", "allow": ["SKIPPED"]},
            "plan/m: allow must be an object",
        ),
        ({"expect": "accept", "extra": 1}, "plan/m: unknown keys ['extra']"),
    ],
)
def test_load_manifest_rejects_malformed_entries(tmp_path, entry, message):
    path = _write_manifest(tmp_path, {"m": entry})

    with pytest.raises(ManifestError) as excinfo:
        load_manifest("plan", path)

    assert str(excinfo.value) == message


def test_a_plan_can_name_the_plan_whose_modules_it_expects(tmp_path):
    path = tmp_path / "expected_modules.json"
    path.write_text(
        json.dumps(
            {
                "plan": {"m": {"expect": "reject", "reasons": ["alg_none"]}},
                "same": "plan",
            }
        )
    )

    assert load_manifest("same", path) == load_manifest("plan", path) != {}


@pytest.mark.parametrize("named", ["absent", "same", "other-name"])
def test_a_plan_can_only_name_a_plan_that_lists_modules(tmp_path, named):
    path = tmp_path / "expected_modules.json"
    path.write_text(json.dumps({"plan": {}, "other-name": "plan", "same": named}))

    with pytest.raises(ManifestError) as excinfo:
        load_manifest("same", path)

    assert str(excinfo.value) == (
        f"manifest for plan 'same' names {named!r}, which lists no modules itself"
    )


def test_load_manifest_without_plan_raises(tmp_path):
    path = _write_manifest(tmp_path, {})

    with pytest.raises(ManifestError) as excinfo:
        load_manifest("other", path)

    assert str(excinfo.value) == "no expected-module manifest for plan 'other'"


@pytest.mark.parametrize("plan", sorted(json.loads(MANIFEST_PATH.read_text())))
def test_committed_manifest_loads(plan):
    assert load_manifest(plan) != {}


def test_harness_records_unknown_state_against_last_flow(monkeypatch):
    import app as harness_app
    from fastapi.testclient import TestClient

    monkeypatch.setattr(
        harness_app,
        "_last_flow_context",
        {"issuer": ISSUER, "client_id": "c", "test_id": "m9"},
    )
    monkeypatch.setattr(harness_app, "test_results", {})
    client = TestClient(harness_app.app)

    callback = client.get("/callback", params={"state": "nope", "code": "x"})
    recorded = client.get("/results/m9")

    assert callback.status_code == httpx.codes.BAD_REQUEST
    assert recorded.json() == {
        "test_id": "m9",
        "status": "error",
        "error": "state_validation: unknown state 'nope'",
    }


@pytest.mark.parametrize(
    ("status_code", "detail", "kind", "reason"),
    [
        (502, "Identity provider discovery failed", None, "discovery_failed"),
        (
            502,
            "Identity provider discovery failed",
            "network_error",
            "discovery_failed",
        ),
        (
            502,
            "Identity provider discovery failed",
            "issuer_mismatch",
            "issuer_mismatch",
        ),
        (401, "ID token validation failed", "invalid_issuer", "invalid_issuer"),
        (401, "ID token validation failed", "unknown_kind", "id_token_validation"),
        (400, "something new", None, "router_rejected"),
        (500, "Internal Server Error", "invalid_issuer", "router_crashed"),
    ],
)
def test_fastapi_harness_classifies_router_rejections(
    status_code, detail, kind, reason
):
    import app_fastapi

    headers = {"X-Identity-Model-Error-Kind": kind} if kind else {}
    response = httpx.Response(status_code, json={"detail": detail}, headers=headers)

    assert app_fastapi._router_rejection(response) == f"{reason}: {detail}"


def test_earlier_rejected_flow_fails_accept_module():
    evidence = RPEvidence(ACCEPTED, earlier=(REJECTED_ID_TOKEN,))

    assert assess_module("PASSED", ACCEPT, evidence) == (
        "FAILED",
        "expected the RP to accept every flow; an earlier flow recorded "
        "'id_token_validation: Invalid issuer'",
    )


def test_earlier_unrecorded_flow_fails_accept_module():
    evidence = RPEvidence(ACCEPTED, earlier=(None,))

    assert assess_module("PASSED", ACCEPT, evidence) == (
        "FAILED",
        "expected the RP to accept every flow; an earlier flow recorded None",
    )


def test_every_flow_accepted_passes():
    evidence = RPEvidence(ACCEPTED, earlier=(ACCEPTED,))

    assert assess_module("PASSED", ACCEPT, evidence) == ("PASSED", "")


@pytest.fixture
def harness(monkeypatch):
    """The core harness with an active flow for test ``m9``."""
    import app as harness_app

    monkeypatch.setattr(
        harness_app,
        "_last_flow_context",
        {"issuer": ISSUER, "client_id": "c", "test_id": "m9"},
    )
    monkeypatch.setattr(harness_app, "test_results", {})
    return harness_app


def _recorded(harness_app) -> dict:
    from fastapi.testclient import TestClient

    return TestClient(harness_app.app).get("/results/m9").json()


def test_harness_records_jarm_rejection(harness, monkeypatch):
    from fastapi.testclient import TestClient
    from py_identity_model.exceptions import JarmValidationException

    def reject(*_args, **_kwargs):
        raise JarmValidationException("Invalid signature")

    session = harness.AuthSession(
        issuer=ISSUER,
        state="s",
        nonce="n",
        jarm=True,
        fapi_profile=SimpleNamespace(
            signing_algorithms=["ES256"], mtls=None, binding_certificate=None
        ),
    )
    monkeypatch.setattr(harness, "_last_jarm_session", session)
    monkeypatch.setattr(harness, "process_jarm_response", reject)

    TestClient(harness.app).get("/callback", params={"response": "jwt"})

    assert _recorded(harness) == {
        "test_id": "m9",
        "status": "error",
        "error": "jarm_validation: Invalid signature",
    }


def test_harness_records_callback_parse_rejection(harness, monkeypatch):
    from fastapi.testclient import TestClient
    from py_identity_model.exceptions import PyIdentityModelException

    def reject(_url):
        raise PyIdentityModelException("bad callback")

    monkeypatch.setattr(harness, "parse_authorize_callback_response", reject)

    TestClient(harness.app).get("/callback", params={"code": "x"})

    assert _recorded(harness) == {
        "test_id": "m9",
        "status": "error",
        "error": "callback_parse: bad callback",
    }


def test_harness_records_logout_token_rejection(harness, monkeypatch):
    from fastapi.testclient import TestClient
    from py_identity_model.exceptions import LogoutTokenValidationException

    def reject(*_args, **_kwargs):
        raise LogoutTokenValidationException("missing events claim")

    monkeypatch.setattr(harness, "validate_logout_token", reject)

    TestClient(harness.app).post("/backchannel-logout", data={"logout_token": "t"})

    assert _recorded(harness) == {
        "test_id": "m9",
        "status": "error",
        "error": "logout_token_validation: missing events claim",
    }


def test_harness_records_missing_logout_token_as_invalid_request(harness):
    from fastapi.testclient import TestClient

    TestClient(harness.app).post("/backchannel-logout", data={})

    assert _recorded(harness) == {
        "test_id": "m9",
        "status": "error",
        "error": "invalid_request: missing logout_token",
    }


def test_harness_records_post_logout_state_rejection(harness, monkeypatch):
    from fastapi.testclient import TestClient

    monkeypatch.setattr(harness, "_expected_logout_state", "sent")

    TestClient(harness.app).get("/post-logout-callback", params={"state": "other"})

    assert _recorded(harness) == {
        "test_id": "m9",
        "status": "error",
        "error": "logout_state_validation: "
        "State parameter does not match expected value",
    }


def test_issuer_mismatch_discovery_failure_has_its_own_class(harness):
    from py_identity_model import DiscoveryDocumentResponse, DiscoveryErrorKind

    disco = DiscoveryDocumentResponse(
        is_successful=False,
        error="issuer differs",
        error_kind=DiscoveryErrorKind.ISSUER_MISMATCH,
    )

    assert harness._discovery_failure(disco) == "issuer_mismatch: issuer differs"


def test_other_discovery_failure_is_discovery_failed(harness):
    from py_identity_model import DiscoveryDocumentResponse, DiscoveryErrorKind

    disco = DiscoveryDocumentResponse(
        is_successful=False,
        error="timeout",
        error_kind=DiscoveryErrorKind.NETWORK_ERROR,
    )

    assert harness._discovery_failure(disco) == "discovery_failed: timeout"


@pytest.mark.parametrize(
    ("mtls", "extra"), [(True, ["https://localhost.emobix.co.uk:8444"]), (False, [])]
)
def test_discovery_policy_admits_mtls_origin_only_for_mtls(harness, mtls, extra):
    assert harness._discovery_policy(mtls=mtls).additional_endpoint_base_addresses == (
        extra
    )


def test_fastapi_harness_records_unknown_state(monkeypatch):
    import app_fastapi
    from fastapi.testclient import TestClient

    monkeypatch.setattr(app_fastapi, "_last_test_id", "m7")
    monkeypatch.setattr(app_fastapi, "test_results", {})
    client = TestClient(app_fastapi.app)

    callback = client.get("/callback", params={"state": "nope", "code": "x"})

    assert callback.status_code == httpx.codes.BAD_REQUEST
    assert client.get("/results/m7").json() == {
        "test_id": "m7",
        "status": "error",
        "error": "state_validation: unknown state",
    }


def test_authorize_clears_the_previous_flow_record(harness, monkeypatch):
    """A flow that dies before recording leaves no stale success behind."""
    from fastapi.testclient import TestClient

    harness.test_results["m9"] = harness.AuthSession(issuer=ISSUER, state="", nonce="")
    harness.test_results["m9"].result = ACCEPTED
    monkeypatch.setattr(harness, "discovery_document_url", _crash)
    client = TestClient(harness.app, raise_server_exceptions=False)

    authorize = client.get(
        "/authorize", params={"issuer": ISSUER, "client_id": "c", "test_id": "m9"}
    )

    assert (authorize.status_code, client.get("/results/m9").json()) == (
        httpx.codes.INTERNAL_SERVER_ERROR,
        {"error": "not_found"},
    )


def _crash(_issuer):
    raise RuntimeError("harness bug")


@respx.mock
def test_register_500_is_a_crash():
    respx.get(f"{RP}/register").mock(return_value=httpx.Response(500))

    assert drive_rp_register(rp_base_url=RP, issuer=ISSUER) == (
        None,
        ["RP returned HTTP 500 at /register"],
    )


@respx.mock
def test_register_unreachable_is_a_crash():
    respx.get(f"{RP}/register").mock(side_effect=httpx.ConnectError("refused"))

    assert drive_rp_register(rp_base_url=RP, issuer=ISSUER) == (
        None,
        ["RP request failed at /register: refused"],
    )


@respx.mock
def test_register_success_returns_client_id():
    respx.get(f"{RP}/register").mock(
        return_value=httpx.Response(200, json={"client_id": "dyn-1"})
    )

    assert drive_rp_register(rp_base_url=RP, issuer=ISSUER) == ("dyn-1", [])


def test_plan_entry_that_is_not_an_object_is_rejected(tmp_path):
    path = tmp_path / "expected_modules.json"
    path.write_text(json.dumps({"plan": ["m"]}))

    with pytest.raises(ManifestError) as excinfo:
        load_manifest("plan", path)

    assert str(excinfo.value) == "manifest for plan 'plan' must be an object"


def test_conflict_record_fails_a_reject_module():
    conflict = {
        "test_id": "m1",
        "status": "conflict",
        "error": "state_validation: unknown state (after a recorded success)",
    }

    assert assess_module(
        "PASSED",
        ModuleExpectation(
            expect=Expectation.REJECT, reasons=frozenset({"state_validation"})
        ),
        RPEvidence(conflict),
    ) == (
        "FAILED",
        "harness recorded conflicting outcomes: "
        "'state_validation: unknown state (after a recorded success)'",
    )


def test_conflict_record_fails_an_accept_module():
    conflict = {"test_id": "m1", "status": "conflict", "error": "x"}

    assert assess_module("PASSED", ACCEPT, RPEvidence(conflict)) == (
        "FAILED",
        "harness recorded conflicting outcomes: 'x'",
    )


def test_stray_callback_after_success_records_a_conflict(harness):
    from fastapi.testclient import TestClient

    accepted = harness.AuthSession(issuer=ISSUER, state="", nonce="")
    accepted.result = dict(ACCEPTED, test_id="m9")
    harness.test_results["m9"] = accepted

    TestClient(harness.app).get("/callback", params={"state": "stray", "code": "x"})

    assert _recorded(harness) == {
        "test_id": "m9",
        "status": "conflict",
        "error": "state_validation: unknown state 'stray' (after a recorded success)",
    }


def test_stray_callback_after_rejection_keeps_the_first_rejection(harness):
    from fastapi.testclient import TestClient

    client = TestClient(harness.app)
    client.get("/callback", params={"state": "first", "code": "x"})
    client.get("/callback", params={"state": "second", "code": "x"})

    assert _recorded(harness) == {
        "test_id": "m9",
        "status": "error",
        "error": "state_validation: unknown state 'first'",
    }


def test_logout_rejection_after_login_is_recorded(harness, monkeypatch):
    from fastapi.testclient import TestClient

    accepted = harness.AuthSession(issuer=ISSUER, state="", nonce="")
    accepted.result = dict(ACCEPTED, test_id="m9")
    harness.test_results["m9"] = accepted
    monkeypatch.setattr(harness, "_expected_logout_state", "sent")

    TestClient(harness.app).get("/post-logout-callback", params={"state": "other"})

    assert _recorded(harness) == {
        "test_id": "m9",
        "status": "error",
        "error": "logout_state_validation: "
        "State parameter does not match expected value",
    }


def test_fastapi_stray_callback_after_success_records_a_conflict(monkeypatch):
    import app_fastapi
    from fastapi.testclient import TestClient

    monkeypatch.setattr(app_fastapi, "_last_test_id", "m7")
    monkeypatch.setattr(
        app_fastapi, "test_results", {"m7": dict(ACCEPTED, test_id="m7")}
    )
    client = TestClient(app_fastapi.app)

    client.get("/callback", params={"state": "stray", "code": "x"})

    assert client.get("/results/m7").json() == {
        "test_id": "m7",
        "status": "conflict",
        "error": "state_validation: unknown state (after a recorded success)",
    }


def _router_fixed_details() -> list[str]:
    """Every fixed string the router can send as an error ``detail``.

    Includes both branches of a conditional ``detail``; a formatted
    (f-string) detail is not fixed and is left out.
    """
    import ast

    router = (
        Path(__file__).parents[2]
        / "py/packages/fastapi-identity-model/fastapi_identity_model/login.py"
    )
    details: list[str] = []
    for node in ast.walk(ast.parse(router.read_text())):
        if isinstance(node, ast.keyword) and node.arg == "detail":
            values = (
                [node.value.body, node.value.orelse]
                if isinstance(node.value, ast.IfExp)
                else [node.value]
            )
            details.extend(
                value.value
                for value in values
                if isinstance(value, ast.Constant) and isinstance(value.value, str)
            )
    return details


def test_every_fixed_router_detail_has_a_reason_class():
    import app_fastapi

    assert sorted(_router_fixed_details()) == sorted(app_fastapi._ROUTER_REASONS)


def test_router_missing_endpoint_detail_has_a_reason_class():
    import app_fastapi

    response = httpx.Response(
        502, json={"detail": "Provider discovery is missing 'token_endpoint'"}
    )

    assert app_fastapi._router_rejection(response) == (
        "missing_endpoint: Provider discovery is missing 'token_endpoint'"
    )


def test_router_nonce_detail_has_the_nonce_reason_class():
    import app_fastapi

    response = httpx.Response(401, json={"detail": "Nonce mismatch"})

    assert app_fastapi._router_rejection(response) == "nonce_mismatch: Nonce mismatch"


def test_conflict_fails_a_module_that_expects_no_harness_verdict():
    conflict = {"test_id": "m1", "status": "conflict", "error": "x"}

    assert assess_module(
        "PASSED", ModuleExpectation(expect=Expectation.NONE), RPEvidence(conflict)
    ) == ("FAILED", "harness recorded conflicting outcomes: 'x'")


def test_manifest_that_is_not_json_is_a_manifest_error(tmp_path):
    path = tmp_path / "expected_modules.json"
    path.write_text("not json")

    with pytest.raises(ManifestError) as excinfo:
        load_manifest("plan", path)

    assert str(excinfo.value) == (
        f"cannot read manifest {path}: Expecting value: line 1 column 1 (char 0)"
    )


def test_manifest_that_is_not_an_object_is_a_manifest_error(tmp_path):
    path = tmp_path / "expected_modules.json"
    path.write_text("[]")

    with pytest.raises(ManifestError) as excinfo:
        load_manifest("plan", path)

    assert str(excinfo.value) == f"manifest {path} must be an object"


@pytest.mark.parametrize(
    ("plan", "module", "expected_reason"),
    [
        ("basic-rp", "oidcc-client-test-invalid-iss", "invalid_issuer"),
        ("fastapi-basic-rp", "oidcc-client-test-invalid-iss", "invalid_issuer"),
        (
            "fastapi-config-rp",
            "oidcc-client-test-discovery-issuer-mismatch",
            "issuer_mismatch",
        ),
        (
            "fapi2-rp",
            "fapi2-security-profile-final-client-test-invalid-alternate-alg",
            "invalid_algorithm",
        ),
    ],
)
def test_typed_manifest_rejects_wrong_failure(plan, module, expected_reason):
    expectation = load_manifest(plan)[module]
    for reason, status in [(expected_reason, "PASSED"), ("key_selection", "FAILED")]:
        evidence = RPEvidence({"status": "error", "error": f"{reason}: rejected"})
        assert assess_module("PASSED", expectation, evidence)[0] == status
