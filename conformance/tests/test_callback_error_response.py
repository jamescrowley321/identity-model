"""The RP records an OP authorization error response under its error code.

OAuth 2.0 Form Post Response Mode carries an error response (RFC 6749
§4.1.2.1) to the callback like a success. The library's state check reports
any error response as ``ERROR_RESPONSE`` before comparing state, so the RP
must not record it as a state failure: ``oidcc-client-test-form-post-error``
(#1334) expects the OP's ``login_required``.
"""

from __future__ import annotations

import app as harness_app
from fastapi.testclient import TestClient
import httpx


ISSUER = "https://op.example.com/"


def test_an_op_error_response_is_recorded_under_its_error_code() -> None:
    # OAuth 2.0 Form Post Response Mode: the OP posts the error response
    # (RFC 6749 §4.1.2.1) to the callback. The flow is matched by its state,
    # and the RP records the OP's error code, not a state failure.
    harness_app.sessions.clear()
    session = harness_app.AuthSession(issuer=ISSUER, state="s-err", nonce="n-err")
    session.result["test_id"] = "t-form-post-error"
    harness_app.sessions["s-err"] = session
    response = TestClient(harness_app.app).post(
        "/callback",
        data={
            "state": "s-err",
            "error": "login_required",
            "error_description": "This is a login_required error response",
        },
    )
    assert response.status_code == httpx.codes.BAD_REQUEST
    assert harness_app.test_results.pop("t-form-post-error").result == {
        "test_id": "t-form-post-error",
        "status": "error",
        "error": "login_required",
        "error_description": "This is a login_required error response",
    }
