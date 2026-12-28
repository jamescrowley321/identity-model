"""Thin Python executor for the shared ID-Token /spec vectors.

Drives every vector in ``spec/vectors/id-token.json`` — the language-neutral
source of truth for the OpenID Connect ID-Token *profile* rules (OIDC Core 1.0
§2 / §3.1.3.7 / §3.3.2.11) — through py-identity-model's pure claim validator
``core.id_token_logic.validate_id_token_claims``. The Go and Rust runners
execute the SAME vector set, so the "build the spec vectors once"
constraint holds across languages.

The vectors are fully self-contained decoded claim sets plus caller inputs and a
fixed ``now`` — no network, no signing, no fixtures — so this suite is a plain,
deterministic **unit** test.

Thin-executor contract: the vectors carry the inputs and a canonical expected
outcome; only the mapping of each canonical ``reason`` label to py-identity-
model's exception surface lives here (``_REASON_MESSAGE``). Every reject path in
the pure validator raises :class:`IdTokenValidationException`; the ``reason``
label pins *which* profile rule fired. The ``configuration`` family
(``_CONFIGURATION_EXCEPTION``) maps a caller misconfiguration to its typed
:class:`ConfigurationException` subclass instead, and the ``missing_claim``
family maps a missing ``exp``/``iat`` to :class:`IdTokenMissingClaimError`.

"""

from __future__ import annotations

import base64
import json
from pathlib import Path

import pytest

from py_identity_model.core.id_token_logic import (
    RefreshNonce,
    validate_id_token_claims,
)
from py_identity_model.core.token_validation_logic import (
    reject_logout_token_as_id_token,
    reject_non_id_token_type,
)
from py_identity_model.exceptions import (
    AzpRequiresClientIdError,
    ConfigurationException,
    IdTokenMissingClaimError,
    IdTokenNonceError,
    IdTokenRequiredClaim,
    IdTokenValidationException,
    UntrustedAudienceException,
)


def _find_repo_root() -> Path:
    """Locate the polyglot repo root by its ``/spec`` marker.

    Mirrors ``test_spec_internal.py``: walking up to the marker (rather than
    a fixed ``parents[n]``) also resolves correctly inside the mutation-testing
    sandbox, which inserts a directory level.
    """
    marker = Path("spec") / "vectors" / "id-token.json"
    for parent in Path(__file__).resolve().parents:
        if (parent / marker).is_file():
            return parent
    return Path(__file__).resolve().parents[4]


_SPEC_FILE = _find_repo_root() / "spec" / "vectors" / "id-token.json"
_CAPABILITY = json.loads(_SPEC_FILE.read_text())
_CASES = _CAPABILITY["tests"]


# Reasons with their own exception type, pinned by type rather than by message.
_REASON_EXCEPTION = {
    "untrusted_audience": UntrustedAudienceException,
    "nonce_mismatch": IdTokenNonceError,
}

# Each ``configuration``-family reason maps to its typed configuration error:
# the inputs are inconsistent, so no profile rule runs at all.
_CONFIGURATION_EXCEPTION: dict[str, type[ConfigurationException]] = {
    "azp_requires_client_id": AzpRequiresClientIdError,
    "nonce_required": ConfigurationException,
    "client_id_required": ConfigurationException,
}

# Each other canonical reject ``reason`` maps to a stable substring of the message
# raised by ``validate_id_token_claims`` for that rule. Go/Rust map the same
# labels to their own error variants; keeping the map here is the ONLY
# per-language coupling (the vectors themselves stay language-neutral).
_REASON_MESSAGE = {
    "wrong_token_type": "not an ID Token (RFC 8725 §3.12)",
    "missing_sub": "missing required 'sub'",
    "missing_aud": "missing required 'aud'",
    "azp_required_multi_aud": "multiple audiences must contain an 'azp'",
    "azp_mismatch": "'azp' claim does not match",
    "auth_time_stale": "'auth_time' is older than the permitted max_age",
    "auth_time_missing": "missing required numeric 'auth_time'",
    "at_hash_missing": "missing required 'at_hash'",
    "at_hash_mismatch": "'at_hash' claim does not match",
    "c_hash_missing": "missing required 'c_hash'",
    "c_hash_mismatch": "'c_hash' claim does not match",
    "unsupported_alg": "Unsupported ID token 'alg'",
    "alg_required": "'alg' is required to validate at_hash/c_hash",
}


def _nonce(inp: dict) -> str | RefreshNonce | None:
    """Map the vector's nonce input: ``nonce`` is the nonce sent,
    ``refresh_nonce`` the original nonce of a refreshed ID Token, neither means
    none was sent. ``RefreshNonce("")`` raises here, inside the call under
    test."""
    assert not ("nonce" in inp and "refresh_nonce" in inp), (
        "a vector sets nonce or refresh_nonce, not both"
    )
    if "refresh_nonce" in inp:
        return RefreshNonce(inp["refresh_nonce"])
    return inp.get("nonce")


def _run_vector(vector: dict) -> None:
    """Apply one vector's inputs to the pure ID-Token claim validator."""
    inp = vector["input"]
    # ``validate_id_token`` refuses another kind of JWT before the profile rules:
    # by typ, then by the verified claims.
    if "header_typ" in inp:
        header = json.dumps({"alg": inp["header_alg"], "typ": inp["header_typ"]})
        encoded = base64.urlsafe_b64encode(header.encode()).rstrip(b"=").decode()
        reject_non_id_token_type(f"{encoded}.e30.c2ln")
    reject_logout_token_as_id_token(inp["claims"])
    validate_id_token_claims(
        inp["claims"],
        inp["header_alg"],
        client_id=inp.get("client_id"),
        trusted_audiences=inp.get("trusted_audiences"),
        validate_azp=inp.get("validate_azp", False),
        nonce=_nonce(inp),
        access_token=inp.get("access_token"),
        code=inp.get("code"),
        access_token_issued_with_id_token=inp.get(
            "access_token_issued_with_id_token", True
        ),
        code_issued_with_id_token=inp.get("code_issued_with_id_token", True),
        max_age=inp.get("max_age"),
        leeway=inp.get("leeway", 0.0),
        now=inp.get("now"),
    )


# Vectors the Python validator does not meet yet, keyed by param id. Strict and
# pinned to the "did not raise" failure: once the validator rejects the vector
# the xfail turns red, and the vector must then be claimed with its reason
# mapping above.
_KNOWN_GAPS = {
    "IDT-015-only a trusted foreign audience": (
        "#1166: validate_id_token_claims accepts an aud that lacks the client_id "
        "when every aud value is a trusted audience (OIDC Core 1.0 §3.1.3.7 step 3)"
    ),
    "IDT-020-only a trusted audience, no client_id": (
        "#1070: validate_id_token_claims runs without a client_id and accepts "
        "an aud whose every value is trusted (OIDC Core 1.0 §3.1.3.7 step 3)"
    ),
    "IDT-020-single-string trusted audience, no client_id": (
        "#1070: validate_id_token_claims runs without a client_id and accepts "
        "an aud whose every value is trusted (OIDC Core 1.0 §3.1.3.7 step 3)"
    ),
}


def _vector_params() -> list:
    params = []
    for case in _CASES:
        vectors = case.get("vectors", [])
        assert vectors, f"{case['id']}: ID-Token vector case carries no vectors"
        for idx, vector in enumerate(vectors):
            label = vector.get("name") or str(idx)
            param_id = f"{case['id']}-{label}"
            gap = _KNOWN_GAPS.get(param_id)
            marks = (
                [
                    pytest.mark.xfail(
                        reason=gap, raises=pytest.fail.Exception, strict=True
                    )
                ]
                if gap
                else []
            )
            params.append(pytest.param(case["id"], vector, id=param_id, marks=marks))
    return params


_PARAMS = _vector_params()


@pytest.mark.unit
@pytest.mark.parametrize(("case_id", "vector"), _PARAMS)
def test_id_token_vector(case_id: str, vector: dict) -> None:
    expect = vector["expect"]
    outcome = expect["outcome"]
    if outcome == "accept":
        # A conforming ID Token: the profile validator must not raise.
        _run_vector(vector)
    elif outcome == "reject" and expect.get("error") == "configuration":
        reason = expect["reason"]
        want_config = _CONFIGURATION_EXCEPTION.get(reason)
        assert want_config is not None, (
            f"{case_id}: unknown configuration reason {reason!r} — extend "
            "_CONFIGURATION_EXCEPTION"
        )
        with pytest.raises(ConfigurationException) as config_info:
            _run_vector(vector)
        assert type(config_info.value) is want_config, (
            f"{case_id}: reason {reason!r} expected {want_config.__name__}, "
            f"got {type(config_info.value).__name__}: {config_info.value}"
        )
    elif outcome == "reject" and expect.get("error") == "missing_claim":
        with pytest.raises(IdTokenMissingClaimError) as missing_info:
            _run_vector(vector)
        assert missing_info.value.claim is IdTokenRequiredClaim(expect["claim"]), (
            f"{case_id}: expected missing {expect['claim']!r}, got "
            f"{missing_info.value.claim.value!r}"
        )
    elif outcome == "reject":
        assert expect.get("error") == "id_token_profile", (
            f"{case_id}: unexpected canonical error family {expect.get('error')!r}"
        )
        with pytest.raises(IdTokenValidationException) as exc_info:
            _run_vector(vector)
        reason = expect["reason"]
        want_type = _REASON_EXCEPTION.get(reason)
        if want_type is not None:
            assert type(exc_info.value) is want_type, (
                f"{case_id}: reason {reason!r} expected {want_type.__name__}, "
                f"got {type(exc_info.value).__name__}: {exc_info.value}"
            )
            return
        assert not isinstance(exc_info.value, UntrustedAudienceException), (
            f"{case_id}: reason {reason!r} but the audience rule fired: "
            f"{exc_info.value}"
        )
        want_substring = _REASON_MESSAGE.get(reason)
        assert want_substring is not None, (
            f"{case_id}: unknown canonical reason {reason!r} — extend _REASON_MESSAGE"
        )
        assert want_substring in str(exc_info.value), (
            f"{case_id}: reason {reason!r} expected message containing "
            f"{want_substring!r}, got: {exc_info.value}"
        )
    else:
        pytest.fail(f"{case_id}: unknown expected outcome {outcome!r}")


@pytest.mark.unit
def test_every_id_token_case_is_executed() -> None:
    """Every case id in the spec file must be parametrized for execution."""
    executed = {p.values[0] for p in _PARAMS}
    declared = {c["id"] for c in _CASES}
    assert executed == declared, (
        f"ID-Token vector cases not parametrized by the Python runner: "
        f"{declared - executed}"
    )
