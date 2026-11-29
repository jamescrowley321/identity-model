"""Python runner for the shared pure-logic vectors (spec/vectors/*.json).

A pure-logic vector names an ``input.operation`` and carries no ``http`` or
``http_sequence``: it runs in-process against py-identity-model, and its
``expect`` is checked. HTTP vectors in the same files (including DPoP flows that
also name an operation) run in src/tests/spec_vectors against the node-oidc
fixture. The Go and Rust runners execute the same vectors.

A vector py-identity-model does not meet yet is a strict ``xfail`` pinned to
``KnownGap``, raised exactly where the gap shows.
"""

import base64
from collections.abc import Callable
import inspect
import json
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

import pytest

from py_identity_model.core import dpop
from py_identity_model.core.authorize_response import AuthorizeCallbackResponse
from py_identity_model.core.authorize_url import build_authorization_url
from py_identity_model.core.dpop import compute_ath, create_dpop_proof
from py_identity_model.core.dpop_verify import (
    DPoPErrorKind,
    DPoPProofRequest,
    DPoPValidationError,
    DPoPVerificationOptions,
    InMemoryDPoPReplayCache,
    verify_dpop_proof,
)
from py_identity_model.core.pkce import generate_code_challenge, generate_code_verifier
from py_identity_model.core.state_validation import (
    AuthorizeCallbackValidationResult,
    validate_authorize_callback_state,
)
from py_identity_model.exceptions import DPoPKeyError, ProtocolParameterError

from ..dpop_proof_helpers import (
    assert_dpop_proof,
    dpop_fixture_key,
    fixture,
    proof_jti,
)


def _find_repo_root() -> Path:
    for parent in Path(__file__).resolve().parents:
        if (parent / "spec" / "vectors").is_dir():
            return parent
    raise RuntimeError("spec/vectors not found above this file")


_VECTORS_DIR = _find_repo_root() / "spec" / "vectors"


class KnownGap(Exception):
    """Raised at the check where a tracked py-identity-model gap shows."""


#: Vectors py-identity-model does not meet yet, by parametrize id or case id.
_KNOWN_GAPS: dict[str, str] = {}

#: Fewest verifiers a generate_code_verifier vector may ask for, so a
#: repeated verifier can be detected at all.
_MIN_SAMPLES = 2


def _generate_code_verifier(case_id: str, _inp: dict, expect: dict) -> None:
    result = expect["result"]
    samples = result["distinct_samples"]
    assert samples >= _MIN_SAMPLES, f"{case_id}: distinct_samples = {samples}"
    verifiers = [generate_code_verifier() for _ in range(samples)]
    for verifier in verifiers:
        assert result["min_length"] <= len(verifier) <= result["max_length"]
        assert set(verifier) <= set(result["alphabet"]), f"{case_id}: {verifier!r}"
    assert len(set(verifiers)) == samples, f"{case_id}: repeated verifier"


def _s256_challenge(case_id: str, inp: dict, expect: dict) -> None:
    challenge = generate_code_challenge(inp["code_verifier"], "S256")
    assert challenge == expect["result"]["code_challenge"], case_id


# --- authorization request -----------------------------------------------------

#: build_authorization_url keyword arguments a vector input may carry.
_AUTHORIZE_OPTIONAL = (
    "scope",
    "response_type",
    "state",
    "nonce",
    "code_challenge",
    "code_challenge_method",
)


def _authorization_url(case_id: str, inp: dict, expect: dict) -> None:
    kwargs = {name: inp[name] for name in _AUTHORIZE_OPTIONAL if name in inp}

    def build() -> str:
        return build_authorization_url(
            inp["authorization_endpoint"],
            inp["client_id"],
            inp["redirect_uri"],
            **kwargs,
            **inp.get("extra_params", {}),
        )

    if expect["outcome"] == "reject":
        if expect["error"] == "protocol_parameter":
            with pytest.raises(ProtocolParameterError) as exc:
                build()
            got = {"reason": exc.value.reason.value, "parameter": exc.value.parameter}
            want = {"reason": expect["reason"], "parameter": expect["parameter"]}
            assert got == want, case_id
            return
        assert expect["error"] == "invalid_argument", case_id
        named = inspect.signature(build_authorization_url).parameters
        reserved = sorted(set(inp.get("extra_params", {})) & named.keys())
        if reserved:
            # A reserved name binds to its own keyword parameter, so Python
            # cannot pass it as an extra: the call that cannot be made meets
            # the vector.
            assert all(
                named[name].kind is inspect.Parameter.POSITIONAL_OR_KEYWORD
                for name in reserved
            ), case_id
            return
        # Python raises ValueError here, not a typed error (identity-model#1123).
        with pytest.raises(
            ValueError, match=r"^(authorization_endpoint|code_challenge)"
        ) as exc:
            build()
        assert not isinstance(exc.value, ProtocolParameterError), case_id
        return
    url = urlsplit(build())
    pairs = parse_qsl(url.query, keep_blank_values=True)
    params = dict(pairs)
    assert len(params) == len(pairs), f"{case_id}: repeated parameter in {pairs}"
    endpoint = url._replace(query="", fragment="").geturl()
    assert {"endpoint": endpoint, "params": params} == expect["result"], case_id


#: validate_authorize_callback_state result -> canonical vector error.
_STATE_ERRORS = {
    AuthorizeCallbackValidationResult.MISSING_STATE: "missing_state",
    AuthorizeCallbackValidationResult.STATE_MISMATCH: "state_mismatch",
}


def _validate_state(case_id: str, inp: dict, expect: dict) -> None:
    callback = AuthorizeCallbackResponse(
        is_successful=True, raw="", values={}, code="code", state=inp["received"]
    )
    result = validate_authorize_callback_state(callback, inp["expected"])
    if expect["outcome"] == "accept":
        assert result.is_valid, f"{case_id}: {result}"
        return
    assert not result.is_valid, case_id
    assert _STATE_ERRORS[result.result] == expect["error"], case_id


# --- dpop ---------------------------------------------------------------------


def _create_proof(case_id: str, inp: dict, expect: dict) -> None:
    key = dpop_fixture_key(inp["key"])
    # Build two proofs: each must match the vector, and their jti must differ.
    proofs = [
        create_dpop_proof(
            key[0], inp["htm"], inp["htu"], access_token=inp.get("access_token")
        )
        for _ in range(2)
    ]
    for proof in proofs:
        assert_dpop_proof(case_id, proof, key, expect["result"])
    assert proof_jti(proofs[0]) != proof_jti(proofs[1]), f"{case_id}: jti reused"


def _ath(case_id: str, inp: dict, _expect: dict) -> None:
    pairs = fixture(inp["pairs"])["pairs"]
    assert pairs, f"{case_id}: no pairs in {inp['pairs']}"
    for pair in pairs:
        assert compute_ath(pair["access_token"]) == pair["ath"], case_id


def _thumbprint(case_id: str, inp: dict, expect: dict) -> None:
    thumbprint = dpop_fixture_key(inp["key"])[0].jwk_thumbprint
    assert thumbprint == expect["result"]["thumbprint"], case_id
    if "bound_token" in inp:
        assert fixture(inp["bound_token"])["payload"]["cnf"]["jkt"] == thumbprint


#: The proof field each DPoPErrorKind names (DPOP-006 ``expect.fields``).
_DPOP_ERROR_FIELDS = {
    DPoPErrorKind.HTM_MISMATCH: "htm",
    DPoPErrorKind.HTU_MISMATCH: "htu",
    DPoPErrorKind.UNSUPPORTED_ALGORITHM: "alg",
    DPoPErrorKind.INVALID_KEY: "jwk",
    DPoPErrorKind.INVALID_SIGNATURE: "signature",
    DPoPErrorKind.IAT_OUT_OF_WINDOW: "iat",
    DPoPErrorKind.INVALID_TYPE: "typ",
    DPoPErrorKind.ATH_MISMATCH: "ath",
    DPoPErrorKind.NONCE_MISMATCH: "nonce",
}


def _verify_proof(case_id: str, inp: dict, expect: dict) -> None:
    request = DPoPProofRequest(
        method=inp["htm"],
        url=inp["htu"],
        access_token=inp.get("access_token"),
        expected_nonce=inp.get("nonce"),
    )
    options = DPoPVerificationOptions(replay_cache=InMemoryDPoPReplayCache())
    if expect["outcome"] == "reject":
        with pytest.raises(DPoPValidationError) as exc:
            verify_dpop_proof(inp["proof"], request, options, now=inp["now"])
        assert exc.value.kind.oauth_error == expect["error"], case_id
        assert [_DPOP_ERROR_FIELDS[exc.value.kind]] == expect["fields"], case_id
        return
    proof = verify_dpop_proof(inp["proof"], request, options, now=inp["now"])
    got = {
        "jti": proof.jti,
        "htm": proof.htm,
        "htu": proof.htu,
        "iat": proof.iat,
        "thumbprint": proof.jkt,
    }
    assert got == expect["result"], case_id


def _generate_key(case_id: str, inp: dict, expect: dict) -> None:
    if expect["outcome"] == "reject":
        assert expect["error"] == "unsupported_algorithm", case_id
        with pytest.raises(DPoPKeyError, match="Unsupported DPoP algorithm"):
            dpop.generate_dpop_key(inp["alg"])
        return
    jwk = dpop.generate_dpop_key(inp["alg"]).public_jwk
    want = dict(expect["result"])
    min_bits = want.pop("min_modulus_bits", None)
    got = {"kty": jwk["kty"]}
    if "crv" in jwk:
        got["crv"] = jwk["crv"]
    assert ("n" in jwk) == (min_bits is not None), case_id
    if min_bits is not None:
        n = base64.urlsafe_b64decode(jwk["n"] + "=" * (-len(jwk["n"]) % 4))
        assert int.from_bytes(n, "big").bit_length() >= min_bits, case_id
    assert got == want, case_id


#: Operation name -> check(case_id, input, expect). An operation with no entry
#: fails the run.
OPERATIONS: dict[str, Callable[[str, dict, dict], None]] = {
    "generate_code_verifier": _generate_code_verifier,
    "s256_challenge": _s256_challenge,
    "authorization_url": _authorization_url,
    "validate_state": _validate_state,
    "create_proof": _create_proof,
    "ath": _ath,
    "thumbprint": _thumbprint,
    "verify_proof": _verify_proof,
    "generate_key": _generate_key,
}


#: Operations that check a reject outcome themselves; every other operation
#: must expect accept.
_REJECTING = frozenset(
    {"generate_key", "verify_proof", "authorization_url", "validate_state"}
)


def _params() -> list:
    params = []
    for path in sorted(_VECTORS_DIR.glob("*.json")):
        for case in json.loads(path.read_text())["tests"]:
            for idx, vector in enumerate(case.get("vectors", [])):
                if "operation" not in vector.get("input", {}):
                    continue
                if "http" in vector or "http_sequence" in vector:
                    continue
                key = vector.get("name") or str(idx)
                param_id = f"{case['id']}-{key}"
                reason = _KNOWN_GAPS.get(param_id) or _KNOWN_GAPS.get(case["id"])
                marks = []
                if reason:
                    marks.append(
                        pytest.mark.xfail(reason=reason, raises=KnownGap, strict=True)
                    )
                params.append(
                    pytest.param(case["id"], vector, id=param_id, marks=marks)
                )
    return params


@pytest.mark.parametrize(("case_id", "vector"), _params())
def test_logic_vector(case_id: str, vector: dict) -> None:
    operation = vector["input"]["operation"]
    check = OPERATIONS.get(operation)
    assert check, f"{case_id}: no runner for operation {operation!r}"
    outcome = vector["expect"]["outcome"]
    assert outcome in ("accept", "reject"), f"{case_id}: unknown outcome {outcome!r}"
    assert outcome == "accept" or operation in _REJECTING, (
        f"{case_id}: outcome = {outcome!r}, want accept"
    )
    check(case_id, vector["input"], vector["expect"])
