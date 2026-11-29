"""Thin Python executor for the shared /spec vectors (CONS-1.5).

Drives every executable vector in ``spec/vectors/validation.json`` through the
steps ``validate_token`` runs (``reject_non_access_token_type``, then, once
it has resolved the key, ``build_resolved_config`` and ``decode_with_config``) — the same language-neutral vector set the
Go (``go/internal/spectest``) and Rust (``rust/tests/it/internal/validation.rs``)
runners execute — so the "build spec vectors once" constraint holds.

Thin-executor contract: the vectors carry inputs and canonical expected
outcomes; only the mapping of canonical error codes to py-identity-model's
exception types lives here (see ``_assert_canonical_reject``).

Two deliberate deviations from the Go runner, both semantics-preserving:

* **Clock**: PyJWT validates time claims against the real clock and offers no
  injectable ``now``, so time claims (Go-style duration strings) are resolved
  relative to the real current time instead of ``options.now``. The vectors
  are written relative, precisely so this works in every language.
* **Nonce**: py-identity-model validates nonce through its documented custom
  claims-validator extension point (``TokenValidationConfig.claims_validator``
  + ``core.token_validation_logic.validate_claims``), not a dedicated option;
  the executor wires the vector's ``expected_nonce`` through that path.
* **iat presence** (JWT-013): Go/Rust hard-require ``iat`` natively. For a
  generic JWT, RFC 7519 §4.1.6 makes ``iat`` OPTIONAL, so PIM's
  ``validate_token`` does not require it by default and the executor drives
  PIM into the capability's behaviour via its ``require`` option. ID Tokens
  are different: OIDC Core §2 makes ``iat`` REQUIRED and ``validate_id_token``
  always enforces it. See the PARITY NOTE in ``_execute``.

Coverage: a case without vectors fails module collection (``_vector_params``),
and ``test_every_vector_case_is_parametrized`` checks every case id is
parametrized.
"""

from datetime import UTC, datetime, timedelta
import json
from pathlib import Path
import re

from cryptography.hazmat.primitives.asymmetric import rsa
import jwt as pyjwt
import pytest

from py_identity_model.core.models import TokenValidationConfig
from py_identity_model.core.parsers import extract_jwt_header_fields
from py_identity_model.core.token_validation_logic import (
    build_resolved_config,
    decode_with_config,
    reject_non_access_token_type,
    validate_claims,
)
from py_identity_model.exceptions import (
    AccessTokenTypeError,
    InvalidAudienceException,
    InvalidIssuerException,
    MalformedTokenException,
    NumericDateClaim,
    NumericDateClaimError,
    PyIdentityModelException,
    SignatureVerificationException,
    TokenExpiredException,
    TokenValidationException,
    WeakKeyException,
)


def _find_repo_root() -> Path:
    """Locate the repo root by its ``/spec`` marker rather than a fixed depth.

    The mutation-security gate runs this suite from a mutmut sandbox
    (``py/mutants/``), which inserts a directory level, so a hardcoded
    ``parents[4]`` would resolve to ``py/`` and miss the (un-copied) repo-root
    ``spec/``. Walking up to the marker works in both the normal tree and the
    sandbox.
    """
    marker = Path("spec") / "vectors" / "validation.json"
    for parent in Path(__file__).resolve().parents:
        if (parent / marker).is_file():
            return parent
    # Historical layout fallback: /py at parents[3], repo root at parents[4].
    return Path(__file__).resolve().parents[4]


_REPO_ROOT = _find_repo_root()
_SPEC_FILE = _REPO_ROOT / "spec" / "vectors" / "validation.json"
_FIXTURE_ROOT = _REPO_ROOT / "spec" / "test-fixtures"

_CAPABILITY = json.loads(_SPEC_FILE.read_text())
_CASES = _CAPABILITY["tests"]

_SIGNING_JWK = json.loads(
    (_FIXTURE_ROOT / "validation" / "signing-key.jwk.json").read_text()
)
_ED25519_SIGNING_JWK = json.loads(
    (_FIXTURE_ROOT / "validation" / "ed25519-signing-key.jwk.json").read_text()
)
_PUBLIC_JWKS = json.loads((_FIXTURE_ROOT / "validation" / "jwks.json").read_text())

_TIME_CLAIMS = frozenset({"exp", "nbf", "iat"})

# Go time.ParseDuration subset used by the vectors: optional sign, h/m/s parts.
_DURATION_PART = re.compile(r"(\d+(?:\.\d+)?)(h|m|s)")
_DURATION_FULL = re.compile(r"^-?(?:\d+(?:\.\d+)?(?:h|m|s))+$")
_UNIT_SECONDS = {"h": 3600.0, "m": 60.0, "s": 1.0}


def _parse_go_duration(value: str) -> timedelta:
    if not _DURATION_FULL.match(value):
        raise ValueError(f"unsupported duration string: {value!r}")
    seconds = sum(
        float(amount) * _UNIT_SECONDS[unit]
        for amount, unit in _DURATION_PART.findall(value)
    )
    if value.startswith("-"):
        seconds = -seconds
    return timedelta(seconds=seconds)


def _resolve_claims(claims: dict) -> dict:
    """Convert exp/nbf/iat duration strings into absolute NumericDates.

    Resolved relative to the real current time (see module docstring).
    """
    now = datetime.now(UTC)
    out: dict = {}
    for name, value in claims.items():
        if name in _TIME_CLAIMS:
            out[name] = int((now + _parse_go_duration(value)).timestamp())
        else:
            out[name] = value
    return out


def _mint_token(token_spec: dict) -> str:
    if token_spec.get("static"):
        return (_FIXTURE_ROOT / token_spec["static"]).read_text().strip()

    alg = token_spec.get("alg", "RS256")
    signing_key = token_spec.get("signing_key", "fixture")
    if signing_key == "fixture":
        key = pyjwt.PyJWK(_SIGNING_JWK).key
        kid = token_spec.get("header_kid") or _SIGNING_JWK.get("kid", "test-key-1")
    elif signing_key == "ed25519":
        key = pyjwt.PyJWK(_ED25519_SIGNING_JWK).key
        kid = token_spec.get("header_kid") or _ED25519_SIGNING_JWK["kid"]
    elif signing_key == "ephemeral":
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        kid = token_spec.get("header_kid") or "ephemeral-key"
    else:
        raise ValueError(f"unknown signing_key {signing_key!r}")

    # literal_claims are emitted verbatim (JWT-018: a non-numeric exp/nbf/iat).
    claims = {
        **_resolve_claims(token_spec.get("claims", {})),
        **token_spec.get("literal_claims", {}),
    }
    headers = {"kid": kid, "typ": token_spec.get("header_typ", "JWT")}
    return pyjwt.encode(claims, key, algorithm=alg, headers=headers)


def _resolve_verification_key(token: str) -> tuple[dict, str]:
    """Resolve the verification JWK by the token's header kid (JWT-001).

    Returns the raw JWK and the algorithm the library resolves for it: the
    key's ``alg``, else the header ``alg`` (``find_key_by_kid``). The raw JWK is
    used rather than a parsed ``JsonWebKey``, whose curve allowlist would refuse
    the P-192 key of JWT-014 before the strength floor sees it. The header is
    read with the library's own parser, as discovery mode does, so a malformed
    token (JWT-017) is rejected here with the library's exception.
    """
    kid, header_alg = extract_jwt_header_fields(token)
    key = next(
        (k for k in _PUBLIC_JWKS["keys"] if k.get("kid") == kid),
        _PUBLIC_JWKS["keys"][0],
    )
    alg = key.get("alg") or header_alg
    assert isinstance(alg, str), f"no alg for kid {kid!r}"
    return key, alg


def _nonce_validator(expected_nonce: str):
    def check(claims: dict) -> None:
        if claims.get("nonce") != expected_nonce:
            raise ValueError(
                f"nonce mismatch: token nonce {claims.get('nonce')!r} "
                f"does not equal expected {expected_nonce!r}"
            )

    return check


def _execute(vector: dict) -> dict:
    """Run one vector through py-identity-model's validation API."""
    options = vector.get("options", {})
    token = _mint_token(vector["token"])

    audience = options.get("expected_audience")
    issuer = options.get("expected_issuer")
    leeway = (
        _parse_go_duration(options["clock_skew"]).total_seconds()
        if "clock_skew" in options
        else None
    )
    # PARITY NOTE (JWT-013): the capability requires iat presence (profiled in
    # spec/capabilities.md). Go and Rust enforce this NATIVELY
    # (go/pkg/jwt/claims.go, rust/src/jwt/claims.rs both hard-require iat), so
    # their runners pass no option for JWT-013. For a generic JWT, RFC 7519
    # §4.1.6 makes iat OPTIONAL, so py-identity-model's validate_token does not
    # require it by default (validate_id_token does: OIDC Core §2), and the
    # executor drives PIM into the capability's behaviour via its `require`
    # option. The assertion still exercises PIM's option-plumbing +
    # exception-wrapping path. Vector required_claims extend it.
    pyjwt_options: dict = {
        "require": ["iat", *options.get("required_claims", [])],
    }
    if audience is None:
        # PyJWT hard-fails an aud-bearing token when no audience is expected;
        # the capability treats an unexpected aud as ignorable (JWT-001).
        pyjwt_options["verify_aud"] = False

    reject_non_access_token_type(token)
    # No allowed_algorithms leaves algorithms=None: the library default allowlist.
    key, alg = _resolve_verification_key(token)
    config = TokenValidationConfig(
        perform_disco=True,
        audience=audience,
        algorithms=options.get("allowed_algorithms"),
        issuer=issuer,
        options=pyjwt_options,
        leeway=leeway,
    )
    decoded = decode_with_config(token, build_resolved_config(config, key, alg))
    if "expected_nonce" in options:
        validate_claims(
            decoded,
            TokenValidationConfig(
                perform_disco=False,
                key=key,
                claims_validator=_nonce_validator(options["expected_nonce"]),
            ),
        )
    return decoded


def _assert_accept_claims(decoded: dict, expected_claims: dict) -> None:
    for name, want in expected_claims.items():
        assert name in decoded, f"accepted token is missing claim {name!r}"
        got = decoded[name]
        if name == "aud":
            audiences = got if isinstance(got, list) else [got]
            assert want in audiences, f"aud {audiences!r} does not contain {want!r}"
        else:
            assert got == want, f"claim {name!r} = {got!r}, want {want!r}"


# Canonical claim_validation codes map to py-identity-model's typed exceptions
# where one exists; everything else surfaces as the base
# TokenValidationException with the offending claim named in the message.
_CLAIM_EXCEPTION_TYPES = {
    "exp": TokenExpiredException,
    "aud": InvalidAudienceException,
    "iss": InvalidIssuerException,
}


def _assert_canonical_reject(err: PyIdentityModelException, expect: dict) -> None:
    code = expect["error"]
    message = str(err)
    if code == "signature":
        assert isinstance(err, SignatureVerificationException), (
            f"signature rejection surfaced as {type(err).__name__}: {message}"
        )
    elif code == "token_type":
        assert isinstance(err, AccessTokenTypeError), (
            f"token_type rejection surfaced as {type(err).__name__}: {message}"
        )
    elif code == "weak_key":
        assert isinstance(err, WeakKeyException), (
            f"weak_key rejection surfaced as {type(err).__name__}: {message}"
        )
    elif code == "malformed":
        assert type(err) is MalformedTokenException, (
            f"malformed rejection surfaced as {type(err).__name__}: {message}"
        )
    elif code in ("alg_none", "unsupported_alg", "key_conversion"):
        # py-identity-model surfaces these pre-claim failures as the base
        # TokenValidationException (exact type — the claim-specific and
        # signature exceptions are subclasses and must NOT match).
        assert type(err) is TokenValidationException, (
            f"{code} rejection surfaced as {type(err).__name__}: {message}"
        )
    elif code == "claim_validation" and isinstance(err, NumericDateClaimError):
        # JWT-018: a non-numeric exp/nbf/iat has its own typed error.
        assert err.claim is NumericDateClaim(expect["claim"]), (
            f"NumericDateClaimError names {err.claim.value!r}, "
            f"want {expect['claim']!r}: {message}"
        )
    elif code == "claim_validation":
        claim = expect["claim"]
        expected_type = _CLAIM_EXCEPTION_TYPES.get(claim, TokenValidationException)
        assert isinstance(err, expected_type), (
            f"claim {claim!r} rejection surfaced as {type(err).__name__}: {message}"
        )
        if expected_type is TokenValidationException:
            assert claim in message, (
                f"claim {claim!r} not named in rejection message: {message}"
            )
    else:
        pytest.fail(f"unknown canonical error code {code!r}")


def _vector_params() -> list:
    params = []
    for case in _CASES:
        vectors = case.get("vectors", [])
        assert vectors, f"{case['id']}: case has no vectors"
        for idx, vector in enumerate(vectors):
            label = vector.get("name") or str(idx)
            params.append(pytest.param(case["id"], vector, id=f"{case['id']}-{label}"))
    return params


@pytest.mark.parametrize(("case_id", "vector"), _vector_params())
def test_spec_vector(case_id: str, vector: dict) -> None:
    expect = vector["expect"]
    if expect["outcome"] == "accept":
        decoded = _execute(vector)
        _assert_accept_claims(decoded, expect.get("claims", {}))
    elif expect["outcome"] == "reject":
        with pytest.raises(PyIdentityModelException) as exc_info:
            _execute(vector)
        _assert_canonical_reject(exc_info.value, expect)
    else:
        pytest.fail(f"{case_id}: unknown expected outcome {expect['outcome']!r}")


def test_every_vector_case_is_parametrized() -> None:
    """Every case id in the spec file must be parametrized for execution."""
    parametrized = {p.values[0] for p in _vector_params()}
    missing = {c["id"] for c in _CASES} - parametrized
    assert not missing, f"vector cases not executed by the Python runner: {missing}"
