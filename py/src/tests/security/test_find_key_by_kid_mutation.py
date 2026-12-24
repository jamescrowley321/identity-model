"""Fail-closed behavioural pins for ``find_key_by_kid`` (mutation gate).

``find_key_by_kid`` is the JWKS key-selection control on the token-validation
path: it chooses which public key verifies a token and which algorithm is used.
The existing algorithm-confusion tests cover the alg-consistency + alg-resolution
lines; this module pins the remaining branches — empty JWKS, kid filtering /
no-match, and the no-``kid`` signing-key selection (use filter, kty filter,
single vs. ambiguous) — with exact assertions on return values and on the raised
exception's message / ``details`` / ``token_part`` so that mutating any of them
is caught (Epic 19 mutation gate).
"""

import base64
import json
import logging
from typing import Any

import pytest

from py_identity_model.core.models import JsonWebKey
from py_identity_model.core.parsers import find_key_by_kid, get_public_key_from_jwk
from py_identity_model.exceptions import (
    AmbiguousKeyException,
    KeyNotFoundException,
    TokenValidationException,
)


pytestmark = pytest.mark.unit


def _rsa(kid=None, alg=None, use=None):
    return JsonWebKey(kty="RSA", kid=kid, alg=alg, use=use, n="n", e="e")


def _ec(kid=None, alg=None, use=None):
    return JsonWebKey(kty="EC", kid=kid, alg=alg, use=use, crv="P-256", x="x", y="y")


def _kidless_jwt(alg):
    """A compact JWT whose header carries ``alg`` and no ``kid`` (unsigned)."""

    def b64url(obj):
        raw = json.dumps(obj).encode("utf-8")
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

    return f"{b64url({'alg': alg, 'typ': 'JWT'})}.{b64url({'sub': 's'})}.c2ln"


class TestEmptyKeys:
    def test_empty_keys_raises(self):
        with pytest.raises(TokenValidationException) as exc:
            find_key_by_kid("k1", [])
        assert exc.value.message == "No keys available in JWKS response"


class TestKidNoMatch:
    def test_no_matching_kid_raises_with_details(self):
        keys = [_rsa(kid="a", alg="RS256"), _rsa(kid="b", alg="RS256")]
        with pytest.raises(TokenValidationException) as exc:
            find_key_by_kid("missing", keys, jwt_alg="RS256")
        assert exc.value.message == "No matching kid found: missing"
        assert exc.value.token_part == "header"
        assert exc.value.details["kid"] == "missing"
        assert exc.value.details["available_kids"] == ["a", "b"]

    def test_available_kids_excludes_keyless_entries(self):
        keys = [_rsa(kid=None, alg="RS256"), _rsa(kid="only", alg="RS256")]
        with pytest.raises(TokenValidationException) as exc:
            find_key_by_kid("x", keys, jwt_alg="RS256")
        assert exc.value.details["available_kids"] == ["only"]

    def test_kid_naming_enc_key_raises_key_not_found(self):
        # RFC 7517 §4.2: a use=enc key never verifies, even when named by kid.
        keys = [_rsa(kid="enc", alg="RS256", use="enc"), _rsa(kid="sig", use="sig")]
        with pytest.raises(KeyNotFoundException) as exc:
            find_key_by_kid("enc", keys, jwt_alg="RS256")
        assert exc.value.message == "No matching kid found: enc"
        assert exc.value.token_part == "header"
        assert exc.value.details == {"kid": "enc", "available_kids": ["sig"]}

    def test_kid_naming_key_without_use_is_selected(self):
        target = _rsa(kid="plain", alg="RS256")
        key_dict, _alg = find_key_by_kid("plain", [target], jwt_alg="RS256")
        assert key_dict == target.as_dict()


class TestKidSelection:
    def test_selects_the_kid_matched_key_among_many(self):
        target = _rsa(kid="b", alg="RS384")
        keys = [_rsa(kid="a", alg="RS256"), target, _rsa(kid="c", alg="RS512")]
        key_dict, alg = find_key_by_kid("b", keys, jwt_alg="RS384")
        assert key_dict == target.as_dict()
        assert key_dict["kid"] == "b"
        assert alg == "RS384"

    def test_declared_key_alg_used_when_header_alg_absent(self):
        # Distinguishes "prefer key.alg" from the RS256 default: an EC key that
        # declares ES256 with no JWT header alg must resolve to ES256, not RS256.
        keys = [_ec(kid="k1", alg="ES256")]
        _key_dict, alg = find_key_by_kid("k1", keys, jwt_alg=None)
        assert alg == "ES256"


class TestNoKidSelection:
    def test_single_key_returned_and_warns(self, caplog):
        keys = [_rsa(kid="only", alg="RS256")]
        with caplog.at_level(logging.WARNING):
            key_dict, alg = find_key_by_kid(None, keys, jwt_alg="RS256")
        assert key_dict["kid"] == "only"
        assert alg == "RS256"
        # Exact warning text (kills message-text mutants of the log line).
        assert any(
            r.getMessage()
            == "JWT has no kid header; using the single signing key from JWKS"
            for r in caplog.records
        )

    def test_filters_by_use_sig(self):
        # Two RSA keys; only the sig-use one must be selected.
        keys = [
            _rsa(kid="enc", alg="RS256", use="enc"),
            _rsa(kid="sig", alg="RS256", use="sig"),
        ]
        key_dict, _alg = find_key_by_kid(None, keys, jwt_alg="RS256")
        assert key_dict["kid"] == "sig"

    def test_no_signing_key_raises_key_not_found(self):
        # RFC 7517 §4.2: no fallback to use=enc keys when none is a signing key.
        keys = [_rsa(kid="enc-only", alg="RS256", use="enc")]
        with pytest.raises(KeyNotFoundException) as exc:
            find_key_by_kid(None, keys, jwt_alg="RS256")
        assert exc.value.message == (
            "JWT has no kid header and JWKS contains no signing key"
        )
        assert exc.value.token_part == "header"
        assert exc.value.details == {"kid": None, "available_kids": []}

    def test_multiple_keys_disambiguated_by_alg_kty(self):
        keys = [_rsa(kid="r", use="sig"), _ec(kid="e", use="sig")]
        key_dict, alg = find_key_by_kid(None, keys, jwt_alg="ES256")
        assert key_dict["kid"] == "e"
        assert alg == "ES256"

    def test_ambiguous_same_kty_raises_with_details(self):
        keys = [
            _rsa(kid="a", alg="RS256", use="sig"),
            _rsa(kid="b", alg="RS256", use="sig"),
        ]
        with pytest.raises(TokenValidationException) as exc:
            find_key_by_kid(None, keys, jwt_alg="RS256")
        assert exc.value.message == (
            "JWT has no kid header and JWKS contains multiple signing keys; "
            "cannot determine which key to use"
        )
        assert exc.value.token_part == "header"
        assert exc.value.details["available_kids"] == ["a", "b"]
        assert exc.value.details["key_count"] == len(keys)

    def test_single_key_no_alg_no_header_defaults_to_rs256(self):
        # No-kid branch: an alg-less single key with no JWT header alg resolves
        # to exactly "RS256" (the alg is handed to signature verification, so the
        # value — and its case — is a control, not cosmetic).
        keys = [_rsa(kid="only", use="sig")]
        _key_dict, alg = find_key_by_kid(None, keys, jwt_alg=None)
        assert alg == "RS256"

    def test_ambiguous_without_alg_raises(self):
        keys = [_rsa(kid="a", alg="RS256"), _rsa(kid="b", alg="RS256")]
        with pytest.raises(TokenValidationException) as exc:
            find_key_by_kid(None, keys, jwt_alg=None)
        assert "multiple signing keys" in exc.value.message
        assert exc.value.details["key_count"] == len(keys)

    def test_ambiguous_available_kids_excludes_keyless(self):
        keys = [_rsa(alg="RS256", use="sig"), _rsa(alg="RS256", use="sig")]
        with pytest.raises(TokenValidationException) as exc:
            find_key_by_kid(None, keys, jwt_alg="RS256")
        assert exc.value.details["available_kids"] == []
        assert exc.value.details["key_count"] == len(keys)


class TestHeaderAlgRejections:
    """Exact pins for the typed rejections of an unusable ``alg`` header."""

    @pytest.mark.parametrize("alg", ["none", "NONE"])
    def test_alg_none_rejected_before_no_kid_selection(self, alg):
        keys = [_rsa(kid="a", alg="RS256"), _rsa(kid="b", alg="RS256")]
        with pytest.raises(TokenValidationException) as exc:
            find_key_by_kid(None, keys, jwt_alg=alg)
        assert exc.value.message == (
            "Algorithm 'none' is not permitted for signed-token validation"
        )
        assert exc.value.token_part == "header"
        assert exc.value.details == {"alg": alg}

    @pytest.mark.parametrize(
        ("alg", "alg_type"), [(1, "int"), (["RS256"], "list")], ids=["int", "list"]
    )
    @pytest.mark.parametrize("kid", [None, "a"], ids=["no-kid", "kid"])
    def test_non_string_alg_is_typed_rejection(self, alg, alg_type, kid):
        keys = [_rsa(kid="a", alg="RS256"), _rsa(kid="b", alg="RS256")]
        with pytest.raises(TokenValidationException) as exc:
            find_key_by_kid(kid, keys, jwt_alg=alg)
        assert exc.value.message == "Invalid 'alg' header: expected a string"
        assert exc.value.token_part == "header"
        assert exc.value.details == {"alg_type": alg_type}


class TestNoKidAlgFilterGuard:
    def test_without_token_alg_a_keys_declared_alg_does_not_break_the_tie(self):
        # With no token alg there is nothing to compare a key's alg against,
        # so two signing keys stay ambiguous even when only one declares alg.
        keys = [_rsa(kid="plain"), _rsa(kid="declared", alg="RS256")]
        with pytest.raises(TokenValidationException) as exc:
            find_key_by_kid(None, keys, jwt_alg=None)
        assert exc.value.details == {
            "available_kids": ["plain", "declared"],
            "key_count": 2,
        }


class TestDeprecatedGetPublicKeyFromJwkAmbiguous:
    """The deprecated ``get_public_key_from_jwk`` raises the same typed error."""

    def test_ambiguous_kidless_raises_typed_error_with_exact_details(self):
        keys = [
            _rsa(kid="a", alg="RS256", use="sig"),
            _rsa(kid="b", alg="RS256", use="sig"),
            _rsa(alg="RS256", use="sig"),
        ]
        with (
            pytest.warns(
                DeprecationWarning, match="get_public_key_from_jwk is deprecated"
            ),
            pytest.raises(AmbiguousKeyException) as exc,
        ):
            get_public_key_from_jwk(_kidless_jwt("RS256"), keys)
        assert exc.value.message == (
            "JWT has no kid header and JWKS contains multiple signing keys; "
            "cannot determine which key to use"
        )
        assert exc.value.token_part == "header"
        assert exc.value.details == {"available_kids": ["a", "b"], "key_count": 3}


# --- Shared ``kid`` (RFC 7517 §4.5: keys of different kty may share a kid) ---


def _okp(kid, alg="EdDSA"):
    return JsonWebKey(kty="OKP", kid=kid, alg=alg, use="sig", crv="Ed25519", x="o")


def _ec_on(crv, alg=None):
    return JsonWebKey(kty="EC", kid="shared", alg=alg, use="sig", crv=crv, x="x", y="y")


def test_shared_kid_skips_key_of_other_type():
    ec = _ec_on("P-256")

    assert find_key_by_kid("shared", [_okp("shared"), ec], jwt_alg="ES256") == (
        ec.as_dict(),
        "ES256",
    )


def test_shared_kid_skips_key_declaring_other_alg():
    es256 = _ec_on("P-256", alg="ES256")

    assert find_key_by_kid(
        "shared", [_ec_on("P-384", alg="ES384"), es256], jwt_alg="ES256"
    ) == (es256.as_dict(), "ES256")


def test_shared_kid_skips_key_on_other_curve():
    p256 = _ec_on("P-256")

    assert find_key_by_kid("shared", [_ec_on("P-384"), p256], jwt_alg="ES256") == (
        p256.as_dict(),
        "ES256",
    )


def test_shared_kid_treats_empty_alg_as_absent():
    rsa = JsonWebKey(kty="RSA", kid="shared", alg="", use="sig", n="n", e="e")
    ec = _ec_on("P-256", alg="")

    assert find_key_by_kid("shared", [rsa, ec], jwt_alg="ES256") == (
        ec.as_dict(),
        "ES256",
    )


def test_shared_kid_keeps_first_key_of_fitting_type():
    first = _ec_on("P-256")
    second = JsonWebKey(kty="EC", kid="shared", use="sig", crv="P-256", x="a", y="b")

    assert find_key_by_kid("shared", [first, second], jwt_alg="ES256") == (
        first.as_dict(),
        "ES256",
    )


def test_shared_kid_without_header_alg_uses_first_key():
    first = _ec_on("P-256", alg="ES256")

    assert find_key_by_kid("shared", [first, _rsa(kid="shared")], jwt_alg=None) == (
        first.as_dict(),
        "ES256",
    )


def test_shared_kid_without_fitting_key_reports_first_key():
    with pytest.raises(TokenValidationException) as excinfo:
        find_key_by_kid("shared", [_okp("shared"), _rsa(kid="shared")], jwt_alg="ES256")

    assert excinfo.value.message == (
        "Key type 'OKP' is incompatible with algorithm 'ES256' (expected key type 'EC')"
    )


def test_shared_kid_non_string_alg_is_typed_error():
    list_alg: Any = ["ES256"]

    with pytest.raises(TokenValidationException) as excinfo:
        find_key_by_kid("shared", [_okp("shared"), _ec_on("P-256")], jwt_alg=list_alg)

    assert excinfo.value.message == "Invalid 'alg' header: expected a string"


def test_shared_kid_selects_okp_key_for_eddsa():
    okp = _okp("shared", alg=None)

    assert find_key_by_kid("shared", [_rsa(kid="shared"), okp], jwt_alg="EdDSA") == (
        okp.as_dict(),
        "EdDSA",
    )
