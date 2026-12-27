"""Integration tests for OAuth 2.0 Refresh Token Grant."""

import pytest

from py_identity_model import (
    IdTokenRefreshContinuityError,
    RefreshContinuityClaim,
    RefreshNonce,
    RefreshTokenRequest,
    TokenValidationConfig,
    validate_id_token,
)
from py_identity_model.sync.token_client import refresh_token

from .conftest import AuthCodeFlowConfig, perform_auth_code_flow


@pytest.mark.integration
class TestRefreshTokenIntegration:
    def test_request_with_real_token_endpoint(self, discovery_document):
        req = RefreshTokenRequest(
            address=discovery_document.token_endpoint or "",
            client_id="test_client",
            refresh_token="test_refresh_token",
            client_secret="test_secret",
        )
        assert req.address != ""

    def test_invalid_refresh_token_returns_error(self, discovery_document, test_config):
        """Sending an invalid refresh token to the real endpoint returns an error."""
        response = refresh_token(
            RefreshTokenRequest(
                address=discovery_document.token_endpoint or "",
                client_id=test_config["TEST_CLIENT_ID"],
                refresh_token="invalid_refresh_token",
                client_secret=test_config.get("TEST_CLIENT_SECRET", ""),
            )
        )
        assert response.is_successful is False
        assert response.error is not None


@pytest.mark.integration
class TestLiveRefreshToken:
    """Test refresh token grant with live auth code flow.

    Each test performs its own auth code flow to get a fresh
    refresh token, avoiding order-dependent failures from
    refresh token rotation (consuming a token invalidates it).
    """

    def _get_fresh_tokens(self, discovery_document, test_config) -> dict:
        """Perform a fresh auth code flow and return tokens."""
        result = perform_auth_code_flow(
            discovery=discovery_document,
            client_id=test_config["TEST_AUTH_CODE_CLIENT_ID"],
            redirect_uri=test_config["TEST_AUTH_CODE_REDIRECT_URI"],
            config=AuthCodeFlowConfig(
                client_secret=test_config.get("TEST_AUTH_CODE_CLIENT_SECRET"),
                scope="openid profile email offline_access",
            ),
        )
        token_response = result["token_response"]
        assert token_response.is_successful is True, (
            f"Auth code flow failed: {token_response.error}"
        )
        token = token_response.token
        assert "refresh_token" in token, (
            "No refresh_token — offline_access not granted?"
        )
        return token

    def test_refresh_token_success(
        self,
        discovery_document,
        test_config,
        provider_capabilities,
    ):
        """Get tokens via auth code, then refresh."""
        if "dev_interactions" not in provider_capabilities:
            pytest.skip("Provider does not support devInteractions")
        if "refresh_token" not in provider_capabilities:
            pytest.skip("Provider does not support refresh_token grant")

        token = self._get_fresh_tokens(discovery_document, test_config)
        response = refresh_token(
            RefreshTokenRequest(
                address=discovery_document.token_endpoint,
                client_id=test_config["TEST_AUTH_CODE_CLIENT_ID"],
                refresh_token=token["refresh_token"],
                client_secret=test_config.get("TEST_AUTH_CODE_CLIENT_SECRET"),
            )
        )
        assert response.is_successful is True, f"Refresh failed: {response.error}"
        assert response.token is not None
        assert "access_token" in response.token

    def test_refresh_token_returns_new_access_token(
        self,
        discovery_document,
        test_config,
        provider_capabilities,
    ):
        """New access_token differs from original."""
        if "dev_interactions" not in provider_capabilities:
            pytest.skip("Provider does not support devInteractions")
        if "refresh_token" not in provider_capabilities:
            pytest.skip("Provider does not support refresh_token grant")

        original_token = self._get_fresh_tokens(discovery_document, test_config)
        response = refresh_token(
            RefreshTokenRequest(
                address=discovery_document.token_endpoint,
                client_id=test_config["TEST_AUTH_CODE_CLIENT_ID"],
                refresh_token=original_token["refresh_token"],
                client_secret=test_config.get("TEST_AUTH_CODE_CLIENT_SECRET"),
            )
        )
        assert response.is_successful is True
        assert response.token is not None
        assert response.token["access_token"] != original_token["access_token"]

    def test_refresh_token_invalid_grant(
        self,
        discovery_document,
        test_config,
        provider_capabilities,
    ):
        """Invalid refresh token is refused without echoing the error body."""
        if "dev_interactions" not in provider_capabilities:
            pytest.skip("Provider does not support devInteractions")
        if "refresh_token" not in provider_capabilities:
            pytest.skip("Provider does not support refresh_token grant")

        response = refresh_token(
            RefreshTokenRequest(
                address=discovery_document.token_endpoint,
                client_id=test_config["TEST_AUTH_CODE_CLIENT_ID"],
                refresh_token="invalid-refresh-token-value",
                client_secret=test_config.get("TEST_AUTH_CODE_CLIENT_SECRET"),
            )
        )
        assert response.is_successful is False
        # The error body (error, error_description) may echo secrets, so the
        # message reports the status code only (#1182).
        assert response.error == "Token refresh failed with status code: 400"

    def test_refresh_token_scope_downscope(
        self,
        discovery_document,
        test_config,
        provider_capabilities,
    ):
        """Refresh with reduced scope."""
        if "dev_interactions" not in provider_capabilities:
            pytest.skip("Provider does not support devInteractions")
        if "refresh_token" not in provider_capabilities:
            pytest.skip("Provider does not support refresh_token grant")

        original_token = self._get_fresh_tokens(discovery_document, test_config)
        response = refresh_token(
            RefreshTokenRequest(
                address=discovery_document.token_endpoint,
                client_id=test_config["TEST_AUTH_CODE_CLIENT_ID"],
                refresh_token=original_token["refresh_token"],
                client_secret=test_config.get("TEST_AUTH_CODE_CLIENT_SECRET"),
                scope="openid",
            )
        )
        assert response.is_successful is True, (
            f"Downscoped refresh failed: {response.error}"
        )
        assert response.token is not None
        assert "access_token" in response.token


# Sent on the authorization request so the original ID Token carries a nonce;
# a refreshed ID Token may omit it but, if present, MUST repeat it (§12.2).
_REFRESH_NONCE = "live-refresh-continuity-nonce-5b21"


@pytest.fixture(scope="class")
def refreshed_id_tokens(
    provider_capabilities, discovery_document, test_config, issuer, require_https
):
    """One live auth-code flow plus one refresh, with both ID Tokens.

    Returns the validated claims of the original ID Token, the raw refreshed
    ID Token, and what is needed to validate it (OIDC Core §12.2).
    """
    if "dev_interactions" not in provider_capabilities:
        pytest.skip("Provider does not support devInteractions")
    if "refresh_token" not in provider_capabilities:
        pytest.skip("Provider does not support refresh_token grant")

    client_id = test_config["TEST_AUTH_CODE_CLIENT_ID"]
    client_secret = test_config.get("TEST_AUTH_CODE_CLIENT_SECRET")
    result = perform_auth_code_flow(
        discovery=discovery_document,
        client_id=client_id,
        redirect_uri=test_config["TEST_AUTH_CODE_REDIRECT_URI"],
        config=AuthCodeFlowConfig(
            client_secret=client_secret,
            scope="openid profile email offline_access",
            nonce=_REFRESH_NONCE,
        ),
    )
    token = result["token_response"].token or {}
    assert "id_token" in token, "Auth code flow returned no id_token"
    assert "refresh_token" in token, "No refresh_token — offline_access not granted?"

    config = TokenValidationConfig(
        perform_disco=True,
        audience=client_id,
        issuer=issuer,
        require_https=require_https,
    )
    trusted = test_config["TEST_ID_TOKEN_TRUSTED_AUDIENCES"]
    original_claims = validate_id_token(
        token["id_token"],
        config,
        issuer=test_config["TEST_ISSUER"],
        trusted_audiences=trusted,
        nonce=_REFRESH_NONCE,
    )

    response = refresh_token(
        RefreshTokenRequest(
            address=discovery_document.token_endpoint,
            client_id=client_id,
            refresh_token=token["refresh_token"],
            client_secret=client_secret,
        )
    )
    assert response.is_successful is True, f"Refresh failed: {response.error}"
    refreshed = (response.token or {}).get("id_token")
    assert refreshed, "Refresh response carried no id_token (OIDC Core §12.2)"
    return {
        "original_claims": original_claims,
        "refreshed_id_token": refreshed,
        "config": config,
        "issuer": test_config["TEST_ISSUER"],
        "trusted_audiences": trusted,
    }


@pytest.mark.integration
class TestLiveRefreshedIdTokenContinuity:
    """A live refreshed ID Token against the original's claims (OIDC Core §12.2)."""

    def _validate(self, flow: dict, original_claims: dict) -> dict:
        return validate_id_token(
            flow["refreshed_id_token"],
            flow["config"],
            issuer=flow["issuer"],
            trusted_audiences=flow["trusted_audiences"],
            nonce=RefreshNonce(_REFRESH_NONCE),
            original_claims=original_claims,
        )

    def test_refreshed_id_token_keeps_continuity(self, refreshed_id_tokens):
        """The OP's refreshed ID Token carries over iss, sub and aud."""
        original = refreshed_id_tokens["original_claims"]

        claims = self._validate(refreshed_id_tokens, original)

        assert {k: claims[k] for k in ("iss", "sub", "aud")} == {
            k: original[k] for k in ("iss", "sub", "aud")
        }
        assert claims["iat"] >= original["iat"]

    def test_refreshed_id_token_for_another_subject_is_rejected(
        self, refreshed_id_tokens
    ):
        """Against an original for a different End-User, the same token fails on sub."""
        original = {
            **refreshed_id_tokens["original_claims"],
            "sub": "a-different-end-user",
        }

        with pytest.raises(IdTokenRefreshContinuityError) as excinfo:
            self._validate(refreshed_id_tokens, original)

        assert excinfo.value.claim is RefreshContinuityClaim.SUB
