"""Fixtures shared by the unit tests."""

import pytest

from py_identity_model import clear_discovery_cache, clear_jwks_cache


@pytest.fixture(autouse=True)
def _empty_default_validation_cache():
    """Leave the process-wide sync validation cache empty after every test.

    Not in the root conftest: integration tests keep this cache warm between
    tests to stay under provider rate limits.
    """
    yield
    clear_discovery_cache()
    clear_jwks_cache()
