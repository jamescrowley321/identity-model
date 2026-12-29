"""Unit tests for the plain typed ``HTTPConfig`` and ``CacheConfig``.

Each is a frozen, keyword-only value with the library's defaults. It is
validated on creation, and one ``ConfigError`` names every invalid setting.
Neither has loaders or parses strings. The transport settings and the cache
settings are on different types, so neither can be passed where it is ignored.
"""

import dataclasses
import math
import os
from pathlib import Path

import pytest

import py_identity_model
from py_identity_model import (
    CacheConfig,
    ClientAuthMethod,
    ConfigError,
    ConfigIssue,
    ConfigurationException,
    HTTPConfig,
)
from py_identity_model.core import config as config_module
from py_identity_model.core.http_utils import (
    DEFAULT_HTTP_TIMEOUT,
    DEFAULT_MAX_JWKS_KEYS,
    DEFAULT_MAX_JWKS_SIZE,
    DEFAULT_RETRY_BASE_DELAY,
    DEFAULT_RETRY_MAX_ATTEMPTS,
)
from py_identity_model.core.jwks_cache import (
    DEFAULT_DISCO_CACHE_TTL_SECONDS,
    DEFAULT_JWKS_CACHE_TTL_SECONDS,
    DEFAULT_JWKS_REFRESH_BACKOFF_BASE_SECONDS,
    DEFAULT_JWKS_REFRESH_MAX_RETRIES,
    DEFAULT_KID_MISS_REFRESH_COOLDOWN_SECONDS,
    DEFAULT_MAX_CACHE_ENTRIES,
)


pytestmark = pytest.mark.unit


EXPECTED_HTTP_DEFAULTS = {
    "http_timeout": 30.0,
    "http_retry_max_attempts": 3,
    "http_retry_base_delay": 1.0,
    "ca_bundle": None,
    "jwks_max_size": 524288,
    "jwks_max_keys": 100,
}
EXPECTED_CACHE_DEFAULTS = {
    "jwks_cache_ttl": 3600.0,
    "jwks_kid_miss_cooldown": 5.0,
    "jwks_refresh_backoff_base": 1.0,
    "jwks_refresh_max_retries": 3,
    "discovery_cache_ttl": 3600.0,
    "cache_max_entries": 64,
}
CACHE_SETTINGS = frozenset(EXPECTED_CACHE_DEFAULTS)


def _config_for(setting: str) -> type[HTTPConfig] | type[CacheConfig]:
    return CacheConfig if setting in CACHE_SETTINGS else HTTPConfig


def _issues(exc: ConfigError) -> dict[str, ConfigIssue]:
    return {issue.setting: issue for issue in exc.issues}


# --------------------------------------------------------------------------- #
# Defaults                                                                     #
# --------------------------------------------------------------------------- #


def test_defaults_match_the_settings_table():
    assert dataclasses.asdict(HTTPConfig()) == EXPECTED_HTTP_DEFAULTS
    assert dataclasses.asdict(CacheConfig()) == EXPECTED_CACHE_DEFAULTS


def test_defaults_match_the_current_readers():
    # The defaults the library's readers fall back to; the configs must not drift.
    assert dataclasses.asdict(HTTPConfig()) == {
        "http_timeout": DEFAULT_HTTP_TIMEOUT,
        "http_retry_max_attempts": DEFAULT_RETRY_MAX_ATTEMPTS,
        "http_retry_base_delay": DEFAULT_RETRY_BASE_DELAY,
        "ca_bundle": None,
        "jwks_max_size": DEFAULT_MAX_JWKS_SIZE,
        "jwks_max_keys": DEFAULT_MAX_JWKS_KEYS,
    }
    assert dataclasses.asdict(CacheConfig()) == {
        "jwks_cache_ttl": DEFAULT_JWKS_CACHE_TTL_SECONDS,
        "jwks_kid_miss_cooldown": DEFAULT_KID_MISS_REFRESH_COOLDOWN_SECONDS,
        "jwks_refresh_backoff_base": DEFAULT_JWKS_REFRESH_BACKOFF_BASE_SECONDS,
        "jwks_refresh_max_retries": DEFAULT_JWKS_REFRESH_MAX_RETRIES,
        "discovery_cache_ttl": DEFAULT_DISCO_CACHE_TTL_SECONDS,
        "cache_max_entries": DEFAULT_MAX_CACHE_ENTRIES,
    }


def test_typed_values_override_defaults(tmp_path: Path):
    bundle = tmp_path / "ca.pem"
    bundle.write_text("-----BEGIN CERTIFICATE-----\n")
    http = HTTPConfig(
        http_timeout=5,
        http_retry_max_attempts=0,
        http_retry_base_delay=0.5,
        ca_bundle=str(bundle),
        jwks_max_size=1,
        jwks_max_keys=1,
    )
    cache = CacheConfig(
        jwks_cache_ttl=60,
        jwks_kid_miss_cooldown=0,
        jwks_refresh_backoff_base=0,
        jwks_refresh_max_retries=0,
        discovery_cache_ttl=86400,
        cache_max_entries=1,
    )
    assert dataclasses.asdict(http) == {
        "http_timeout": 5,
        "http_retry_max_attempts": 0,
        "http_retry_base_delay": 0.5,
        "ca_bundle": str(bundle),
        "jwks_max_size": 1,
        "jwks_max_keys": 1,
    }
    assert dataclasses.asdict(cache) == {
        "jwks_cache_ttl": 60,
        "jwks_kid_miss_cooldown": 0,
        "jwks_refresh_backoff_base": 0,
        "jwks_refresh_max_retries": 0,
        "discovery_cache_ttl": 86400,
        "cache_max_entries": 1,
    }


@pytest.mark.parametrize(
    ("config", "setting"),
    [
        (HTTPConfig, "jwks_cache_ttl"),
        (HTTPConfig, "cache_max_entries"),
        (CacheConfig, "http_timeout"),
        (CacheConfig, "ca_bundle"),
    ],
)
def test_a_setting_is_refused_by_the_config_that_does_not_read_it(config, setting):
    # 969-A: a cache setting on the HTTP config (or the reverse) is a
    # TypeError, not a value the consumer silently ignores.
    with pytest.raises(TypeError, match=setting):
        config(**{setting: 1})


def test_upper_bounds_are_inclusive():
    cfg = CacheConfig(
        jwks_cache_ttl=86400.0,
        discovery_cache_ttl=86400.0,
        jwks_kid_miss_cooldown=3600.0,
        jwks_refresh_backoff_base=120.0,
        jwks_refresh_max_retries=10,
    )
    assert dataclasses.asdict(cfg) == {
        **EXPECTED_CACHE_DEFAULTS,
        "jwks_cache_ttl": 86400.0,
        "discovery_cache_ttl": 86400.0,
        "jwks_kid_miss_cooldown": 3600.0,
        "jwks_refresh_backoff_base": 120.0,
        "jwks_refresh_max_retries": 10,
    }


# --------------------------------------------------------------------------- #
# Validation                                                                   #
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize(
    ("setting", "value", "message"),
    [
        ("http_timeout", 0, "must be greater than 0"),
        ("http_timeout", -1.0, "must be greater than 0"),
        ("http_retry_max_attempts", -1, "must be at least 0"),
        ("http_retry_base_delay", -0.1, "must be at least 0"),
        ("jwks_max_size", 0, "must be at least 1"),
        ("jwks_max_keys", 0, "must be at least 1"),
        ("jwks_cache_ttl", 59.9, "must be at least 60"),
        ("jwks_cache_ttl", 86400.1, "must be at most 86400"),
        ("jwks_kid_miss_cooldown", -0.1, "must be at least 0"),
        ("jwks_kid_miss_cooldown", 3600.1, "must be at most 3600"),
        ("jwks_refresh_backoff_base", -0.1, "must be at least 0"),
        ("jwks_refresh_backoff_base", 120.1, "must be at most 120"),
        ("jwks_refresh_max_retries", -1, "must be at least 0"),
        ("jwks_refresh_max_retries", 11, "must be at most 10"),
        ("discovery_cache_ttl", 59, "must be at least 60"),
        ("discovery_cache_ttl", 86401, "must be at most 86400"),
        ("cache_max_entries", 0, "must be at least 1"),
        ("cache_max_entries", -5, "must be at least 1"),
    ],
)
def test_out_of_range_value_is_rejected(setting, value, message):
    with pytest.raises(ConfigError) as ei:
        _config_for(setting)(**{setting: value})
    assert ei.value.issues == (ConfigIssue(setting=setting, message=message),)


@pytest.mark.parametrize(
    ("setting", "value", "message"),
    [
        # No string parsing on the type: "5" is not a number.
        ("http_timeout", "5", "must be a number"),
        ("http_retry_max_attempts", "3", "must be an integer"),
        # bool is an int subclass; it is still not a count.
        ("http_retry_max_attempts", True, "must be an integer"),
        ("http_timeout", False, "must be a number"),
        # A float is not an integer setting.
        ("jwks_max_keys", 2.0, "must be an integer"),
        ("cache_max_entries", 64.0, "must be an integer"),
        ("jwks_refresh_max_retries", 3.0, "must be an integer"),
        ("http_timeout", math.nan, "must be a finite number"),
        ("jwks_cache_ttl", math.inf, "must be a finite number"),
        ("http_retry_base_delay", None, "must be a number"),
        ("ca_bundle", 1, "must be a path to a readable file"),
    ],
)
def test_wrong_type_is_rejected(setting, value, message):
    with pytest.raises(ConfigError) as ei:
        _config_for(setting)(**{setting: value})
    assert ei.value.issues == (ConfigIssue(setting=setting, message=message),)


def test_every_invalid_setting_is_reported_in_one_error_in_field_order(
    tmp_path: Path,
):
    with pytest.raises(ConfigError) as ei:
        HTTPConfig(
            jwks_max_keys=0,
            http_timeout=0,
            http_retry_max_attempts=-1,
            ca_bundle=str(tmp_path / "missing.pem"),
        )
    assert ei.value.issues == (
        ConfigIssue(setting="http_timeout", message="must be greater than 0"),
        ConfigIssue(setting="http_retry_max_attempts", message="must be at least 0"),
        ConfigIssue(setting="ca_bundle", message="must be a path to a readable file"),
        ConfigIssue(setting="jwks_max_keys", message="must be at least 1"),
    )
    assert str(ei.value) == (
        "configuration is invalid:\n"
        "  - http_timeout: must be greater than 0\n"
        "  - http_retry_max_attempts: must be at least 0\n"
        "  - ca_bundle: must be a path to a readable file\n"
        "  - jwks_max_keys: must be at least 1"
    )
    with pytest.raises(ConfigError) as ei:
        CacheConfig(cache_max_entries=0, jwks_cache_ttl=1)
    assert ei.value.issues == (
        ConfigIssue(setting="jwks_cache_ttl", message="must be at least 60"),
        ConfigIssue(setting="cache_max_entries", message="must be at least 1"),
    )


def test_invalid_value_is_never_replaced_by_its_default():
    with pytest.raises(ConfigError) as ei:
        CacheConfig(cache_max_entries=0)
    assert set(_issues(ei.value)) == {"cache_max_entries"}


def test_error_message_does_not_echo_the_value(tmp_path: Path):
    path = str(tmp_path / "secret-name.pem")
    with pytest.raises(ConfigError) as ei:
        HTTPConfig(ca_bundle=path, http_timeout=-12345.5)
    assert path not in str(ei.value)
    assert "12345" not in str(ei.value)


def test_ca_bundle_directory_is_rejected(tmp_path: Path):
    with pytest.raises(ConfigError) as ei:
        HTTPConfig(ca_bundle=str(tmp_path))
    assert ei.value.issues == (
        ConfigIssue(setting="ca_bundle", message="must be a path to a readable file"),
    )


@pytest.mark.skipif(
    hasattr(os, "geteuid") and os.geteuid() == 0, reason="root reads any file"
)
def test_ca_bundle_unreadable_file_is_rejected(tmp_path: Path):
    bundle = tmp_path / "ca.pem"
    bundle.write_text("-----BEGIN CERTIFICATE-----\n")
    bundle.chmod(0)
    try:
        with pytest.raises(ConfigError) as ei:
            HTTPConfig(ca_bundle=str(bundle))
    finally:
        bundle.chmod(0o600)
    assert ei.value.issues == (
        ConfigIssue(setting="ca_bundle", message="must be a path to a readable file"),
    )


def test_ca_bundle_empty_string_is_rejected():
    with pytest.raises(ConfigError) as ei:
        HTTPConfig(ca_bundle="")
    assert ei.value.issues == (
        ConfigIssue(setting="ca_bundle", message="must be a path to a readable file"),
    )


# An int too large for a float: math.isfinite() overflows on it.
HUGE_INT = 10**400
# A file name longer than any filesystem's NAME_MAX: stat() fails ENAMETOOLONG.
OVERSIZED_NAME = "x" * 300


def test_int_too_large_for_a_float_is_reported_with_the_other_issues():
    with pytest.raises(ConfigError) as ei:
        HTTPConfig(http_timeout=HUGE_INT, jwks_max_keys=0)
    assert ei.value.issues == (
        ConfigIssue(setting="http_timeout", message="must be a finite number"),
        ConfigIssue(setting="jwks_max_keys", message="must be at least 1"),
    )


@pytest.mark.parametrize(
    "name", [OVERSIZED_NAME, "ca\0.pem"], ids=["name-too-long", "embedded-nul"]
)
def test_ca_bundle_path_the_os_cannot_stat_is_reported_with_the_other_issues(
    name: str,
):
    with pytest.raises(ConfigError) as ei:
        HTTPConfig(ca_bundle=name, jwks_max_keys=0)
    assert ei.value.issues == (
        ConfigIssue(setting="ca_bundle", message="must be a path to a readable file"),
        ConfigIssue(setting="jwks_max_keys", message="must be at least 1"),
    )


def test_config_error_is_a_configuration_exception():
    with pytest.raises(ConfigurationException, match="http_timeout") as excinfo:
        HTTPConfig(http_timeout=0)
    assert type(excinfo.value) is ConfigError


# --------------------------------------------------------------------------- #
# Shape                                                                        #
# --------------------------------------------------------------------------- #


def test_config_is_frozen():
    http = HTTPConfig()
    cache = CacheConfig()
    with pytest.raises(dataclasses.FrozenInstanceError):
        http.http_timeout = 1.0  # type: ignore[misc]
    with pytest.raises(dataclasses.FrozenInstanceError):
        cache.jwks_cache_ttl = 60.0  # type: ignore[misc]


@pytest.mark.parametrize("config", [HTTPConfig, CacheConfig])
def test_config_is_keyword_only(config):
    with pytest.raises(TypeError):
        config(10.0)  # type: ignore[misc]


@pytest.mark.parametrize("config", [HTTPConfig, CacheConfig])
def test_config_has_no_loaders(config):
    assert {name for name in ("from_env", "build") if hasattr(config, name)} == set()


def test_config_equality_is_by_value():
    assert HTTPConfig(http_timeout=5.0) == HTTPConfig(http_timeout=5.0)
    assert HTTPConfig(http_timeout=5.0) != HTTPConfig()
    assert CacheConfig(cache_max_entries=2) == CacheConfig(cache_max_entries=2)
    assert CacheConfig(cache_max_entries=2) != CacheConfig()


def test_the_combined_config_is_gone():
    # 969-A: one Config held both kinds of setting; it was split.
    assert not hasattr(py_identity_model, "Config")
    assert not hasattr(config_module, "Config")


def test_source_and_registry_api_is_gone():
    removed = {
        "ConfigSource",
        "EnvSource",
        "MappingSource",
        "Secret",
        "_REGISTRY",
        "_KeySpec",
    }
    assert {name for name in removed if hasattr(config_module, name)} == set()
    assert {name for name in removed if hasattr(py_identity_model, name)} == set()
    assert removed.isdisjoint(py_identity_model.__all__)


def test_client_auth_method_has_no_requires_secret():
    # Removed in 5.0 (#934); the replacement is ClientAuthMethod.uses_client_secret.
    assert not hasattr(ClientAuthMethod.CLIENT_SECRET_BASIC, "requires_secret")
