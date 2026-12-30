"""Unit tests for config.toml parsing and validation helpers."""

import asyncio
import textwrap
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast
from unittest.mock import AsyncMock, MagicMock

import pytest
from pydantic import ValidationError

import snc_cribl_mcp.config as config_module
from snc_cribl_mcp.config import CriblConfig, server_env_fragment
from snc_cribl_mcp.tools.common import resolve_tool_deps_async


def _write_config(path: Path, content: str) -> None:
    """Write config content to the given path."""
    path.write_text(textwrap.dedent(content).strip() + "\n", encoding="utf-8")


def test_expand_env_placeholders_replaces(monkeypatch: pytest.MonkeyPatch) -> None:
    """Placeholders should expand using environment variables."""
    monkeypatch.setenv("TEST_VAR", "value")
    assert config_module._expand_env_placeholders("x-${TEST_VAR}") == "x-value"


def test_expand_env_placeholders_missing(monkeypatch: pytest.MonkeyPatch) -> None:
    """Missing placeholder variables should raise an error."""
    monkeypatch.delenv("MISSING_VAR", raising=False)
    with pytest.raises(RuntimeError, match="Missing environment variable"):
        config_module._expand_env_placeholders("${MISSING_VAR}")


def test_expand_config_values_nested(monkeypatch: pytest.MonkeyPatch) -> None:
    """Nested structures should expand placeholders in all strings."""
    monkeypatch.setenv("TEST_PASS", "secret")
    value = {
        "password": "${TEST_PASS}",
        "list": ["${TEST_PASS}", 1, True],
        "nested": {"flag": False},
    }
    expanded = config_module._expand_config_values(cast("config_module.TomlValue", value))
    assert expanded == {
        "password": "secret",
        "list": ["secret", 1, True],
        "nested": {"flag": False},
    }


def test_normalize_base_url_errors() -> None:
    """Invalid URLs should raise ValueError."""
    with pytest.raises(ValueError, match="Server url is required"):
        config_module._normalize_base_url("   ")
    with pytest.raises(ValueError, match="Invalid server url"):
        config_module._normalize_base_url("cribl.example.com")


def test_normalize_base_url_appends() -> None:
    """Base URLs should normalize to /api/v1."""
    assert config_module._normalize_base_url("https://cribl.example.com") == "https://cribl.example.com/api/v1"
    assert config_module._normalize_base_url("https://cribl.example.com/api/v1/") == "https://cribl.example.com/api/v1"


def test_is_cloud_url() -> None:
    """Cribl.Cloud URLs should be detected by hostname."""
    assert config_module._is_cloud_url("https://tenant.cribl.cloud/api/v1") is True
    assert config_module._is_cloud_url("https://cribl.example.com/api/v1") is False


def test_is_server_table() -> None:
    """Server tables should be detected by scalar values."""
    assert config_module._is_server_table({"url": "https://cribl.example.com"}) is True
    assert config_module._is_server_table({"oak": {"url": "https://cribl.example.com"}}) is False


def test_collect_server_tables() -> None:
    """Nested tables should flatten into dotted server names."""
    tables = {
        "golden": {
            "oak": {
                "url": "https://cribl.example.com",
                "new": {"url": "https://cribl-new.example.com"},
            }
        },
        "alpha": {"url": "https://cribl.example.com"},
        "note": "skip",
    }
    servers = config_module._collect_server_tables(cast("config_module.TomlTable", tables))
    assert servers == {
        "golden.oak": {
            "url": "https://cribl.example.com",
            "new": {"url": "https://cribl-new.example.com"},
        },
        "golden.oak.new": {"url": "https://cribl-new.example.com"},
        "alpha": {"url": "https://cribl.example.com"},
    }


def test_get_local_username_handles_platform_lookup_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    """Local username fallback should tolerate platform-specific lookup failures."""

    def _raise_getuser() -> str:
        msg = "login database unavailable"
        raise OSError(msg)

    monkeypatch.setattr(config_module.getpass, "getuser", _raise_getuser)

    assert config_module._get_local_username() is None


def test_get_keyring_password_handles_errors_and_empty_values(monkeypatch: pytest.MonkeyPatch) -> None:
    """Keyring lookup should normalize backend errors, empty values, and stored passwords."""

    def _raise_keyring(_service_name: str, _username: str) -> str | None:
        msg = "keyring locked"
        raise RuntimeError(msg)

    monkeypatch.setattr(config_module.keyring, "get_password", _raise_keyring)
    assert config_module._get_keyring_password("service", "user") is None

    def _empty_keyring(_service_name: str, _username: str) -> str:
        return ""

    monkeypatch.setattr(config_module.keyring, "get_password", _empty_keyring)
    assert config_module._get_keyring_password("service", "user") is None

    def _stored_keyring(_service_name: str, _username: str) -> str:
        return "stored-pass"

    monkeypatch.setattr(config_module.keyring, "get_password", _stored_keyring)
    assert config_module._get_keyring_password("service", "user") == "stored-pass"


def test_on_prem_base_url_for_password_resolution_ignores_invalid_urls() -> None:
    """Invalid on-prem URLs should skip password fallback until model validation reports the URL issue."""
    assert config_module._on_prem_base_url_for_password_resolution({"url": "cribl.example.com"}) is None


def test_resolve_on_prem_credentials_reports_unavailable_local_user(monkeypatch: pytest.MonkeyPatch) -> None:
    """Missing local usernames should produce the explicit unavailable-user message."""
    monkeypatch.setattr(config_module, "_get_local_username", lambda: None)

    with pytest.raises(RuntimeError, match="<unavailable local user>"):
        config_module._resolve_on_prem_credentials("", {"url": "https://cribl.example.com"})


def test_load_config_data_missing_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Missing config.toml should raise an error."""
    monkeypatch.setattr(config_module, "CONFIG_PATH", tmp_path / "missing.toml")
    with pytest.raises(RuntimeError, match="Config file not found"):
        config_module._load_config_data()


def test_load_config_data_invalid_toml(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Invalid TOML should raise an error."""
    config_path = tmp_path / "config.toml"
    config_path.write_text("invalid = [", encoding="utf-8")
    monkeypatch.setattr(config_module, "CONFIG_PATH", config_path)
    with pytest.raises(RuntimeError, match="Invalid TOML"):
        config_module._load_config_data()


def test_load_config_data_non_table(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Non-table config roots should raise a TypeError."""
    config_path = tmp_path / "config.toml"
    config_path.write_text("key = 'value'", encoding="utf-8")
    monkeypatch.setattr(config_module, "CONFIG_PATH", config_path)

    def _bad_expand(_value: config_module.TomlValue) -> config_module.TomlValue:
        return "oops"

    monkeypatch.setattr(config_module, "_expand_config_values", _bad_expand)
    with pytest.raises(TypeError, match="top-level table"):
        config_module._load_config_data()


def test_load_configs_invalid_defaults(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Non-table defaults should raise a TypeError."""
    config_path = tmp_path / "config.toml"
    _write_config(
        config_path,
        """
        defaults = "bad"

        [alpha]
        url = "https://cribl.example.com"
        username = "user"
        password = "pass"
        """,
    )
    monkeypatch.setattr(config_module, "CONFIG_PATH", config_path)
    config_module.clear_config_cache()
    with pytest.raises(TypeError, match="defaults"):
        CriblConfig.resolve()


def test_load_configs_no_servers(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Missing server sections should raise a RuntimeError."""
    config_path = tmp_path / "config.toml"
    _write_config(
        config_path,
        """
        [defaults]
        timeout_ms = 10000
        """,
    )
    monkeypatch.setattr(config_module, "CONFIG_PATH", config_path)
    config_module.clear_config_cache()
    with pytest.raises(RuntimeError, match="No server configurations"):
        CriblConfig.resolve()


def test_load_configs_invalid_server(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Invalid server sections should raise a RuntimeError."""
    config_path = tmp_path / "config.toml"
    _write_config(
        config_path,
        """
        [alpha]
        username = "user"
        password = "pass"
        """,
    )
    monkeypatch.setattr(config_module, "CONFIG_PATH", config_path)
    config_module.clear_config_cache()
    with pytest.raises(RuntimeError, match="Invalid Cribl configuration"):
        CriblConfig.resolve()


def test_resolve_case_insensitive(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Server resolution should be case-insensitive."""
    config_path = tmp_path / "config.toml"
    _write_config(
        config_path,
        """
        [Alpha]
        url = "https://cribl.example.com"
        username = "user"
        password = "pass"
        """,
    )
    monkeypatch.setattr(config_module, "CONFIG_PATH", config_path)
    config_module.clear_config_cache()
    config = CriblConfig.resolve("alpha")
    assert config.server_name == "Alpha"


def test_resolve_named_server_skips_unrelated_credential_resolution(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Named resolution should not resolve credentials for unrelated server sections."""
    config_path = tmp_path / "config.toml"
    _write_config(
        config_path,
        """
        [unrelated]
        url = "https://unrelated.example.com"

        [target]
        url = "https://cribl.example.com"
        username = "user"
        password = "pass"
        """,
    )
    monkeypatch.setattr(config_module, "CONFIG_PATH", config_path)
    monkeypatch.setattr(config_module, "_get_local_username", lambda: "scott")

    lookups: list[tuple[str, str]] = []

    def _fake_keyring_password(service_name: str, username: str) -> str | None:
        lookups.append((service_name, username))
        return None

    monkeypatch.setattr(config_module, "_get_keyring_password", _fake_keyring_password)
    config_module.clear_config_cache()

    config = CriblConfig.resolve("target")

    assert config.server_name == "target"
    assert lookups == []


def test_resolve_default_server_skips_later_credential_resolution(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Default resolution should only materialize the first configured server."""
    config_path = tmp_path / "config.toml"
    _write_config(
        config_path,
        """
        [target]
        url = "https://cribl.example.com"
        username = "user"
        password = "pass"

        [unrelated]
        url = "https://unrelated.example.com"
        """,
    )
    monkeypatch.setattr(config_module, "CONFIG_PATH", config_path)
    monkeypatch.setattr(config_module, "_get_local_username", lambda: "scott")

    lookups: list[tuple[str, str]] = []

    def _fake_keyring_password(service_name: str, username: str) -> str | None:
        lookups.append((service_name, username))
        return None

    monkeypatch.setattr(config_module, "_get_keyring_password", _fake_keyring_password)
    config_module.clear_config_cache()

    config = CriblConfig.resolve()

    assert config.server_name == "target"
    assert lookups == []


def test_resolve_missing_server_lists_available_without_credential_resolution(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Unknown server errors should not be masked by unrelated credential lookup failures."""
    config_path = tmp_path / "config.toml"
    _write_config(
        config_path,
        """
        [unrelated]
        url = "https://unrelated.example.com"

        [target]
        url = "https://cribl.example.com"
        username = "user"
        password = "pass"
        """,
    )
    monkeypatch.setattr(config_module, "CONFIG_PATH", config_path)
    monkeypatch.setattr(config_module, "_get_local_username", lambda: "scott")

    lookups: list[tuple[str, str]] = []

    def _fake_keyring_password(service_name: str, username: str) -> str | None:
        lookups.append((service_name, username))
        return None

    monkeypatch.setattr(config_module, "_get_keyring_password", _fake_keyring_password)
    config_module.clear_config_cache()

    with pytest.raises(RuntimeError, match="Server 'missing' not configured"):
        CriblConfig.resolve("missing")

    assert lookups == []


def test_resolve_named_server_reuses_cached_built_config(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Named resolution should reuse the built config until caches are cleared."""
    config_path = tmp_path / "config.toml"
    _write_config(
        config_path,
        """
        [golden.oak]
        url = "https://cribl.example.com"
        """,
    )
    monkeypatch.setattr(config_module, "CONFIG_PATH", config_path)
    monkeypatch.setattr(config_module, "_get_local_username", lambda: "scott")

    lookups: list[tuple[str, str]] = []

    def _fake_keyring_password(service_name: str, username: str) -> str | None:
        lookups.append((service_name, username))
        return "keychain-pass"

    monkeypatch.setattr(config_module, "_get_keyring_password", _fake_keyring_password)
    config_module.clear_config_cache()

    first = CriblConfig.resolve("golden.oak")
    second = CriblConfig.resolve("GOLDEN.OAK")

    assert first is second
    assert lookups == [("snc-cribl-mcp:golden.oak", "scott")]

    config_module.clear_config_cache()
    third = CriblConfig.resolve("golden.oak")

    assert third is not first
    assert lookups == [
        ("snc-cribl-mcp:golden.oak", "scott"),
        ("snc-cribl-mcp:golden.oak", "scott"),
    ]


def test_load_configs_defaults_on_prem_username_to_local_user_and_keyring_password(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """On-prem configs without credentials should use the local user and keyring password first."""
    config_path = tmp_path / "config.toml"
    _write_config(
        config_path,
        """
        [golden.oak]
        url = "https://cribl.example.com"
        """,
    )
    monkeypatch.setattr(config_module, "CONFIG_PATH", config_path)
    monkeypatch.setattr(config_module, "_get_local_username", lambda: "scott")

    lookups: list[tuple[str, str]] = []

    def _fake_keyring_password(service_name: str, username: str) -> str | None:
        lookups.append((service_name, username))
        return "keychain-pass"

    monkeypatch.setattr(config_module, "_get_keyring_password", _fake_keyring_password)
    config_module.clear_config_cache()

    config = CriblConfig.resolve("golden.oak")

    assert config.username == "scott"
    assert config.password == "keychain-pass"
    assert lookups == [("snc-cribl-mcp:golden.oak", "scott")]


def test_load_configs_uses_default_keychain_name_for_on_prem_password(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """On-prem password lookup should honor a keychain name from defaults."""
    config_path = tmp_path / "config.toml"
    _write_config(
        config_path,
        """
        [defaults]
        keychain_name = "shared-cribl-login"

        [golden.oak]
        url = "https://cribl.example.com"
        """,
    )
    monkeypatch.setattr(config_module, "CONFIG_PATH", config_path)
    monkeypatch.setattr(config_module, "_get_local_username", lambda: "scott")

    lookups: list[tuple[str, str]] = []

    def _fake_keyring_password(service_name: str, username: str) -> str | None:
        lookups.append((service_name, username))
        return "keychain-pass"

    monkeypatch.setattr(config_module, "_get_keyring_password", _fake_keyring_password)
    config_module.clear_config_cache()

    config = CriblConfig.resolve("golden.oak")

    assert config.username == "scott"
    assert config.password == "keychain-pass"
    assert config.keychain_name == "shared-cribl-login"
    assert lookups == [("shared-cribl-login", "scott")]


def test_load_configs_server_keychain_name_overrides_default(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Server keychain names should override inherited defaults."""
    config_path = tmp_path / "config.toml"
    _write_config(
        config_path,
        """
        [defaults]
        keychain_name = "shared-cribl-login"

        [golden.oak]
        url = "https://cribl.example.com"
        keychain_name = "golden-oak-login"
        """,
    )
    monkeypatch.setattr(config_module, "CONFIG_PATH", config_path)
    monkeypatch.setattr(config_module, "_get_local_username", lambda: "scott")

    lookups: list[tuple[str, str]] = []

    def _fake_keyring_password(service_name: str, username: str) -> str | None:
        lookups.append((service_name, username))
        return "keychain-pass"

    monkeypatch.setattr(config_module, "_get_keyring_password", _fake_keyring_password)
    config_module.clear_config_cache()

    config = CriblConfig.resolve("golden.oak")

    assert config.username == "scott"
    assert config.password == "keychain-pass"
    assert config.keychain_name == "golden-oak-login"
    assert lookups == [("golden-oak-login", "scott")]


def test_load_configs_falls_back_to_env_password_when_keyring_has_no_entry(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """On-prem configs should fall back to per-server environment password names after keyring."""
    config_path = tmp_path / "config.toml"
    _write_config(
        config_path,
        """
        [golden.oak]
        url = "https://cribl.example.com"
        username = "admin"
        """,
    )
    monkeypatch.setattr(config_module, "CONFIG_PATH", config_path)

    def _missing_keyring_password(_service_name: str, _username: str) -> str | None:
        return None

    monkeypatch.setattr(config_module, "_get_keyring_password", _missing_keyring_password)
    monkeypatch.setenv("GOLDEN_OAK_PASS", "env-pass")
    config_module.clear_config_cache()

    config = CriblConfig.resolve("golden.oak")

    assert config.username == "admin"
    assert config.password == "env-pass"


def test_load_configs_missing_on_prem_password_error_names_lookup_paths(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Missing on-prem passwords should explain the keyring and env fallback paths that were tried."""
    config_path = tmp_path / "config.toml"
    _write_config(
        config_path,
        """
        [golden.oak]
        url = "https://cribl.example.com"
        username = "admin"
        """,
    )
    monkeypatch.setattr(config_module, "CONFIG_PATH", config_path)

    def _missing_keyring_password(_service_name: str, _username: str) -> str | None:
        return None

    monkeypatch.setattr(config_module, "_get_keyring_password", _missing_keyring_password)
    for env_name in (
        "SNC_CRIBL_MCP_GOLDEN_OAK_PASSWORD",
        "CRIBL_GOLDEN_OAK_PASSWORD",
        "GOLDEN_OAK_PASSWORD",
        "GOLDEN_OAK_PASS",
    ):
        monkeypatch.delenv(env_name, raising=False)
    config_module.clear_config_cache()

    with pytest.raises(RuntimeError) as exc_info:
        CriblConfig.resolve("golden.oak")

    message = str(exc_info.value)
    assert "snc-cribl-mcp:golden.oak" in message
    assert "admin" in message
    assert "GOLDEN_OAK_PASS" in message


def test_base_url_str_property() -> None:
    """base_url_str should return the normalized string URL."""
    config = CriblConfig(url="https://cribl.example.com", username="user", password="pass")
    assert config.base_url_str == "https://cribl.example.com/api/v1"


def test_validate_credentials_mismatched_username() -> None:
    """Missing password should fail validation."""
    with pytest.raises(ValidationError, match="username and password"):
        CriblConfig(url="https://cribl.example.com", username="user")


def test_validate_credentials_mismatched_client_secret() -> None:
    """Missing client secret should fail validation."""
    with pytest.raises(ValidationError, match="client_id and client_secret"):
        CriblConfig(url="https://tenant.cribl.cloud", client_id="id")


def test_validate_credentials_cloud_with_user_pass() -> None:
    """Cribl.Cloud should reject username/password auth."""
    with pytest.raises(ValidationError, match=r"Cribl\.Cloud servers do not use username/password"):
        CriblConfig(
            url="https://tenant.cribl.cloud",
            username="user",
            password="pass",
            client_id="id",
            client_secret="secret",
        )


def test_validate_credentials_on_prem_with_client_creds() -> None:
    """On-prem should reject client credentials auth."""
    with pytest.raises(ValidationError, match="On-prem servers do not use client_id"):
        CriblConfig(
            url="https://cribl.example.com",
            username="user",
            password="pass",
            client_id="id",
            client_secret="secret",
        )


@pytest.mark.parametrize("configured", [0, 60, 300])
async def test_job_poll_interval_from_defaults_and_environment(monkeypatch: pytest.MonkeyPatch, configured: int) -> None:
    """Environment overrides defaults, without resolving per-server credentials."""
    monkeypatch.delenv("SNC_CRIBL_JOB_POLL_INTERVAL_SECONDS", raising=False)
    monkeypatch.setattr(config_module, "_load_config_sections", lambda: ({"job_poll_interval_seconds": configured}, {}))
    assert config_module.job_poll_interval_seconds() == configured
    monkeypatch.setenv("SNC_CRIBL_JOB_POLL_INTERVAL_SECONDS", "90")
    assert config_module.job_poll_interval_seconds() == 90


@pytest.mark.parametrize("configured", [True, 1.5, -1, 301, "invalid"])
def test_invalid_job_poll_interval_is_rejected(monkeypatch: pytest.MonkeyPatch, configured: object) -> None:
    """Bad polling settings must fail clearly instead of creating a tight loop."""
    monkeypatch.delenv("SNC_CRIBL_JOB_POLL_INTERVAL_SECONDS", raising=False)
    monkeypatch.setattr(config_module, "_load_config_sections", lambda: ({"job_poll_interval_seconds": configured}, {}))
    with pytest.raises((ValueError, TypeError), match="job_poll_interval_seconds"):
        config_module.job_poll_interval_seconds()


def test_mapping_path_is_an_explicit_per_leader_choice(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Only approved Edge collections can be chosen, never another product or an arbitrary URL."""
    config_path = tmp_path / "config.toml"
    _write_config(
        config_path,
        """
        [defaults]
        username = "user"
        password = "pass"
        [original]
        url = "https://alpha.example.com"
        [product]
        url = "https://beta.example.com"
        fleet_mapping_path = "/admin/products/edge/mappings"
        [invalid]
        url = "https://gamma.example.com"
        fleet_mapping_path = "/admin/products/stream/mappings"
        """,
    )
    monkeypatch.setattr(config_module, "CONFIG_PATH", config_path)
    config_module.clear_config_cache()
    assert CriblConfig.resolve("original").fleet_mapping_path == "/fleet-mappings"
    assert CriblConfig.resolve("product").fleet_mapping_path == "/admin/products/edge/mappings"
    with pytest.raises(RuntimeError, match="Invalid Cribl configuration"):
        CriblConfig.resolve("invalid")


def test_pack_security_policy_config_defaults_and_overrides(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Pack security options should default safely and merge [defaults] with per-server overrides."""
    config_path = tmp_path / "config.toml"
    _write_config(
        config_path,
        """
        [defaults]
        allowed_pack_source_hosts = ["Artifacts.Internal.Local.", "10.20.0.0/16", "artifacts.internal.local"]

        [alpha]
        url = "https://alpha.example.com"
        username = "user"
        password = "pass"

        [beta]
        url = "https://beta.example.com"
        username = "user"
        password = "pass"
        allow_custom_pack_functions = true
        allowed_pack_source_hosts = ["*.corp.internal"]
        """,
    )
    monkeypatch.setattr(config_module, "CONFIG_PATH", config_path)
    config_module.clear_config_cache()

    alpha = CriblConfig.resolve("alpha")
    beta = CriblConfig.resolve("beta")

    assert alpha.allow_custom_pack_functions is False
    assert alpha.allowed_pack_source_hosts == ("artifacts.internal.local", "10.20.0.0/16")
    assert beta.allow_custom_pack_functions is True
    assert beta.allowed_pack_source_hosts == ("*.corp.internal",)


@pytest.mark.parametrize(
    "bad_hosts",
    [
        "artifacts.internal.local",
        [123],
        [""],
        ["https://artifacts.internal.local"],
        ["bad host"],
        ["user@artifacts.internal.local"],
    ],
)
def test_invalid_allowed_pack_source_hosts_is_rejected(bad_hosts: object) -> None:
    """Malformed allowed_pack_source_hosts values should fail model validation."""
    with pytest.raises(ValidationError):
        CriblConfig(
            url="https://cribl.example.com",
            username="user",
            password="pass",
            allowed_pack_source_hosts=cast("Any", bad_hosts),
        )


def test_pack_upload_config_defaults_and_overrides(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Pack upload directory and byte limit should canonicalize paths and merge [defaults] with per-server overrides."""
    default_dir = tmp_path / "default-packs"
    override_dir = tmp_path / "override-packs"
    default_dir.mkdir()
    override_dir.mkdir()

    config_path = tmp_path / "config.toml"
    _write_config(
        config_path,
        f"""
        [defaults]
        pack_upload_dir = "{default_dir / "sub" / ".."}"
        max_pack_upload_bytes = 2048

        [alpha]
        url = "https://alpha.example.com"
        username = "user"
        password = "pass"

        [beta]
        url = "https://beta.example.com"
        username = "user"
        password = "pass"
        pack_upload_dir = "{override_dir}"
        max_pack_upload_bytes = 4096
        """,
    )
    monkeypatch.setattr(config_module, "CONFIG_PATH", config_path)
    config_module.clear_config_cache()

    alpha = CriblConfig.resolve("alpha")
    beta = CriblConfig.resolve("beta")
    bare = CriblConfig(url="https://bare.example.com", username="user", password="pass")

    assert bare.pack_upload_dir is None
    assert bare.max_pack_upload_bytes == config_module.DEFAULT_MAX_PACK_UPLOAD_BYTES
    assert alpha.pack_upload_dir == default_dir.resolve()
    assert alpha.max_pack_upload_bytes == 2048
    assert beta.pack_upload_dir == override_dir.resolve()
    assert beta.max_pack_upload_bytes == 4096


@pytest.mark.parametrize("bad_dir", ["", "   ", 123, ["packs"]])
def test_invalid_pack_upload_dir_is_rejected(bad_dir: object) -> None:
    """Blank or non-path pack_upload_dir values should fail model validation."""
    with pytest.raises(ValidationError):
        CriblConfig(
            url="https://cribl.example.com",
            username="user",
            password="pass",
            pack_upload_dir=cast("Any", bad_dir),
        )


@pytest.mark.parametrize("bad_limit", [0, -1, True, False, "invalid"])
def test_invalid_max_pack_upload_bytes_is_rejected(bad_limit: object) -> None:
    """Non-positive or boolean max_pack_upload_bytes values should fail model validation."""
    with pytest.raises(ValidationError):
        CriblConfig(
            url="https://cribl.example.com",
            username="user",
            password="pass",
            max_pack_upload_bytes=cast("Any", bad_limit),
        )


def test_cribl_config_accepts_url_alias_and_base_url_name() -> None:
    """CriblConfig should validate both url and base_url inputs with identical normalization."""
    from_alias = CriblConfig.model_validate(
        {
            "url": "https://cribl.example.com/",
            "username": "user",
            "password": "pass",
            "ignored_extra": "value",
        }
    )
    from_name = CriblConfig.model_validate(
        {
            "base_url": "https://cribl.example.com",
            "username": "user",
            "password": "pass",
            "ignored_extra": "value",
        }
    )

    assert from_alias.base_url == "https://cribl.example.com/api/v1"
    assert from_name.base_url == "https://cribl.example.com/api/v1"
    assert from_alias == from_name


@pytest.mark.parametrize(
    ("raw_value", "expected"),
    [
        ("prod", "PROD"),
        ("golden.oak-01", "GOLDEN_OAK_01"),
        ("  --my.server/name--  ", "MY_SERVER_NAME"),
        ("svc__user@example.com", "SVC_USER_EXAMPLE_COM"),
        ("---", ""),
        ("", ""),
    ],
)
def test_server_env_fragment_normalizes_values(raw_value: str, expected: str) -> None:
    """server_env_fragment should normalize names into uppercase env-safe fragments."""
    assert server_env_fragment(raw_value) == expected


async def test_resolve_async_runs_on_worker_thread_without_blocking_event_loop(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """CriblConfig.resolve_async should offload blocking keyring I/O off the event loop."""
    config_path = tmp_path / "config.toml"
    _write_config(
        config_path,
        """
        [golden.oak]
        url = "https://cribl.example.com"
        """,
    )
    monkeypatch.setattr(config_module, "CONFIG_PATH", config_path)
    monkeypatch.setattr(config_module, "_get_local_username", lambda: "alice")
    config_module.clear_config_cache()

    loop = asyncio.get_running_loop()
    loop_thread_id = threading.get_ident()
    keyring_thread_ids: list[int] = []
    entered_keyring = asyncio.Event()
    release_keyring = threading.Event()

    def _slow_keyring(service_name: str, username: str) -> str:
        assert service_name == "snc-cribl-mcp:golden.oak"
        assert username == "alice"
        keyring_thread_ids.append(threading.get_ident())
        loop.call_soon_threadsafe(entered_keyring.set)
        assert release_keyring.wait(timeout=2.0)
        return "keyring-secret"

    monkeypatch.setattr(config_module.keyring, "get_password", _slow_keyring)

    resolve_task = asyncio.create_task(CriblConfig.resolve_async("golden.oak"))
    await asyncio.wait_for(entered_keyring.wait(), timeout=2.0)

    ticks = 0
    for _ in range(5):
        await asyncio.sleep(0.005)
        ticks += 1

    assert not resolve_task.done()
    release_keyring.set()
    resolved = await resolve_task

    assert resolved.server_name == "golden.oak"
    assert resolved.username == "alice"
    assert resolved.password == "keyring-secret"
    assert keyring_thread_ids
    assert keyring_thread_ids[0] != loop_thread_id
    assert ticks == 5


async def test_resolve_async_propagates_resolution_errors(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Errors raised by CriblConfig.resolve should propagate unchanged through resolve_async."""
    config_path = tmp_path / "config.toml"
    _write_config(
        config_path,
        """
        [alpha]
        url = "https://alpha.example.com"
        username = "user"
        password = "pass"
        """,
    )
    monkeypatch.setattr(config_module, "CONFIG_PATH", config_path)
    config_module.clear_config_cache()

    with pytest.raises(RuntimeError, match="Server 'missing' not configured"):
        await CriblConfig.resolve_async("missing")


async def test_resolve_tool_deps_async_supports_async_and_sync_resolvers() -> None:
    """resolve_tool_deps_async should await async resolvers and accept sync stubs directly."""
    config = CriblConfig(
        url="https://cribl.example.com/api/v1",
        username="user",
        password="pass",
    )
    token_manager = object()

    async_resolver = AsyncMock(return_value=config)
    async_deps = SimpleNamespace(
        resolve_config=async_resolver,
        get_token_manager=MagicMock(return_value=token_manager),
    )
    resolved_async = await resolve_tool_deps_async(async_deps, "prod")
    assert resolved_async.config is config
    assert resolved_async.token_manager is token_manager
    async_resolver.assert_awaited_once_with("prod")

    sync_resolver = MagicMock(return_value=config)
    sync_deps = SimpleNamespace(
        resolve_config=sync_resolver,
        get_token_manager=MagicMock(return_value=token_manager),
    )
    resolved_sync = await resolve_tool_deps_async(sync_deps, "dev")
    assert resolved_sync.config is config
    assert resolved_sync.token_manager is token_manager
    sync_resolver.assert_called_once_with("dev")


async def test_resolve_async_avoids_event_loop_stall_during_slow_keyring(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A slow blocking keyring lookup should not stall a concurrent timer coroutine."""
    config_path = tmp_path / "config.toml"
    _write_config(
        config_path,
        """
        [golden.oak]
        url = "https://cribl.example.com"
        """,
    )
    monkeypatch.setattr(config_module, "CONFIG_PATH", config_path)
    monkeypatch.setattr(config_module, "_get_local_username", lambda: "alice")
    config_module.clear_config_cache()

    block_seconds = 0.12

    def _blocking_keyring(_service_name: str, _username: str) -> str:
        time.sleep(block_seconds)
        return "delayed-secret"

    monkeypatch.setattr(config_module.keyring, "get_password", _blocking_keyring)

    resolve_task = asyncio.create_task(CriblConfig.resolve_async("golden.oak"))
    max_gap = 0.0
    ticks = 0
    previous = time.perf_counter()
    while not resolve_task.done():
        await asyncio.sleep(0.01)
        now = time.perf_counter()
        max_gap = max(max_gap, now - previous)
        previous = now
        ticks += 1

    resolved = await resolve_task
    assert resolved.password == "delayed-secret"
    assert ticks >= 3
    assert max_gap < block_seconds
