
import pytest

from shadowline.config import (
    ConfigError,
    load_api_key,
    load_app_config,
    load_targets,
)


def test_load_api_key_reads_env_var(monkeypatch):
    monkeypatch.setenv("SHODAN_API_KEY", "test-key-123")
    assert load_api_key() == "test-key-123"


def test_load_api_key_missing_raises_clear_error(monkeypatch):
    monkeypatch.delenv("SHODAN_API_KEY", raising=False)
    with pytest.raises(ConfigError, match="SHODAN_API_KEY"):
        load_api_key()


def test_load_targets_parses_full_file(tmp_path):
    targets_file = tmp_path / "targets.yaml"
    targets_file.write_text(
        """
targets:
  - type: domain
    value: example.com
  - type: ip
    value: 203.0.113.10
notify:
  webhook_url: "https://hooks.example.com/hook"
scan:
  protocols:
    - mqtt
    - modbus
"""
    )
    config = load_targets(str(targets_file))
    assert len(config.targets) == 2
    assert config.targets[0].type == "domain"
    assert config.targets[0].value == "example.com"
    assert config.webhook_url == "https://hooks.example.com/hook"
    assert config.protocols == ["mqtt", "modbus"]


def test_load_targets_missing_file_raises(tmp_path):
    with pytest.raises(ConfigError, match="not found"):
        load_targets(str(tmp_path / "missing.yaml"))


def test_load_targets_empty_targets_raises(tmp_path):
    targets_file = tmp_path / "targets.yaml"
    targets_file.write_text("targets: []\nscan:\n  protocols: [mqtt]\n")
    with pytest.raises(ConfigError, match="No targets"):
        load_targets(str(targets_file))


def test_load_targets_missing_protocols_raises(tmp_path):
    targets_file = tmp_path / "targets.yaml"
    targets_file.write_text("targets:\n  - type: ip\n    value: 1.2.3.4\n")
    with pytest.raises(ConfigError, match="scan.protocols"):
        load_targets(str(targets_file))


def test_load_targets_malformed_yaml_raises_config_error(tmp_path):
    targets_file = tmp_path / "targets.yaml"
    targets_file.write_text("targets: [\n  - type: ip\n    value: 1.2.3.4\n")
    with pytest.raises(ConfigError, match="Invalid YAML"):
        load_targets(str(targets_file))


def test_load_targets_entry_missing_type_raises(tmp_path):
    targets_file = tmp_path / "targets.yaml"
    targets_file.write_text(
        "targets:\n  - value: 1.2.3.4\nscan:\n  protocols: [mqtt]\n"
    )
    with pytest.raises(ConfigError, match="Invalid target entry"):
        load_targets(str(targets_file))


def test_load_targets_entry_missing_value_raises(tmp_path):
    targets_file = tmp_path / "targets.yaml"
    targets_file.write_text(
        "targets:\n  - type: ip\nscan:\n  protocols: [mqtt]\n"
    )
    with pytest.raises(ConfigError, match="Invalid target entry"):
        load_targets(str(targets_file))


def test_load_app_config_malformed_yaml_raises_config_error(tmp_path):
    config_file = tmp_path / "config.yaml"
    config_file.write_text("db_path: [\n  - unclosed\n")
    with pytest.raises(ConfigError, match="Invalid YAML"):
        load_app_config(str(config_file))


def test_load_app_config_defaults_when_file_missing(tmp_path):
    config = load_app_config(str(tmp_path / "missing_config.yaml"))
    assert config.db_path.endswith(".shadowline/baseline.db") or config.db_path.endswith(
        ".shadowline\\baseline.db"
    )
    assert config.webhook_timeout == 10


def test_load_app_config_reads_overrides(tmp_path):
    config_file = tmp_path / "config.yaml"
    config_file.write_text("db_path: \"/custom/path.db\"\nwebhook_timeout: 5\n")
    config = load_app_config(str(config_file))
    assert config.db_path == "/custom/path.db"
    assert config.webhook_timeout == 5


def test_load_targets_non_mapping_yaml_raises(tmp_path):
    targets_file = tmp_path / "targets.yaml"
    targets_file.write_text("- just a list item\n")
    with pytest.raises(ConfigError, match="Expected a YAML mapping"):
        load_targets(str(targets_file))


def test_load_app_config_non_mapping_yaml_raises(tmp_path):
    config_file = tmp_path / "config.yaml"
    config_file.write_text("just a string\n")
    with pytest.raises(ConfigError, match="Expected a YAML mapping"):
        load_app_config(str(config_file))
