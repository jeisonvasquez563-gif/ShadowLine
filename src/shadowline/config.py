import os
from dataclasses import dataclass
from pathlib import Path

import yaml

DEFAULT_DB_PATH = str(Path.home() / ".shadowline" / "baseline.db")


class ConfigError(Exception):
    pass


@dataclass(frozen=True)
class Target:
    type: str
    value: str


@dataclass(frozen=True)
class TargetsConfig:
    targets: list[Target]
    webhook_url: str | None
    protocols: list[str]


@dataclass(frozen=True)
class AppConfig:
    db_path: str
    webhook_timeout: int = 10
    report_dir: str = "reports"


def load_api_key() -> str:
    key = os.environ.get("SHODAN_API_KEY")
    if not key:
        raise ConfigError(
            "SHODAN_API_KEY environment variable is not set. "
            "Get a key at https://account.shodan.io and export it before running shadowline."
        )
    return key


def load_targets(path: str) -> TargetsConfig:
    file_path = Path(path)
    if not file_path.exists():
        raise ConfigError(f"Targets file not found: {path}. Run 'shadowline init' first.")

    try:
        raw = yaml.safe_load(file_path.read_text()) or {}
    except yaml.YAMLError as exc:
        raise ConfigError(f"Invalid YAML in {path}: {exc}") from exc

    if not isinstance(raw, dict):
        got_type = type(raw).__name__
        raise ConfigError(
            f"Expected a YAML mapping (key: value) in {path}, got {got_type}"
        )

    targets_raw = raw.get("targets") or []
    if not targets_raw:
        raise ConfigError(f"No targets defined in {path}")

    targets = []
    for t in targets_raw:
        if not isinstance(t, dict) or "type" not in t or "value" not in t:
            raise ConfigError(
                f"Invalid target entry in {path}: {t!r} (each target needs 'type' and 'value')"
            )
        targets.append(Target(type=t["type"], value=t["value"]))

    webhook_url = (raw.get("notify") or {}).get("webhook_url")
    protocols = (raw.get("scan") or {}).get("protocols") or []
    if not protocols:
        raise ConfigError(f"No scan.protocols defined in {path}")

    return TargetsConfig(targets=targets, webhook_url=webhook_url, protocols=protocols)


def load_app_config(path: str) -> AppConfig:
    file_path = Path(path)
    if not file_path.exists():
        return AppConfig(db_path=DEFAULT_DB_PATH)

    try:
        raw = yaml.safe_load(file_path.read_text()) or {}
    except yaml.YAMLError as exc:
        raise ConfigError(f"Invalid YAML in {path}: {exc}") from exc

    if not isinstance(raw, dict):
        got_type = type(raw).__name__
        raise ConfigError(
            f"Expected a YAML mapping (key: value) in {path}, got {got_type}"
        )

    return AppConfig(
        db_path=raw.get("db_path", DEFAULT_DB_PATH),
        webhook_timeout=raw.get("webhook_timeout", 10),
        report_dir=raw.get("report_dir", "reports"),
    )
