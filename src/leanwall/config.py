"""leanwall.yaml loading.

Layout of a Leanwall config directory:

    leanwall.yaml    downstream servers + settings
    policies.yaml   per-tool access tiers
    leanwall.lock    pinned SHA-256 hashes of approved tool schemas
"""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, Field, model_validator

CONFIG_NAME = "leanwall.yaml"
POLICIES_NAME = "policies.yaml"
LOCK_NAME = "leanwall.lock"


def leanwall_home() -> Path:
    home = Path(os.environ.get("LEANWALL_HOME") or Path.home() / ".leanwall")
    home.mkdir(parents=True, exist_ok=True)
    return home


def sanitize_server_id(name: str) -> str:
    return re.sub(r"[^a-zA-Z0-9_-]+", "-", name).strip("-").lower() or "server"


class ServerConfig(BaseModel):
    command: str | None = None
    args: list[str] = Field(default_factory=list)
    env: dict[str, str] = Field(default_factory=dict)
    cwd: str | None = None
    url: str | None = None
    headers: dict[str, str] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _one_transport(self) -> ServerConfig:
        if bool(self.command) == bool(self.url):
            raise ValueError("each server needs exactly one of 'command' (stdio) or 'url' (HTTP)")
        return self


class Settings(BaseModel):
    top_k: int = 3
    slice_threshold_tokens: int = 1500
    preview_rows: int = 5
    call_timeout_s: float = 30.0
    approval_ttl_s: int = 900
    dashboard_port: int = 8787
    http_port: int = 8788
    price_per_mtok: float = 3.0
    cache_url: str | None = None
    dense: Literal["auto", "on", "off"] = "auto"


class RedactionConfig(BaseModel):
    enabled: bool = True
    pii: bool = True
    allowlist: list[str] = Field(default_factory=list)


class ScannerConfig(BaseModel):
    allow: list[str] = Field(default_factory=list)


class Config(BaseModel):
    servers: dict[str, ServerConfig] = Field(default_factory=dict)
    settings: Settings = Field(default_factory=Settings)
    redaction: RedactionConfig = Field(default_factory=RedactionConfig)
    scanner: ScannerConfig = Field(default_factory=ScannerConfig)

    path: Path | None = Field(default=None, exclude=True)

    @property
    def base_dir(self) -> Path:
        return self.path.parent if self.path else Path.cwd()

    @property
    def lock_path(self) -> Path:
        return self.base_dir / LOCK_NAME

    @property
    def policies_path(self) -> Path:
        return self.base_dir / POLICIES_NAME

    def save(self, path: Path | None = None) -> Path:
        path = path or self.path or (leanwall_home() / CONFIG_NAME)
        data = self.model_dump(mode="json", exclude={"path"}, exclude_defaults=False)
        path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
        self.path = path
        return path


def resolve_config_path(explicit: str | Path | None = None) -> Path:
    if explicit:
        return Path(explicit).expanduser().resolve()
    if env := os.environ.get("LEANWALL_CONFIG"):
        return Path(env).expanduser().resolve()
    local = Path.cwd() / CONFIG_NAME
    return local.resolve() if local.exists() else leanwall_home() / CONFIG_NAME


def load_config(explicit: str | Path | None = None) -> Config:
    path = resolve_config_path(explicit)
    if not path.exists():
        raise FileNotFoundError(f"No {CONFIG_NAME} at {path}. Run `leanwall wrap` or `leanwall demo` first.")
    raw: dict[str, Any] = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    cfg = Config.model_validate(raw)
    cfg.path = path
    return cfg
