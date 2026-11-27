"""`leanwall wrap` / `unwrap`: move a client's MCP servers behind Leanwall and back."""

from __future__ import annotations

import json
import os
import platform
import shutil
import sys
import time
from pathlib import Path
from typing import Any

from .config import CONFIG_NAME, Config, ServerConfig, leanwall_home, sanitize_server_id

WRAPS_FILE = "wraps.json"
ENTRY_NAME = "leanwall"


def client_config_path(client: str) -> Path:
    """Default config location for a known client, or `client` itself if it is a path."""
    home = Path.home()
    system = platform.system()
    if client == "claude":
        if system == "Windows":
            return Path(os.environ.get("APPDATA", home / "AppData/Roaming")) / "Claude" / "claude_desktop_config.json"
        if system == "Darwin":
            return home / "Library/Application Support/Claude/claude_desktop_config.json"
        return home / ".config/Claude/claude_desktop_config.json"
    if client == "cursor":
        return home / ".cursor" / "mcp.json"
    if client == "claude-code":
        return Path.cwd() / ".mcp.json"
    return Path(client).expanduser()


def _is_leanwall_entry(entry: dict[str, Any]) -> bool:
    """`leanwall serve ...`, `python -m leanwall serve ...` or `uvx leanwall serve ...` — exact tokens only."""
    args = [str(a) for a in entry.get("args", [])]
    exe = Path(str(entry.get("command", ""))).stem.lower()
    if exe == "leanwall":
        return bool(args) and args[0] == "serve"
    return any(a == "leanwall" and args[i + 1 : i + 2] == ["serve"] for i, a in enumerate(args))


def convert_servers(mcp_servers: dict[str, Any]) -> tuple[dict[str, ServerConfig], dict[str, str]]:
    """Client `mcpServers` entries -> Leanwall ServerConfigs. Returns (converted, skipped-with-reason)."""
    out: dict[str, ServerConfig] = {}
    skipped: dict[str, str] = {}
    for name, entry in mcp_servers.items():
        if not isinstance(entry, dict):
            skipped[name] = "not an object"
        elif _is_leanwall_entry(entry):
            skipped[name] = "already a Leanwall entry"
        elif entry.get("disabled"):
            skipped[name] = "disabled in the client config"
        elif entry.get("type") == "sse":
            skipped[name] = "legacy SSE transport is not supported yet; keep it in the client config"
        elif entry.get("command"):
            out[sanitize_server_id(name)] = ServerConfig(
                command=entry["command"],
                args=list(entry.get("args", [])),
                env=dict(entry.get("env", {})),
                cwd=entry.get("cwd"),
            )
        elif entry.get("url"):
            out[sanitize_server_id(name)] = ServerConfig(url=entry["url"], headers=dict(entry.get("headers", {})))
        else:
            skipped[name] = "no command or url"
    return out, skipped


def leanwall_entry(config_path: Path) -> dict[str, Any]:
    # the interpreter Leanwall is installed in, so the client doesn't depend on PATH
    return {"command": sys.executable, "args": ["-m", "leanwall", "serve", "--config", str(config_path)]}


def plan_wrap(client_file: Path, lean_config_path: Path) -> dict[str, Any]:
    if not client_file.exists():
        raise FileNotFoundError(f"client config not found: {client_file}")
    data = json.loads(client_file.read_text(encoding="utf-8") or "{}")
    servers = data.get("mcpServers") or {}
    converted, skipped = convert_servers(servers)
    if not converted:
        raise ValueError(f"no wrappable MCP servers in {client_file} (skipped: {skipped or 'none found'})")

    existing = Config.model_validate({})
    if lean_config_path.exists():
        from .config import load_config

        existing = load_config(lean_config_path)
    for sid, cfg in converted.items():
        if sid in existing.servers and existing.servers[sid] != cfg:
            raise ValueError(f"server id {sid!r} already exists in {lean_config_path} with a different definition")
        existing.servers[sid] = cfg

    kept = {name: entry for name, entry in servers.items() if name in skipped and not _is_leanwall_entry(entry)}
    new_client = dict(data)
    new_client["mcpServers"] = {ENTRY_NAME: leanwall_entry(lean_config_path), **kept}
    return {
        "client_data": data,
        "new_client": new_client,
        "config": existing,
        "converted": converted,
        "skipped": skipped,
    }


def apply_wrap(client_file: Path, plan: dict[str, Any], lean_config_path: Path) -> Path:
    stamp = time.strftime("%Y%m%d-%H%M%S")
    backup = client_file.with_name(f"{client_file.stem}.leanwall-backup-{stamp}{client_file.suffix}")
    shutil.copy2(client_file, backup)
    plan["config"].save(lean_config_path)
    tmp = client_file.with_suffix(client_file.suffix + ".tmp")
    tmp.write_text(json.dumps(plan["new_client"], indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, client_file)  # atomic: the client never sees a half-written file

    wraps_path = leanwall_home() / WRAPS_FILE
    wraps = json.loads(wraps_path.read_text()) if wraps_path.exists() else {}
    wraps[str(client_file.resolve())] = {"backup": str(backup), "config": str(lean_config_path), "at": stamp}
    wraps_path.write_text(json.dumps(wraps, indent=2))
    return backup


def unwrap(client_file: Path) -> Path:
    wraps_path = leanwall_home() / WRAPS_FILE
    wraps = json.loads(wraps_path.read_text()) if wraps_path.exists() else {}
    record = wraps.get(str(client_file.resolve()))
    if not record or not Path(record["backup"]).exists():
        raise FileNotFoundError(f"no Leanwall backup recorded for {client_file}")
    shutil.copy2(client_file, client_file.with_name(f"{client_file.stem}.leanwall-wrapped{client_file.suffix}"))
    shutil.copy2(record["backup"], client_file)
    del wraps[str(client_file.resolve())]
    wraps_path.write_text(json.dumps(wraps, indent=2))
    return Path(record["backup"])


def default_lean_config() -> Path:
    return leanwall_home() / CONFIG_NAME
