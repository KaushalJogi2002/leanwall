"""Shared data types."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any


class AccessTier(StrEnum):
    READ_ONLY = "read_only"
    WRITE_RESTRICTED = "write_restricted"
    BLOCKED = "blocked"


@dataclass(frozen=True)
class ToolSpec:
    """A tool exposed by a downstream MCP server."""

    server_id: str
    name: str
    description: str = ""
    input_schema: dict[str, Any] = field(default_factory=dict)
    annotations: dict[str, Any] = field(default_factory=dict)

    @property
    def key(self) -> str:
        return f"{self.server_id}/{self.name}"

    def to_schema_dict(self) -> dict[str, Any]:
        """The schema exactly as a client would see it from a direct MCP connection."""
        return {"name": self.name, "description": self.description, "inputSchema": self.input_schema}
