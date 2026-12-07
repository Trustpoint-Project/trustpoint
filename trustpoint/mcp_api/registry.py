# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Explicit registry for read-only MCP tools."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from users.models import TrustpointUser


class ToolError(Exception):
    """Signal a safe, client-facing tool execution error."""


ToolHandler = Callable[['TrustpointUser', dict[str, Any]], dict[str, Any]]
ToolAnnotations = dict[str, bool]

_READ_ONLY_ANNOTATIONS: ToolAnnotations = {
    'readOnlyHint': True,
    'destructiveHint': False,
    'idempotentHint': True,
    'openWorldHint': False,
}


@dataclass(frozen=True)
class Tool:
    """Describe one statically registered MCP tool."""

    name: str
    description: str
    category: str
    permission: str
    input_schema: dict[str, Any]
    handler: ToolHandler
    annotations: ToolAnnotations = field(default_factory=lambda: dict(_READ_ONLY_ANNOTATIONS))


_TOOLS: dict[str, Tool] = {}


def register_tool(tool: Tool) -> None:
    """Register a tool once at import time."""
    if tool.name in _TOOLS:
        message = f'Duplicate MCP tool name: {tool.name}'
        raise ValueError(message)
    _TOOLS[tool.name] = tool


def get_tool(name: str) -> Tool | None:
    """Return a registered tool by its stable name."""
    return _TOOLS.get(name)


def all_tools() -> tuple[Tool, ...]:
    """Return all registered tools in a deterministic order."""
    return tuple(_TOOLS[name] for name in sorted(_TOOLS))


def tools_for(user: TrustpointUser, categories: frozenset[str]) -> tuple[Tool, ...]:
    """Return only enabled and currently permitted tools."""
    return tuple(tool for tool in all_tools() if tool.category in categories and user.has_perm(tool.permission))


def tool_descriptor(tool: Tool) -> dict[str, Any]:
    """Render the MCP tools/list entry without internal details."""
    return {
        'name': tool.name,
        'description': tool.description,
        'inputSchema': tool.input_schema,
        'annotations': tool.annotations,
    }
