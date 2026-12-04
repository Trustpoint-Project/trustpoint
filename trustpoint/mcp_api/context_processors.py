# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Template context for the global MCP status indicator."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from mcp_api.models import McpServerConfig

if TYPE_CHECKING:
    from django.http import HttpRequest


def mcp_status(request: HttpRequest) -> dict[str, Any]:
    """Expose whether the MCP server is enabled so the UI can warn about it."""
    user = getattr(request, 'user', None)
    if not getattr(user, 'is_authenticated', False):
        return {}
    try:
        return {'mcp_enabled': McpServerConfig.get().enabled}
    except Exception:  # noqa: BLE001 - the indicator must never break page rendering
        return {'mcp_enabled': False}
