# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Template context for the global MCP status indicator."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from django.core.cache import cache

from mcp_api.models import MCP_ENABLED_CACHE_KEY, McpServerConfig

if TYPE_CHECKING:
    from django.http import HttpRequest


def _mcp_enabled() -> bool:
    try:
        return bool(McpServerConfig.get().enabled)
    except Exception:  # noqa: BLE001 - the indicator must never break page rendering
        return False


def mcp_status(request: HttpRequest) -> dict[str, Any]:
    """Expose whether the MCP server is enabled so the UI can warn about it."""
    user = getattr(request, 'user', None)
    if not getattr(user, 'is_authenticated', False):
        return {}
    try:
        enabled = cache.get_or_set(MCP_ENABLED_CACHE_KEY, _mcp_enabled, 30)
    except Exception:  # noqa: BLE001 - the indicator must never break page rendering
        enabled = _mcp_enabled()
    return {'mcp_enabled': enabled}
