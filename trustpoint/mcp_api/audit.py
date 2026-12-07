# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Audit helpers for MCP configuration and tool activity."""

from __future__ import annotations

import logging
from typing import Any

from management.models import AuditLog
from mcp_api.models import McpServerConfig

logger = logging.getLogger(__name__)
MAX_DETAIL_LENGTH = 255

_MCP_OPERATION_TYPES = {
    'mcp.server.enabled': AuditLog.OperationType.MCP_SERVER_ENABLED,
    'mcp.server.disabled': AuditLog.OperationType.MCP_SERVER_DISABLED,
    'mcp.configuration.updated': AuditLog.OperationType.MCP_CONFIGURATION_CHANGED,
    'mcp.access_permission.changed': AuditLog.OperationType.MCP_ACCESS_PERMISSION_CHANGED,
    'mcp.authentication': AuditLog.OperationType.MCP_AUTHENTICATION_FAILED,
    'mcp.oauth.authorization': AuditLog.OperationType.MCP_OAUTH_AUTHORIZED,
    'mcp.oauth.revoked': AuditLog.OperationType.MCP_OAUTH_REVOKED,
}

_MCP_TOOL_OPERATION_TYPES = {
    'success': AuditLog.OperationType.MCP_TOOL_INVOKED,
    'accepted': AuditLog.OperationType.MCP_TOOL_INVOKED,
    'denied': AuditLog.OperationType.MCP_TOOL_DENIED,
    'error': AuditLog.OperationType.MCP_TOOL_FAILED,
}


def _operation_type(event: str, outcome: str) -> str:
    """Map an MCP event to its dedicated audit operation type."""
    if event == 'mcp.tool.call':
        return _MCP_TOOL_OPERATION_TYPES[outcome]
    if event == 'mcp.oauth.authorization' and outcome == 'denied':
        return AuditLog.OperationType.MCP_AUTHENTICATION_FAILED
    try:
        return _MCP_OPERATION_TYPES[event]
    except KeyError as exception:
        message = f'No MCP audit operation type is registered for {event!r}.'
        raise ValueError(message) from exception


def _safe_detail(value: object) -> object:
    """Keep audit details bounded and free of arbitrary payloads."""
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        return value[:MAX_DETAIL_LENGTH]
    if isinstance(value, (list, tuple)):
        return [_safe_detail(item) for item in value[:20]]
    return str(value)[:MAX_DETAIL_LENGTH]


def record_mcp_event(
    *,
    event: str,
    outcome: str,
    actor: Any = None,
    details: dict[str, Any] | None = None,
) -> None:
    """Append a bounded MCP event to the existing chained audit log."""
    config = McpServerConfig(pk=1)
    safe_details: dict[str, object] = {'event': event, 'outcome': outcome}
    for key, value in (details or {}).items():
        safe_details[str(key)] = _safe_detail(value)
    AuditLog.create_entry(
        operation_type=_operation_type(event, outcome),
        target=config,
        target_display=f'MCP server: {event}',
        actor=actor if getattr(actor, 'is_authenticated', False) else None,
        details=safe_details,
    )


def record_mcp_event_safely(**kwargs: Any) -> None:
    """Audit a tool event without turning a read-only request into a failure."""
    try:
        record_mcp_event(**kwargs)
    except Exception:  # audit failures must not expose internals
        logger.exception('Failed to write MCP audit entry.')


def group_has_mcp_access(group: Any) -> bool:
    """Return whether a role currently grants the MCP access permission."""
    return bool(group.permissions.filter(content_type__model='apppermission', codename='access_mcp').exists())


def record_mcp_access_permission_change(
    *,
    actor: Any,
    group: Any,
    before: bool,
    after: bool,
    action: str,
) -> None:
    """Audit role changes that alter MCP access without logging the full role."""
    if before == after:
        return
    record_mcp_event_safely(
        event='mcp.access_permission.changed',
        outcome='success',
        actor=actor,
        details={
            'role': group.name,
            'before': before,
            'after': after,
            'action': action,
            'actor': getattr(actor, 'get_username', lambda: '')(),
        },
    )
