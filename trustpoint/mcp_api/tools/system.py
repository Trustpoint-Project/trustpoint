# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Read-only system information tools."""

from __future__ import annotations

import datetime as dt
import os
import re
from functools import lru_cache
from pathlib import Path
from typing import TYPE_CHECKING, Any

from django.conf import settings
from django.db import connection
from django.utils import timezone

from management.models import NotificationModel, NotificationStatus
from mcp_api.config import enabled_categories, platform_version
from mcp_api.constants import MAX_PAGE_SIZE, MAX_REQUEST_BYTES, MCP_PROTOCOL_VERSION, SUPPORTED_PROTOCOL_VERSIONS
from mcp_api.models import McpServerConfig
from mcp_api.registry import Tool, register_tool, tools_for
from mcp_api.tools.common import PAGING_PROPERTIES, iso, page_args, page_result
from users.permissions import AppPermissions

if TYPE_CHECKING:
    from users.models import TrustpointUser

DEFAULT_LOG_ENTRIES = 50
MAX_LOG_ENTRIES = 100
MAX_LOG_TAIL_BYTES = 262_144
MAX_LOG_MESSAGE_LENGTH = 500
LOG_LEVELS = ('debug', 'info', 'warning', 'error', 'critical')
LOG_LEVEL_VALUES = frozenset(value.upper() for value in LOG_LEVELS)
LOG_TIMESTAMP_FORMATS = ('%Y-%m-%d %H:%M:%S', '%Y-%m-%d %H:%M:%S,%f')
LOG_PART_COUNT = 4
_LOG_SECRET_PATTERN = re.compile(
    r"""(?i)["']?([\w.-]*(?:password|passwd|secret|passphrase|token|api[_-]?key|private[_-]?key|credential)[\w.-]*)"""
    r"""["']?\s*[=:]\s*("[^"]*"|'[^']*'|[^\s,;]+)"""
)
_LOG_URL_CREDENTIAL_PATTERN = re.compile(r'(?i)\b([a-z][a-z0-9+.-]*://)[^/\s:@]+:[^@\s/]+@')
_LOG_PIN_PATTERN = re.compile(r"""(?i)["']?([\w.-]*pin)["']?\s*[=:]\s*("[^"]*"|'[^']*'|[^\s,;]+)""")
_LOG_AUTH_PATTERN = re.compile(r'(?i)\b(?:basic|bearer)\s+[A-Za-z0-9._~+/=-]+')


def _database_ok() -> bool:
    try:
        with connection.cursor() as cursor:
            cursor.execute('SELECT 1')
            cursor.fetchone()
    except Exception:  # noqa: BLE001 - report only a coarse health state
        return False
    return True


def get_system_health(_user: TrustpointUser, _arguments: dict[str, Any]) -> dict[str, Any]:
    """Return coarse, non-sensitive health information."""
    database_ok = _database_ok()
    try:
        mcp_enabled = McpServerConfig.get().enabled
    except Exception:  # noqa: BLE001 - this tool only runs while MCP is enabled
        mcp_enabled = True
    return {
        'status': 'ok' if database_ok else 'degraded',
        'version': platform_version(),
        'mcp_enabled': mcp_enabled,
        'database': 'ok' if database_ok else 'unavailable',
        'timestamp': iso(timezone.now()),
    }


def get_server_capabilities(user: TrustpointUser, _arguments: dict[str, Any]) -> dict[str, Any]:
    """Return supported MCP capabilities and limits without infrastructure details."""
    config = McpServerConfig.get()
    categories = enabled_categories(config)
    return {
        'version': platform_version(),
        'protocol_version': MCP_PROTOCOL_VERSION,
        'supported_protocol_versions': sorted(SUPPORTED_PROTOCOL_VERSIONS),
        'transports': ['streamable-http'],
        'capabilities': {'tools': {'listChanged': False}},
        'tool_categories': sorted(categories),
        'available_tool_count': len(tools_for(user, categories)),
        'limits': {
            'max_page_size': MAX_PAGE_SIZE,
            'max_request_bytes': MAX_REQUEST_BYTES,
        },
    }


NOTIFICATION_TYPE_FILTERS = {
    'info': NotificationModel.NotificationTypes.INFO,
    'warning': NotificationModel.NotificationTypes.WARNING,
    'critical': NotificationModel.NotificationTypes.CRITICAL,
    'setup': NotificationModel.NotificationTypes.SETUP,
}


def _notification_summary(notification: NotificationModel) -> dict[str, Any]:
    """Return allowlisted notification metadata without linked model dumps."""
    return {
        'id': notification.pk,
        'type': notification.get_notification_type_display(),
        'source': notification.get_notification_source_display(),
        'event': notification.event or None,
        'title': str(notification.short_translated)[:255],
        'detail': str(notification.long_translated)[:2000],
        'statuses': sorted({status.status for status in notification.statuses.all()}),
        'created_at': iso(notification.created_at),
        'domain': notification.domain.unique_name if notification.domain is not None else None,
        'device': notification.device.common_name if notification.device is not None else None,
        'issuing_ca': notification.issuing_ca.unique_name if notification.issuing_ca is not None else None,
        'certificate_fingerprint': (
            notification.certificate.sha256_fingerprint if notification.certificate is not None else None
        ),
    }


def list_notifications(_user: TrustpointUser, arguments: dict[str, Any]) -> dict[str, Any]:
    """Return a bounded page of notifications, newest first."""
    limit, offset = page_args(arguments)
    queryset = NotificationModel.objects.all()
    requested_type = arguments.get('type')
    if requested_type in NOTIFICATION_TYPE_FILTERS:
        queryset = queryset.filter(notification_type=NOTIFICATION_TYPE_FILTERS[requested_type])
    if arguments.get('unread_only'):
        queryset = queryset.filter(statuses__status=NotificationStatus.StatusChoices.NEW).distinct()

    total = queryset.count()
    rows = (
        queryset.select_related('message', 'domain', 'device', 'issuing_ca', 'certificate')
        .prefetch_related('statuses')
        .order_by('-created_at', '-pk')[offset : offset + limit]
    )
    return page_result([_notification_summary(row) for row in rows], total, limit, offset)


def _redact(message: str) -> str:
    """Mask credentials and bound the message length."""
    if 'PRIVATE KEY' in message.upper():
        return '[redacted private key material]'
    redacted = _LOG_AUTH_PATTERN.sub('<redacted>', message)
    redacted = _LOG_URL_CREDENTIAL_PATTERN.sub(r'\1<redacted>@', redacted)
    redacted = _LOG_SECRET_PATTERN.sub(r'\1=<redacted>', redacted)
    redacted = _LOG_PIN_PATTERN.sub(r'\1=<redacted>', redacted)
    return redacted[:MAX_LOG_MESSAGE_LENGTH]


def _parse_log_line(line: str) -> dict[str, str] | None:
    """Parse one formatted Trustpoint log line and drop anything else."""
    parts = line.split(' - ', LOG_PART_COUNT - 1)
    if len(parts) != LOG_PART_COUNT:
        return None
    timestamp, logger_name, level, message = (part.strip() for part in parts)
    if level.upper() not in LOG_LEVEL_VALUES:
        return None
    parsed = None
    for timestamp_format in LOG_TIMESTAMP_FORMATS:
        try:
            parsed = dt.datetime.strptime(timestamp, timestamp_format).replace(tzinfo=dt.UTC)
            break
        except ValueError:
            continue
    if parsed is None:
        return None
    return {
        'timestamp': parsed.isoformat(),
        'logger': logger_name[:100],
        'level': level.upper(),
        'message': _redact(message),
    }


@lru_cache(maxsize=1)
def _read_log_tail(path: str, _mtime_ns: int, _size: int) -> tuple[tuple[str, ...], bool]:
    """Read one file version once per process; the mtime and size are the cache key."""
    try:
        with Path(path).open('rb') as handle:
            handle.seek(0, os.SEEK_END)
            size = handle.tell()
            start = max(0, size - MAX_LOG_TAIL_BYTES)
            handle.seek(start)
            data = handle.read()
    except OSError:
        return (), False
    lines = data.decode('utf-8', errors='replace').splitlines()
    truncated = start > 0
    if truncated and lines:
        lines = lines[1:]
    return tuple(lines), truncated


def _tail_log_lines() -> tuple[tuple[str, ...], bool]:
    """Return the last bounded chunk of the active log file and whether older lines exist."""
    path = Path(str(getattr(settings, 'LOG_FILE_PATH', '')))
    try:
        stat = path.stat()
    except OSError:
        return (), False
    return _read_log_tail(str(path), stat.st_mtime_ns, stat.st_size)


def get_recent_logs(_user: TrustpointUser, arguments: dict[str, Any]) -> dict[str, Any]:
    """Return the newest bounded, redacted log entries without exposing file paths."""
    try:
        limit = int(arguments.get('limit', DEFAULT_LOG_ENTRIES))
    except (TypeError, ValueError):
        limit = DEFAULT_LOG_ENTRIES
    limit = max(1, min(limit, MAX_LOG_ENTRIES))
    level = str(arguments.get('level', '') or '').upper()

    lines, truncated = _tail_log_lines()
    all_entries: list[dict[str, str]] = []
    current: dict[str, str] | None = None
    for line in lines:
        entry = _parse_log_line(line)
        if entry is not None:
            if current is not None:
                all_entries.append(current)
            current = entry
        elif current is not None and line.strip():
            # A traceback or other multi-line message continues the previous record.
            room = MAX_LOG_MESSAGE_LENGTH - len(current['message'])
            if room > 0:
                current['message'] = f'{current["message"]}\n{_redact(line)[:room]}'
    if current is not None:
        all_entries.append(current)
    matching_entries = [entry for entry in all_entries if not level or entry['level'] == level]
    entries = matching_entries[-limit:]
    return {
        'entries': entries,
        'count': len(entries),
        'limit': limit,
        'truncated': truncated or len(matching_entries) > limit,
    }


register_tool(
    Tool(
        name='get_system_health',
        description=(
            'Return coarse Trustpoint health: overall status, version, MCP state, database reachability, '
            'and timestamp. No host, path, credential, or infrastructure details. Read-only.'
        ),
        category='system',
        permission=AppPermissions.VIEW_METRICS,
        input_schema={'type': 'object', 'properties': {}, 'additionalProperties': False},
        handler=get_system_health,
    )
)
register_tool(
    Tool(
        name='get_server_capabilities',
        description=(
            'Return the implemented MCP protocol revision, transport, capability advertisement, '
            'enabled tool categories, available tool count, and safe limits. Read-only.'
        ),
        category='system',
        permission=AppPermissions.VIEW_METRICS,
        input_schema={'type': 'object', 'properties': {}, 'additionalProperties': False},
        handler=get_server_capabilities,
    )
)
register_tool(
    Tool(
        name='get_recent_logs',
        description=(
            'Return the newest Trustpoint application log entries with credential-like values redacted. '
            'Bounded by limit and an optional severity level. No file paths or host details. Read-only.'
        ),
        category='system',
        permission=AppPermissions.VIEW_SYSTEM_LOGS,
        input_schema={
            'type': 'object',
            'properties': {
                'limit': {
                    'type': 'integer',
                    'minimum': 1,
                    'maximum': MAX_LOG_ENTRIES,
                    'default': DEFAULT_LOG_ENTRIES,
                },
                'level': {'type': 'string', 'enum': list(LOG_LEVELS)},
            },
            'additionalProperties': False,
        },
        handler=get_recent_logs,
    )
)
register_tool(
    Tool(
        name='list_notifications',
        description=(
            'List Trustpoint notifications newest first with type, source, status, title, detail, and linked '
            'object identifiers. Read-only; no notification state is changed.'
        ),
        category='system',
        permission=AppPermissions.MANAGE_NOTIFICATIONS,
        input_schema={
            'type': 'object',
            'properties': {
                **PAGING_PROPERTIES,
                'type': {'type': 'string', 'enum': sorted(NOTIFICATION_TYPE_FILTERS)},
                'unread_only': {'type': 'boolean', 'default': False},
            },
            'additionalProperties': False,
        },
        handler=list_notifications,
    )
)
