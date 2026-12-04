# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Fixed values shared by the MCP server implementation."""

from __future__ import annotations

from typing import Any

from django.utils.translation import gettext_lazy as _

#: Stable MCP revision implemented by this adapter.
MCP_PROTOCOL_VERSION = '2025-06-18'
SUPPORTED_PROTOCOL_VERSIONS = frozenset({MCP_PROTOCOL_VERSION})

TOOL_CATEGORIES: tuple[tuple[str, Any], ...] = (
    ('certificates', _('Certificates')),
    ('devices', _('Devices')),
    ('pki', _('Domains and certificate authorities')),
    ('workflows', _('Workflows')),
    ('system', _('System information')),
)
TOOL_CATEGORY_KEYS = frozenset(key for key, _label in TOOL_CATEGORIES)


def default_enabled_categories() -> list[str]:
    """Return every category so enabling the server exposes the read-only default set."""
    return [key for key, _label in TOOL_CATEGORIES]


MAX_REQUEST_BYTES = 1_048_576
DEFAULT_PAGE_SIZE = 20
MAX_PAGE_SIZE = 100
MAX_PAGE_OFFSET = 1_000_000
