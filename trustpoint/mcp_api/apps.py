# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Application configuration for the MCP server."""

from django.apps import AppConfig


class McpApiConfig(AppConfig):
    """Register the optional MCP protocol adapter."""

    default_auto_field = 'django.db.models.BigAutoField'
    name = 'mcp_api'
    verbose_name = 'MCP Server'

    def ready(self) -> None:
        """Import the static tool modules so their explicit registrations run."""
        from mcp_api import tools  # noqa: F401, PLC0415 - registration happens on import
