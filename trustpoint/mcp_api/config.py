# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Deployment-derived URLs and runtime configuration helpers."""

from __future__ import annotations

import ipaddress
from typing import TYPE_CHECKING
from urllib.parse import urlsplit

from django.conf import settings
from django.http import Http404
from django.urls import reverse

from mcp_api.constants import TOOL_CATEGORY_KEYS
from mcp_api.models import McpServerConfig

if TYPE_CHECKING:
    from django.http import HttpRequest


def mcp_enabled() -> bool:
    """Return whether MCP is currently enabled, treating configuration errors as disabled."""
    try:
        return bool(McpServerConfig.get().enabled)
    except Exception:  # noqa: BLE001 - configuration failures must not expose internals
        return False


def enabled_config() -> McpServerConfig:
    """Return the runtime configuration, or fail closed as HTTP 404."""
    try:
        config = McpServerConfig.get()
    except Exception as exception:  # configuration failures must not expose internals
        raise Http404 from exception
    if not config.enabled:
        raise Http404
    return config


def mcp_resource_url() -> str:
    """Return the configured protected MCP resource URI."""
    return str(getattr(settings, 'TRUSTPOINT_MCP_RESOURCE_URL', '')).rstrip('/')


def oauth_issuer() -> str:
    """Return the configured OAuth authorization-server issuer."""
    return str(getattr(settings, 'TRUSTPOINT_OAUTH_ISSUER', '')).rstrip('/')


def public_origin() -> str:
    """Return the deployment origin derived from settings, never from request headers."""
    parts = urlsplit(mcp_resource_url() or oauth_issuer() or str(settings.TRUSTPOINT_PUBLIC_ORIGIN))
    return f'{parts.scheme}://{parts.netloc}'


def _trusted_proxy(remote: str) -> bool:
    """Return whether the request came from a configured proxy address."""
    try:
        peer = ipaddress.ip_address(remote)
    except ValueError:
        return False
    for network in getattr(settings, 'TRUSTPOINT_TRUSTED_PROXY_IPS', ()):
        try:
            if peer in ipaddress.ip_network(network, strict=False):
                return True
        except ValueError:
            continue
    return False


def source_address(request: HttpRequest) -> str:
    """Return the client address, trusting the proxy header only from configured proxies."""
    remote = str(request.META.get('REMOTE_ADDR', ''))
    if _trusted_proxy(remote):
        return str(request.META.get('HTTP_X_REAL_IP') or remote)[:64]
    return remote[:64]


def token_endpoint() -> str:
    """Return the absolute token endpoint URL."""
    return f'{oauth_issuer()}{reverse("token_obtain_pair")}'


def authorization_endpoint() -> str:
    """Return the absolute authorization endpoint URL."""
    return f'{oauth_issuer()}{reverse("mcp_api:oauth-authorize")}'


def registration_endpoint() -> str:
    """Return the absolute dynamic client registration endpoint URL."""
    return f'{oauth_issuer()}{reverse("mcp_api:oauth-registration")}'


def authorization_server_metadata_url() -> str:
    """Return the canonical RFC 8414 metadata URL."""
    return f'{oauth_issuer()}/.well-known/oauth-authorization-server'


def protected_resource_metadata_url() -> str:
    """Return the canonical RFC 9728 metadata URL for the MCP resource."""
    return f'{public_origin()}/.well-known/oauth-protected-resource/mcp'


def enabled_categories(config: object) -> frozenset[str]:
    """Return the valid category keys selected by an administrator."""
    raw = getattr(config, 'enabled_categories', [])
    if not isinstance(raw, list):
        return frozenset()
    return frozenset(key for key in raw if isinstance(key, str) and key in TOOL_CATEGORY_KEYS)


def platform_version() -> str:
    """Return the running Trustpoint version without importing the settings module twice."""
    return str(getattr(settings, 'APP_VERSION', 'unknown'))
