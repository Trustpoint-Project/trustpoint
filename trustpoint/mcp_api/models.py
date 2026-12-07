# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Persistent configuration and OAuth state for the MCP server."""

from __future__ import annotations

from contextlib import suppress
from typing import Any, ClassVar

from django.conf import settings
from django.core.cache import cache
from django.db import models
from django.utils.translation import gettext_lazy as _

from mcp_api.constants import default_enabled_categories

MCP_ENABLED_CACHE_KEY = 'mcp:enabled'


class McpServerConfig(models.Model):
    """Administrator-controlled MCP settings, disabled by default."""

    enabled = models.BooleanField(
        default=False,
        verbose_name=_('Enable MCP server'),
        help_text=_('Exposes the read-only MCP endpoint. Disabled by default.'),
    )
    enabled_categories = models.JSONField(
        default=default_enabled_categories,
        blank=True,
        verbose_name=_('Permitted tool categories'),
        help_text=_('Only tools from the selected categories are advertised and executed.'),
    )
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        """Describe the singleton configuration model."""

        verbose_name = _('MCP server configuration')
        verbose_name_plural = _('MCP server configuration')
        constraints: ClassVar[list[models.BaseConstraint]] = [
            models.CheckConstraint(condition=models.Q(pk=1), name='mcp_config_singleton'),
        ]

    def __str__(self) -> str:
        """Return a stable display name."""
        return str(self._meta.verbose_name)

    def save(self, *args: Any, **kwargs: Any) -> None:
        """Persist the configuration and invalidate the UI status cache."""
        super().save(*args, **kwargs)
        with suppress(Exception):  # a cache outage must not block an emergency disable
            cache.delete(MCP_ENABLED_CACHE_KEY)

    @classmethod
    def get(cls) -> McpServerConfig:
        """Return the singleton, creating it disabled on first use."""
        config, _created = cls.objects.get_or_create(pk=1)
        return config


class McpOAuthClient(models.Model):
    """Dynamically registered public client with loopback redirect URIs."""

    client_id = models.CharField(max_length=64, unique=True)
    client_name = models.CharField(max_length=100, blank=True)
    redirect_uris = models.JSONField(default=list)
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)
    last_used_at = models.DateTimeField(null=True, blank=True, db_index=True)

    class Meta:
        """Describe the dynamically registered client model."""

        verbose_name = _('MCP OAuth client')
        verbose_name_plural = _('MCP OAuth clients')

    def __str__(self) -> str:
        """Return the registered client name or identifier."""
        return self.client_name or self.client_id


class McpAuthorizationCode(models.Model):
    """Single-use authorization code bound to a client, user, and PKCE challenge."""

    code_hash = models.CharField(max_length=64, unique=True)
    client = models.ForeignKey(McpOAuthClient, on_delete=models.CASCADE, related_name='authorization_codes')
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)
    redirect_uri = models.CharField(max_length=500)
    code_challenge = models.CharField(max_length=128)
    resource = models.CharField(max_length=500)
    created_at = models.DateTimeField(auto_now_add=True)
    expires_at = models.DateTimeField(db_index=True)
    used_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        """Describe the short-lived authorization code model."""

        verbose_name = _('MCP authorization code')
        verbose_name_plural = _('MCP authorization codes')

    def __str__(self) -> str:
        """Never expose the code itself."""
        return f'MCP authorization code for {self.client_id}'


class McpRefreshTokenUse(models.Model):
    """A refresh token identifier that was already exchanged once."""

    jti = models.CharField(max_length=255, unique=True)
    expires_at = models.DateTimeField(db_index=True)

    class Meta:
        """Describe the MCP refresh-token reuse marker."""

        verbose_name = _('MCP refresh token use')
        verbose_name_plural = _('MCP refresh token uses')

    def __str__(self) -> str:
        """Never expose the token identifier."""
        return f'MCP refresh token used until {self.expires_at.isoformat()}'


class McpUserRevocation(models.Model):
    """Timestamp after which tokens issued earlier for a human user are invalid."""

    user = models.OneToOneField(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name='mcp_revocation',
    )
    epoch = models.PositiveIntegerField(default=0)

    class Meta:
        """Describe the per-user MCP revocation marker."""

        verbose_name = _('MCP user revocation')
        verbose_name_plural = _('MCP user revocations')

    def __str__(self) -> str:
        """Return a stable display name."""
        return f'MCP revocation for {self.user_id}'
