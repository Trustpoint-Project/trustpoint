# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Configuration for administrator login via an external OpenID Connect provider."""

from __future__ import annotations

from typing import Any, ClassVar

from django.core.validators import MaxLengthValidator
from django.db import models
from django.utils.translation import gettext_lazy as _

from util.encrypted_fields import EncryptedTextField


class OidcAuthenticationConfig(models.Model):
    """Store the single external identity provider used for single sign-on."""

    SINGLETON_ID: ClassVar[int] = 1

    enabled = models.BooleanField(default=False, verbose_name=_('Enable single sign-on'))
    issuer = models.URLField(
        max_length=255,
        blank=True,
        verbose_name=_('Issuer'),
        help_text=_(
            'Exact issuer identifier of the identity provider, for example https://idp.example.com/realms/trustpoint.'
        ),
    )
    client_id = models.CharField(max_length=255, blank=True, verbose_name=_('Client ID'))
    client_secret = EncryptedTextField(
        max_length=1024,
        blank=True,
        validators=[MaxLengthValidator(1024)],
        verbose_name=_('Client secret'),
    )
    scopes = models.CharField(
        max_length=255,
        default='openid email',
        verbose_name=_('Scopes'),
        help_text=_('OpenID Connect scopes requested at login. Must contain openid.'),
    )
    groups_claim = models.CharField(
        max_length=255,
        default='groups',
        blank=True,
        verbose_name=_('Groups claim'),
        help_text=_('ID token claim that carries the identity provider group names.'),
    )
    role_mapping = models.JSONField(
        default=dict,
        blank=True,
        verbose_name=_('Role mapping'),
        help_text=_(
            'Identity provider group name to Trustpoint role name. An empty mapping keeps the role assigned in '
            'Trustpoint; otherwise a login must match exactly one mapped role.'
        ),
    )
    sync_mapped_role = models.BooleanField(
        default=False,
        verbose_name=_('Sync mapped role to account'),
        help_text=_(
            'Persist the role mapped from lifecycle connector groups on the linked account, so REST, MCP and other '
            'stored permissions follow the identity provider. A user without a mapped role is deactivated.'
        ),
    )
    require_sso_for_admins = models.BooleanField(
        default=False,
        verbose_name=_('Require single sign-on for administrators'),
        help_text=_(
            'Block local password and client-certificate sign-in for administrator accounts, except for the '
            'designated local emergency account.'
        ),
    )
    local_emergency_account = models.CharField(
        max_length=150,
        blank=True,
        default='',
        verbose_name=_('Local emergency account'),
        help_text=_('Username that may still sign in locally when single sign-on is required for administrators.'),
    )
    last_updated = models.DateTimeField(auto_now=True)

    class Meta:
        """Model metadata."""

        verbose_name = _('Single sign-on configuration')
        verbose_name_plural = _('Single sign-on configuration')

    def __str__(self) -> str:
        """Return a concise human-readable representation."""
        return f'Single sign-on via {self.issuer}' if self.issuer else 'Single sign-on not configured'

    def save(self, *args: Any, **kwargs: Any) -> None:
        """Persist the singleton configuration row under the fixed primary key ``1``."""
        self.pk = self.SINGLETON_ID
        super().save(*args, **kwargs)

    @classmethod
    def get(cls) -> OidcAuthenticationConfig:
        """Return the singleton configuration row, creating defaults on first access."""
        obj, _created = cls.objects.get_or_create(pk=cls.SINGLETON_ID)
        return obj

    @classmethod
    def enabled_configs(cls) -> models.QuerySet[OidcAuthenticationConfig]:
        """Select the enabled configuration so callers can load only the fields they need."""
        return cls.objects.filter(pk=cls.SINGLETON_ID, enabled=True)
