# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Configuration for forwarding audit events to an external SIEM."""

from __future__ import annotations

from urllib.parse import urlparse

from django.core.exceptions import ValidationError
from django.core.validators import MinValueValidator
from django.db import models
from django.utils.translation import gettext_lazy as _
from django_stubs_ext.db.models import TypedModelMeta

from util.encrypted_fields import EncryptedCharField


class AuditForwardingConfig(models.Model):
    """Global configuration for one outbound audit event destination."""

    MAX_TIMEOUT_SECONDS = 60

    enabled = models.BooleanField(
        verbose_name=_('Enable audit event forwarding'),
        default=False,
        help_text=_('Send new audit log entries to the configured endpoint.'),
    )
    target_url = models.URLField(
        verbose_name=_('Destination URL'),
        max_length=2048,
        blank=True,
        default='',
        help_text=_('Endpoint that accepts one JSON batch of audit events per request.'),
    )
    authorization_header = EncryptedCharField(
        verbose_name=_('Authorization header'),
        max_length=1024,
        blank=True,
        default='',
        help_text=_(
            'Optional value for the Authorization header, stored encrypted. '
            'Use "Bearer <token>", "Basic <base64 user:password>" or the scheme your collector expects.'
        ),
    )
    interval_minutes = models.PositiveIntegerField(
        verbose_name=_('Delivery interval (minutes)'),
        default=1,
        validators=[MinValueValidator(1)],
        help_text=_('How often pending audit events are sent to the destination.'),
    )
    timeout_seconds = models.PositiveIntegerField(
        verbose_name=_('Request timeout (seconds)'),
        default=10,
        validators=[MinValueValidator(1)],
        help_text=_('Maximum time to wait for the destination to accept one batch.'),
    )
    last_forwarded_sequence = models.PositiveBigIntegerField(default=0, editable=False)
    last_attempt_at = models.DateTimeField(null=True, blank=True, editable=False)
    last_success_at = models.DateTimeField(null=True, blank=True, editable=False)
    last_error = models.TextField(blank=True, default='', editable=False)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta(TypedModelMeta):
        """Model metadata."""

        verbose_name = _('Audit Event Forwarding Configuration')
        verbose_name_plural = _('Audit Event Forwarding Configuration')

    def __str__(self) -> str:
        """Return a stable display name."""
        return 'Audit Event Forwarding Configuration'

    @classmethod
    def get(cls) -> AuditForwardingConfig:
        """Return the singleton configuration row."""
        config, _created = cls.objects.get_or_create(pk=1)
        return config

    def clean(self) -> None:
        """Reject settings that cannot deliver events."""
        if self.interval_minutes is None or self.interval_minutes < 1:
            raise ValidationError({'interval_minutes': _('Enter at least one minute.')})
        if self.timeout_seconds is None or self.timeout_seconds < 1:
            raise ValidationError({'timeout_seconds': _('Enter at least one second.')})
        if self.timeout_seconds > self.MAX_TIMEOUT_SECONDS:
            raise ValidationError({'timeout_seconds': _('Enter at most 60 seconds.')})
        if not self.enabled:
            return
        if not self.target_url:
            raise ValidationError({'target_url': _('Enter the destination URL before enabling forwarding.')})
        # shortcut: the destination is trusted administrator input and may be an internal
        # collector, so the SSRF host restrictions used for user-defined webhooks do not apply;
        # add an allow-list if untrusted operators ever configure this endpoint.
        parsed = urlparse(self.target_url)
        if parsed.scheme not in ('http', 'https') or not parsed.netloc:
            raise ValidationError({'target_url': _('Enter an absolute HTTP or HTTPS URL.')})
