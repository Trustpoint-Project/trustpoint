# Copyright (c) 2025 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Module for certificate profile related models."""

import json
from typing import Any, cast

from django.core.exceptions import ValidationError
from django.db import models
from django.utils.translation import gettext_lazy as _
from django_stubs_ext.db.models import TypedModelMeta


class CertificateProfileModel(models.Model):
    """Model representing a certificate profile."""

    class ProfileCredentialType(models.TextChoices):
        """Enum for credential types."""

        APPLICATION = 'application', _('Application Credential')
        DOMAIN = 'domain', _('Domain Credential')
        EVIDENCE_SIGNING_CREDENTIAL = 'traceability_credential', _('Traceability Credential')
        CA = 'ca', _('CA Certificate')

    unique_name = models.CharField(max_length=255, unique=True)
    MAX_DISPLAY_NAME_LENGTH = 255
    display_name = models.CharField(max_length=MAX_DISPLAY_NAME_LENGTH, blank=True, default='')
    credential_type = models.CharField(
        max_length=32,
        choices=ProfileCredentialType.choices,
        default=ProfileCredentialType.APPLICATION,
    )
    profile_json = models.JSONField()

    created_at = models.DateTimeField(verbose_name=_('Created-At'), auto_now_add=True)
    updated_at = models.DateTimeField(verbose_name=_('Updated-At'), auto_now=True)
    is_default = models.BooleanField(default=False)

    class Meta(TypedModelMeta):
        """Meta information."""

    def __str__(self) -> str:
        """String representation of the CertificateProfileModel."""
        return self.unique_name

    def validate_credential_type_change(self, credential_type: str) -> None:
        """Protect profiles referenced by SPIFFE assignments and domain credentials."""
        if self.pk is None:
            return
        if credential_type != self.ProfileCredentialType.APPLICATION and self.spiffe_assignments.exists():
            raise ValidationError(_('SPIFFE assignments require an application credential profile.'))
        if credential_type == self.ProfileCredentialType.DOMAIN:
            return
        domains = list(self.domains_as_credential_profile.order_by('unique_name').values_list('unique_name', flat=True))
        if domains:
            raise ValidationError(
                _('This profile is used for domain credentials by %(domains)s.'),
                params={'domains': ', '.join(domains)},
            )

    @property
    def profile(self) -> dict[str, Any]:
        """Get the profile as a parsed dict."""
        if isinstance(self.profile_json, str):
            return cast('dict[str, Any]', json.loads(self.profile_json))
        return cast('dict[str, Any]', self.profile_json)
