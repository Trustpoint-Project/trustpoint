# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""SPIFFE identity assignments for registered devices."""

from __future__ import annotations

from typing import TYPE_CHECKING, ClassVar

from django.core.exceptions import NON_FIELD_ERRORS, ValidationError
from django.db import models, transaction
from django.utils.translation import gettext_lazy as _
from django_stubs_ext.db.models import TypedModelMeta

from management.i18n_context import get_current_user
from management.security_change_audit import audit_security_change, security_change
from pki.util.spiffe import (
    SPIFFE_PATH_MAX_LENGTH,
    make_spiffe_id,
    validate_identity_namespace,
    validate_path,
    validate_trust_domain,
)

if TYPE_CHECKING:
    from typing import Any

from pki.models.cert_profile import CertificateProfileModel

__all__ = ['SpiffeIdentityAssignmentModel']


class SpiffeIdentityAssignmentModel(models.Model):
    """Assigns one authorized SPIFFE ID path and profile to a device."""

    device = models.ForeignKey(
        'devices.DeviceModel',
        on_delete=models.CASCADE,
        related_name='spiffe_assignments',
        verbose_name=_('Device'),
    )
    trust_domain = models.CharField(_('Trust Domain'), max_length=255)
    path = models.CharField(_('Authorized Path'), max_length=SPIFFE_PATH_MAX_LENGTH)
    certificate_profile = models.ForeignKey(
        CertificateProfileModel,
        on_delete=models.CASCADE,
        related_name='spiffe_assignments',
        verbose_name=_('Certificate Profile'),
    )
    enabled = models.BooleanField(_('Enabled'), default=True)

    created_at = models.DateTimeField(verbose_name=_('Created'), auto_now_add=True)
    updated_at = models.DateTimeField(verbose_name=_('Updated'), auto_now=True)

    class Meta(TypedModelMeta):
        """Meta information."""

        verbose_name = _('SPIFFE Identity Assignment')
        verbose_name_plural = _('SPIFFE Identity Assignments')
        constraints: ClassVar[list[models.BaseConstraint]] = [
            models.UniqueConstraint(
                fields=['device', 'certificate_profile'],
                name='unique_spiffe_assignment_device_profile',
            ),
        ]
        indexes: ClassVar[list[models.Index]] = [
            models.Index(fields=['trust_domain', 'path', 'certificate_profile'], name='spiffe_identity_holder_idx'),
        ]

    def __str__(self) -> str:
        """Return the assigned identity and device name."""
        return f'{self.spiffe_id} ({self.device})'

    def save(self, *args: Any, **kwargs: Any) -> None:
        """Validate and save the assignment."""
        actor = get_current_user()
        if self._state.adding:
            with transaction.atomic():
                self.clean()
                super().save(*args, **kwargs)
                audit_security_change(target=self, actor=actor, before=None, action='created')
            return
        with security_change(target=self, actor=actor):
            self.clean()
            super().save(*args, **kwargs)

    @property
    def spiffe_id(self) -> str:
        """Return the full SPIFFE ID for this assignment."""
        return make_spiffe_id(self.trust_domain, self.path)

    def clean(self) -> None:
        """Validate the stored trust domain, path and profile."""
        errors: dict[str, str] = {}
        try:
            validate_trust_domain(self.trust_domain)
        except ValueError as exc:
            errors[NON_FIELD_ERRORS] = str(exc)
        try:
            validate_path(self.path)
            validate_identity_namespace(self.path)
        except ValueError as exc:
            errors['path'] = str(exc)
        if self.certificate_profile_id and (
            self.certificate_profile.credential_type != CertificateProfileModel.ProfileCredentialType.APPLICATION
        ):
            errors['certificate_profile'] = 'SPIFFE identities require an application credential profile.'
        if self.device_id and self.certificate_profile_id:
            duplicates = SpiffeIdentityAssignmentModel.objects.filter(
                device_id=self.device_id,
                certificate_profile_id=self.certificate_profile_id,
            )
            if self.pk:
                duplicates = duplicates.exclude(pk=self.pk)
            if duplicates.exists():
                errors['certificate_profile'] = 'This device already has a SPIFFE assignment for this profile.'
        device_domain = self.device.domain if self.device_id else None
        if (
            self.enabled
            and device_domain is not None
            and self.trust_domain
            and self.trust_domain != device_domain.unique_name
        ):
            errors[NON_FIELD_ERRORS] = 'The trust domain must match the device domain while the assignment is enabled.'
        if errors:
            raise ValidationError(errors)
