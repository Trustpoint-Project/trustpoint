# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Models for Issuing CA rollover management."""

from __future__ import annotations

from typing import TYPE_CHECKING, ClassVar

from django.conf import settings
from django.db import models, transaction
from django.utils import timezone
from django.utils.translation import gettext_lazy as _
from django_q.models import Schedule

from trustpoint.logger import LoggerMixin
from util.scheduling import upsert_schedule

if TYPE_CHECKING:
    from datetime import datetime


class CaRolloverStrategyType(models.TextChoices):
    """Defines how the new Issuing CA is provisioned during a rollover."""

    IMPORT_CA = 'import_ca', _('Import new Issuing CA from file')
    GENERATE_KEYPAIR = 'generate_keypair', _('Generate keypair and request certificate')
    REMOTE_CA = 'remote_ca', _('Configure a remote Issuing CA')


class CaRolloverState(models.TextChoices):
    """Enumeration of CA rollover lifecycle states."""

    PLANNED = 'planned', _('Planned')
    AWAITING_NEW_CA = 'awaiting_new_ca', _('Awaiting New CA')
    PREPARATION = 'preparation', _('Preparation')
    TRANSITION = 'transition', _('Transition')
    COMPLETED = 'completed', _('Completed')
    CANCELLED = 'cancelled', _('Cancelled')


class CaRolloverTrustlistDeployment(models.Model):
    """Records that one device received both old and new CA TrustLists for a rollover."""

    rollover = models.ForeignKey(
        'pki.CaRolloverModel',
        on_delete=models.CASCADE,
        related_name='trustlist_deployments',
    )
    device = models.ForeignKey(
        'devices.DeviceModel',
        on_delete=models.CASCADE,
        related_name='ca_rollover_trustlist_deployments',
    )
    both_deployed_at = models.DateTimeField(auto_now=True)
    certificate_replaced_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        """One deployment record per rollover and device."""

        constraints: ClassVar[list[models.BaseConstraint]] = [
            models.UniqueConstraint(
                fields=['rollover', 'device'],
                name='unique_rollover_trustlist_deployment_per_device',
            )
        ]

    def __str__(self) -> str:
        """Return a readable deployment description."""
        return f'Rollover {self.rollover_id} TrustLists on device {self.device_id}'


class CaRolloverModel(LoggerMixin, models.Model):
    """Tracks an Issuing CA rollover."""

    old_issuing_ca = models.ForeignKey(
        'pki.CaModel',
        on_delete=models.PROTECT,
        related_name='rollovers_as_old',
        verbose_name=_('Old Issuing CA'),
        help_text=_('The Issuing CA being replaced.'),
    )

    new_issuing_ca = models.ForeignKey(
        'pki.CaModel',
        on_delete=models.PROTECT,
        related_name='rollovers_as_new',
        null=True,
        blank=True,
        verbose_name=_('New Issuing CA'),
        help_text=_('The replacement Issuing CA. Null until the new CA is ready.'),
    )

    state = models.CharField(
        max_length=20,
        choices=CaRolloverState.choices,
        default=CaRolloverState.PLANNED,
        verbose_name=_('State'),
    )

    strategy_type = models.CharField(
        max_length=20,
        choices=CaRolloverStrategyType.choices,
        verbose_name=_('Strategy'),
        help_text=_('How the new Issuing CA is provisioned.'),
    )

    planned_at = models.DateTimeField(auto_now_add=True, verbose_name=_('Planned At'))
    started_at = models.DateTimeField(null=True, blank=True, verbose_name=_('Started At'))
    completed_at = models.DateTimeField(null=True, blank=True, verbose_name=_('Completed At'))

    transition_scheduled_at = models.DateTimeField(
        null=True,
        blank=True,
        verbose_name=_('Scheduled Transition Time'),
        help_text=_('When the rollover should automatically move from Preparation to Transition phase.'),
    )

    initiated_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        verbose_name=_('Initiated By'),
    )

    notes = models.TextField(blank=True, default='', verbose_name=_('Notes'))
    baseline_bundle_sequences = models.JSONField(
        default=dict,
        blank=True,
        verbose_name=_('Baseline Bundle Sequences'),
        help_text=_('Bundle sequence per trust domain when preparation started.'),
    )
    unmanaged_consumers_confirmed_at = models.DateTimeField(null=True, blank=True)
    unmanaged_consumers_confirmed_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='+',
    )
    emergency_removal_at = models.DateTimeField(null=True, blank=True)
    emergency_removal_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='+',
    )
    emergency_removal_reason = models.TextField(blank=True, default='')

    class Meta:
        """Meta options for CaRolloverModel."""

        ordering: ClassVar[list[str]] = ['-planned_at']
        verbose_name = _('CA Rollover')
        verbose_name_plural = _('CA Rollovers')
        constraints: ClassVar[list[models.BaseConstraint]] = [
            models.UniqueConstraint(
                fields=['old_issuing_ca'],
                condition=models.Q(state__in=['planned', 'awaiting_new_ca', 'preparation', 'transition']),
                name='unique_active_rollover_per_old_ca',
            ),
        ]

    def __str__(self) -> str:
        """Return human-readable representation."""
        new_ca_display = str(self.new_issuing_ca) if self.new_issuing_ca else _('(pending)')
        return f'{self.old_issuing_ca} → {new_ca_display} ({self.get_state_display()})'

    @property
    def is_active(self) -> bool:
        """Return True if the rollover is planned, awaiting, in preparation, or in transition."""
        return self.state in (
            CaRolloverState.PLANNED,
            CaRolloverState.AWAITING_NEW_CA,
            CaRolloverState.PREPARATION,
            CaRolloverState.TRANSITION,
        )

    @property
    def should_transition(self) -> bool:
        """Return True if the rollover is in PREPARATION and the scheduled transition time has passed."""
        if self.state != CaRolloverState.PREPARATION:
            return False
        if self.transition_scheduled_at is None:
            return False
        return timezone.now() >= self.transition_scheduled_at

    @transaction.atomic
    def start(self) -> None:
        """Transition from PLANNED to PREPARATION.

        :raises ValueError: If the rollover is not in PLANNED state or new CA is not set.
        """
        if self.state != CaRolloverState.PLANNED:
            msg = f'Cannot start rollover in state {self.get_state_display()}.'
            raise ValueError(msg)
        if self.new_issuing_ca is None:
            msg = 'Cannot start rollover without a new Issuing CA.'
            raise ValueError(msg)
        self.state = CaRolloverState.PREPARATION
        self.started_at = timezone.now()
        from pki.services.trust_bundle import publish_bundle  # noqa: PLC0415

        domains = list(self.old_issuing_ca.domains.select_for_update().order_by('pk'))
        self.baseline_bundle_sequences = {domain.unique_name: domain.margo_bundle_sequence for domain in domains}
        self.unmanaged_consumers_confirmed_at = None
        self.unmanaged_consumers_confirmed_by = None
        self.save(
            update_fields=[
                'state',
                'started_at',
                'baseline_bundle_sequences',
                'unmanaged_consumers_confirmed_at',
                'unmanaged_consumers_confirmed_by',
            ]
        )

        for domain in domains:
            if domain.bundle_available:
                publish_bundle(domain, preparing=True)

    def require_usable_replacement(self) -> None:
        """Ensure the replacement can accept enrollment at cutover."""
        replacement = self.new_issuing_ca
        if replacement is not None and replacement.is_active and replacement.credential is not None:
            certificate = replacement.credential.certificate
            if certificate is not None and certificate.certificate_status == certificate.CertificateStatus.OK:
                return
        msg = 'The replacement CA must be active and have a currently valid issuing certificate.'
        raise ValueError(msg)

    def transition_to_transition(self) -> None:
        """Transition from PREPARATION to TRANSITION.

        :raises ValueError: If the rollover is not in PREPARATION state.
        """
        if self.state != CaRolloverState.PREPARATION:
            msg = f'Cannot transition to TRANSITION state from {self.get_state_display()}.'
            raise ValueError(msg)
        self.require_usable_replacement()
        self.state = CaRolloverState.TRANSITION
        self.save(update_fields=['state'])

    def complete(self) -> None:
        """Transition from TRANSITION to COMPLETED.

        :raises ValueError: If the rollover is not in TRANSITION state.
        """
        if self.state != CaRolloverState.TRANSITION:
            msg = f'Cannot complete rollover in state {self.get_state_display()}.'
            raise ValueError(msg)
        self.require_usable_replacement()
        self.state = CaRolloverState.COMPLETED
        self.completed_at = timezone.now()
        self.save(update_fields=['state', 'completed_at'])

    def cancel(self) -> None:
        """Cancel the rollover from any active state.

        :raises ValueError: If the rollover is already completed or cancelled.
        """
        if self.state in (CaRolloverState.COMPLETED, CaRolloverState.CANCELLED):
            msg = f'Cannot cancel rollover in state {self.get_state_display()}.'
            raise ValueError(msg)
        self.state = CaRolloverState.CANCELLED
        self.save(update_fields=['state'])

    def missing_trustlist_devices(self) -> list[str]:
        """Return GDS Push devices in the old CA's domains without both TrustLists."""
        from devices.models import DeviceModel  # noqa: PLC0415

        devices = DeviceModel.objects.filter(
            domain__in=self.old_issuing_ca.domains.all(),
            device_type=DeviceModel.DeviceType.OPC_UA_GDS_PUSH,
        ).order_by('common_name')
        deployed = set(self.trustlist_deployments.values_list('device_id', flat=True))
        return [device.common_name for device in devices if device.pk not in deployed]

    def missing_certificate_devices(self) -> list[str]:
        """Return GDS Push devices without a verified replacement server certificate."""
        from devices.models import DeviceModel  # noqa: PLC0415

        devices = DeviceModel.objects.filter(
            domain__in=self.old_issuing_ca.domains.all(),
            device_type=DeviceModel.DeviceType.OPC_UA_GDS_PUSH,
        ).order_by('common_name')
        deployed = {
            deployment.device_id: deployment.certificate_replaced_at is not None
            for deployment in self.trustlist_deployments.all()
        }
        return [device.common_name for device in devices if not deployed.get(device.pk, False)]

    def schedule_transition_check(self, *, retry_at: datetime | None = None) -> None:
        """Schedule the automatic transition when a transition time is configured."""
        if self.state != CaRolloverState.PREPARATION:
            self.logger.debug('Rollover %s is not in PREPARATION state, skipping scheduling', self.id)
            return

        name = f'rollover_transition_check_{self.id}'
        Schedule.objects.filter(name__startswith=f'{name}_').delete()
        if self.transition_scheduled_at is None:
            Schedule.objects.filter(name=name).delete()
            return

        upsert_schedule(
            name=name,
            func='pki.tasks.check_rollover_transition',
            defaults={
                'args': (self.id,),
                'schedule_type': Schedule.ONCE,
                'next_run': retry_at or self.transition_scheduled_at,
            },
        )
        self.logger.info(
            'Scheduled automatic transition check for rollover %s at %s',
            self.id,
            retry_at or self.transition_scheduled_at,
        )
