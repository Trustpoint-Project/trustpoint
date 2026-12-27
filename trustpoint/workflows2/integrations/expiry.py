# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Keep expiry workflows running when the notification cycle is off."""

from __future__ import annotations

from datetime import timedelta
from typing import TYPE_CHECKING, Any

from django.conf import settings
from django.db import DatabaseError
from django.db.models import Q
from django.db.models.signals import post_delete, post_migrate, post_save
from django.dispatch import receiver
from django.utils import timezone
from django_q.models import Schedule

from management.models import NotificationConfig
from pki.models import CertificateModel, CrlModel
from pki.models.truststore import ActiveTrustpointTlsServerCredentialModel
from util.scheduling import upsert_schedule
from workflows2.events.triggers import Triggers
from workflows2.integrations.certificates import (
    emit_certificate_expiring_for_certificate,
    filter_unemitted_expiring,
)
from workflows2.integrations.management import emit_crl_expired, emit_tls_expired
from workflows2.models import Workflow2Definition

if TYPE_CHECKING:
    from django.db.models import QuerySet

_EXPIRY_TRIGGERS = (Triggers.CERTIFICATE_EXPIRING, Triggers.CA_CRL_EXPIRED, Triggers.TLS_EXPIRED)
_SCHEDULE = 'workflow_expiry_check'


def monitored_certificates() -> QuerySet[CertificateModel]:
    """Share the notification sweep's exclusions for revoked, CA and active TLS certificates."""
    return CertificateModel.objects.filter(revoked_certificate__isnull=True).exclude(
        Q(credential__issuing_ca__isnull=False) | Q(credential__activetrustpointtlsservercredentialmodel__isnull=False)
    )


def _enabled_triggers() -> set[str]:
    return set(
        Workflow2Definition.objects.filter(enabled=True, trigger_on__in=_EXPIRY_TRIGGERS).values_list(
            'trigger_on', flat=True
        )
    )


@receiver(post_save, sender=Workflow2Definition)
@receiver(post_delete, sender=Workflow2Definition)
def sync_expiry_schedule(sender: Any, **_kwargs: Any) -> None:  # noqa: ARG001
    """Keep one recurring Django-Q task while any expiry workflow is enabled."""
    if not _enabled_triggers():
        Schedule.objects.filter(name=_SCHEDULE).delete()
    elif not Schedule.objects.filter(name=_SCHEDULE).exists():
        upsert_schedule(
            name=_SCHEDULE,
            func='workflows2.integrations.expiry.check_workflow_expiry',
            defaults={'schedule_type': Schedule.MINUTES, 'minutes': 5, 'repeats': -1, 'next_run': timezone.now()},
        )


@receiver(post_migrate)
def restore_expiry_schedule(sender: Any, **kwargs: Any) -> None:
    """Recover schedules for existing definitions on operational upgrades."""
    if sender.label != 'workflows2' or settings.TRUSTPOINT_IS_BOOTSTRAP:
        return
    registry = kwargs.get('apps')
    if registry is None:
        return
    try:
        registry.get_model('workflows2', 'Workflow2Definition')
        registry.get_model('django_q', 'Schedule')
    except LookupError:
        return  # A partial migration may not yet include both tables.
    try:
        sync_expiry_schedule(sender)
    except DatabaseError:
        # A partial migration may have the models registered before their tables exist.
        return


def check_workflow_expiry() -> None:
    """Dispatch only subscribed events without creating or resolving notification records."""
    triggers = _enabled_triggers()
    if not triggers:
        return
    config = NotificationConfig.get()
    if config.enabled and config.notification_cycle_enabled:
        return
    now = timezone.now()
    if Triggers.CERTIFICATE_EXPIRING in triggers:
        threshold = now + timedelta(days=config.cert_expiry_warning_days)
        expiring = monitored_certificates().filter(not_valid_after__gt=now, not_valid_after__lte=threshold)
        for cert in filter_unemitted_expiring(expiring):
            emit_certificate_expiring_for_certificate(cert)
    if Triggers.CA_CRL_EXPIRED in triggers:
        expired = CrlModel.objects.filter(is_active=True, ca__isnull=False, next_update__lte=now)
        for crl in expired.select_related('ca').iterator():
            if crl.ca is not None:
                emit_crl_expired(crl.ca, crl)
    if Triggers.TLS_EXPIRED in triggers:
        active = (
            ActiveTrustpointTlsServerCredentialModel.objects.select_related('credential__certificate')
            .filter(pk=1, credential__certificate__not_valid_after__lte=now)
            .first()
        )
        if active and active.credential:
            emit_tls_expired(active.credential)
