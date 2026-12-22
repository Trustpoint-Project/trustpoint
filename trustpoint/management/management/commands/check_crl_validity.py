# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Management command to check the validity of CRLs.

This module defines a Django management command that checks for missing,
expiring or expired Certificate Revocation Lists (CRLs). Missing or expiring
CRLs trigger a WARNING notification, while expired CRLs trigger a CRITICAL
notification. Notifications are created only if they do not already exist
for the given CRL and event.
"""

from __future__ import annotations

from datetime import timedelta
from typing import Any

from django.core.management.base import BaseCommand
from django.utils import timezone

from management.models import NotificationConfig, NotificationModel, NotificationStatus
from management.notifications import create_open_notification, resolve_notification
from pki.models import CaModel, CrlModel
from workflows2.integrations.management import emit_crl_expired


class Command(BaseCommand):
    """Management command to check for missing, expiring or expired CRLs.

    Missing or expiring CRLs trigger a WARNING notification, while expired CRLs trigger a CRITICAL notification.
    """

    help = 'Check for expiring or expired CRLs.'

    def handle(self, *args: Any, **kwargs: dict[str, Any]) -> None:  # noqa: ARG002
        """Entrypoint for the command.

        Args:
            *args: Additional positional arguments.
            **kwargs: Additional keyword arguments.
        """
        self._check_crl_validity()
        self.stdout.write(self.style.SUCCESS('CRL validity check completed.'))

    def _check_crl_validity(self) -> None:
        """Check for missing, expiring or expired CRLs.

        Missing CRLs: Active signing CAs with periodic generation enabled and no active CRL.
        Expiring CRLs: Within the configured warning threshold.
        Expired CRLs: Already past their ``next_update`` date.
        """
        config = NotificationConfig.get()
        current_time = timezone.now()
        expiring_threshold = current_time + timedelta(days=config.crl_expiry_warning_days)

        active_crls = list(CrlModel.objects.filter(is_active=True, next_update__isnull=False).select_related('ca'))
        active_crl_ca_ids = set(
            CrlModel.objects.filter(is_active=True, ca_id__isnull=False).values_list('ca_id', flat=True)
        )
        missing_cas = list(
            CaModel.objects.filter(is_active=True, crl_cycle_enabled=True)
            .exclude(
                ca_type__in=[
                    CaModel.CaTypeChoice.KEYLESS,
                    CaModel.CaTypeChoice.REMOTE_EST_RA,
                    CaModel.CaTypeChoice.REMOTE_CMP_RA,
                ]
            )
            .exclude(pk__in=active_crl_ca_ids)
        )

        new_status, _ = NotificationStatus.objects.get_or_create(status='NEW')

        from pki.models import DomainModel  # noqa: PLC0415

        ca_ids = {crl.ca_id for crl in active_crls if crl.ca_id is not None} | {ca.pk for ca in missing_cas}
        domains_by_ca: dict[int, list[DomainModel]] = {}
        for domain in DomainModel.objects.filter(issuing_ca_id__in=ca_ids).only('id', 'issuing_ca_id'):
            if domain.issuing_ca_id is not None:
                domains_by_ca.setdefault(domain.issuing_ca_id, []).append(domain)

        # One query for the whole sweep instead of one exists() per CRL and domain.
        existing: set[tuple[str, int | None, int | None]] = set(
            NotificationModel.objects.filter(event__startswith='CRL_')
            .exclude(statuses__status=NotificationStatus.StatusChoices.SOLVED)
            .values_list('event', 'issuing_ca_id', 'domain_id')
        )

        active_keys: set[tuple[str, int | None, int | None]] = set()
        for ca in missing_cas:
            active_keys.update(
                self._create_missing_notification(
                    ca=ca,
                    new_status=new_status,
                    existing=existing,
                    domains_by_ca=domains_by_ca,
                )
            )
        for crl in active_crls:
            next_update = crl.next_update
            if next_update is None:
                continue

            if next_update <= current_time:
                self._emit_crl_expired(crl)
                active_keys.update(
                    self._create_notification(
                        crl=crl,
                        event=f'CRL_EXPIRED_{crl.pk}',
                        notification_type=NotificationModel.NotificationTypes.CRITICAL,
                        message_type=NotificationModel.NotificationMessageType.CRL_EXPIRED,
                        new_status=new_status,
                        existing=existing,
                        domains_by_ca=domains_by_ca,
                    )
                )
            elif next_update <= expiring_threshold:
                active_keys.update(
                    self._create_notification(
                        crl=crl,
                        event=f'CRL_EXPIRING_{crl.pk}',
                        notification_type=NotificationModel.NotificationTypes.WARNING,
                        message_type=NotificationModel.NotificationMessageType.CRL_EXPIRING,
                        new_status=new_status,
                        existing=existing,
                        domains_by_ca=domains_by_ca,
                    )
                )

        open_notifications = NotificationModel.objects.filter(event__startswith='CRL_').exclude(
            statuses__status=NotificationStatus.StatusChoices.SOLVED
        )
        for notification in open_notifications.iterator():
            if (notification.event, notification.issuing_ca_id, notification.domain_id) not in active_keys:
                resolve_notification(notification)

    @staticmethod
    def _emit_crl_expired(crl: CrlModel) -> None:
        if crl.ca is not None:
            emit_crl_expired(crl.ca, crl)

    def _create_notification(  # noqa: PLR0913 - one call site builds the full notification
        self,
        crl: CrlModel,
        event: str,
        notification_type: str | NotificationModel.NotificationTypes,
        message_type: str | NotificationModel.NotificationMessageType,
        new_status: NotificationStatus,
        *,
        existing: set[tuple[str, int | None, int | None]],
        domains_by_ca: dict[int, list[Any]],
    ) -> set[tuple[str, int | None, int | None]]:
        """Create a notification for a CRL.

        Skips notification creation if one already exists for the given event.
        If the CRL's CA is associated with domains, creates a separate notification for each domain.
        Otherwise, creates a single notification without domain association.

        Args:
            crl: The CRL model instance.
            event: A unique event identifier for deduplication.
            notification_type: The notification severity level.
            message_type: The notification message type enum value.
            new_status: The NEW status instance to attach.
            existing: Event keys already present, loaded once by the caller.
            domains_by_ca: Domains grouped by issuing CA, loaded once by the caller.
        """
        ca_name = crl.ca.unique_name if crl.ca else 'Unknown CA'
        next_update_str = crl.next_update.strftime('%Y-%m-%d %H:%M:%S') if crl.next_update else 'N/A'
        return self._create_for_ca(
            ca=crl.ca,
            ca_id=crl.ca_id,
            event=event,
            notification_type=notification_type,
            message_type=message_type,
            message_data={'ca_name': ca_name, 'next_update': next_update_str},
            new_status=new_status,
            existing=existing,
            domains_by_ca=domains_by_ca,
        )

    def _create_missing_notification(
        self,
        ca: CaModel,
        new_status: NotificationStatus,
        *,
        existing: set[tuple[str, int | None, int | None]],
        domains_by_ca: dict[int, list[Any]],
    ) -> set[tuple[str, int | None, int | None]]:
        """Create a warning for an active signing CA without any active CRL."""
        return self._create_for_ca(
            ca=ca,
            ca_id=ca.pk,
            event=f'CRL_MISSING_{ca.pk}',
            notification_type=NotificationModel.NotificationTypes.WARNING,
            message_type=NotificationModel.NotificationMessageType.CRL_MISSING,
            message_data={'ca_name': ca.unique_name},
            new_status=new_status,
            existing=existing,
            domains_by_ca=domains_by_ca,
        )

    def _create_for_ca(  # noqa: PLR0913 - shared event payload for CRL checks
        self,
        *,
        ca: CaModel | None,
        ca_id: int | None,
        event: str,
        notification_type: str | NotificationModel.NotificationTypes,
        message_type: str | NotificationModel.NotificationMessageType,
        message_data: dict[str, Any],
        new_status: NotificationStatus,
        existing: set[tuple[str, int | None, int | None]],
        domains_by_ca: dict[int, list[Any]],
    ) -> set[tuple[str, int | None, int | None]]:
        """Deduplicate and create the CA or per-domain notification."""
        domains_using_ca = domains_by_ca.get(ca_id, []) if ca_id else []
        keys: set[tuple[str, int | None, int | None]] = set()
        for domain in domains_using_ca or [None]:
            key = (event, ca_id, domain.pk if domain is not None else None)
            keys.add(key)
            if key in existing:
                continue
            create_open_notification(
                identity={'event': event, 'issuing_ca': ca, 'domain': domain},
                new_status=new_status,
                created_at=timezone.now(),
                notification_source=NotificationModel.NotificationSource.ISSUING_CA,
                notification_type=notification_type,
                message_type=message_type,
                message_data=message_data,
            )
            existing.add(key)
        return keys
