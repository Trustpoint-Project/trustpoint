# Copyright (c) 2024 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Management command to check the validity of Issuing CAs."""

from __future__ import annotations

from datetime import timedelta
from typing import Any

from django.core.management.base import BaseCommand
from django.utils import timezone

from management.models import NotificationConfig, NotificationModel, NotificationStatus
from management.notifications import resolve_notification
from pki.models import CaModel


class Command(BaseCommand):
    """A Django management command to check for expiring or expired issuing CAs.

    This command identifies Issuing Certificate Authorities (CAs) with certificates
    that are either expiring or expired and generates appropriate notifications for
    them in the system.
    """

    help = 'Check for expiring or expired issuing CAs.'

    def handle(self, *args: Any, **kwargs: dict[str, Any]) -> None:  # noqa: ARG002
        """Entrypoint for the command.

        Args:
            *args: Additional positional arguments.
            **kwargs: Additional keyword arguments.
        """
        self._check_issuing_ca_validity()
        self.stdout.write(self.style.SUCCESS('Issuing CA validity check completed.'))

    def _check_issuing_ca_validity(self) -> None:
        """Task to check for both expiring and expired Issuing CAs.

        Expiring CAs trigger a WARNING notification, while expired CAs trigger a CRITICAL notification.
        """
        config = NotificationConfig.get()
        expiring_threshold = timezone.now() + timedelta(days=config.issuing_ca_expiry_warning_days)
        current_time = timezone.now()

        active_cas = CaModel.objects.filter(is_active=True, ca_role=CaModel.CaRole.ISSUING)
        expiring_cas = active_cas.filter(
            credential__certificate__not_valid_after__lte=expiring_threshold,
            credential__certificate__not_valid_after__gt=current_time,
        )

        expired_cas = active_cas.filter(credential__certificate__not_valid_after__lte=current_time)

        new_status, _ = NotificationStatus.objects.get_or_create(status='NEW')
        active: set[tuple[str, int, int | None]] = set()

        # Handle expiring Issuing CAs
        for ca in expiring_cas:
            active |= self._create_notification(
                issuing_ca=ca,
                event='ISSUING_CA_EXPIRING',
                notification_type=NotificationModel.NotificationTypes.WARNING,
                message_type=NotificationModel.NotificationMessageType.ISSUING_CA_EXPIRING,
                new_status=new_status,
            )

        # Handle expired Issuing CAs
        for ca in expired_cas:
            active |= self._create_notification(
                issuing_ca=ca,
                event='ISSUING_CA_EXPIRED',
                notification_type=NotificationModel.NotificationTypes.CRITICAL,
                message_type=NotificationModel.NotificationMessageType.ISSUING_CA_EXPIRED,
                new_status=new_status,
            )

        self._resolve_stale(active)

    @staticmethod
    def _resolve_stale(active: set[tuple[str, int, int | None]]) -> None:
        """Resolve CA validity alerts whose CA, domain or state no longer applies."""
        open_notifications = NotificationModel.objects.filter(
            event__in={'ISSUING_CA_EXPIRING', 'ISSUING_CA_EXPIRED'}
        ).exclude(statuses__status=NotificationStatus.StatusChoices.SOLVED)
        for notification in open_notifications:
            key = (notification.event, notification.issuing_ca_id, notification.domain_id)
            if key not in active:
                resolve_notification(notification)

    def _create_notification(
        self,
        issuing_ca: CaModel,
        event: str,
        notification_type: str | NotificationModel.NotificationTypes,
        message_type: str | NotificationModel.NotificationMessageType,
        new_status: NotificationStatus,
    ) -> set[tuple[str, int, int | None]]:
        """Helper function to create a notification for an Issuing CA.

        Skips notification creation if one already exists for the given event and Issuing CA.
        If the CA is associated with domains, creates a separate notification for each domain.
        Otherwise, creates a single notification without domain association.
        """
        from pki.models import DomainModel  # noqa: PLC0415

        keys: set[tuple[str, int, int | None]] = set()
        if issuing_ca.credential is None:
            return keys

        message_data = {
            'unique_name': issuing_ca.unique_name,
            'not_valid_after': issuing_ca.credential.get_certificate().not_valid_after.strftime('%Y-%m-%d %H:%M:%S'),
        }

        domains_using_ca = DomainModel.objects.filter(issuing_ca=issuing_ca)

        if domains_using_ca.exists():
            for domain in domains_using_ca:
                keys.add((event, issuing_ca.pk, domain.pk))
                if not (
                    NotificationModel.objects.filter(event=event, issuing_ca=issuing_ca, domain=domain)
                    .exclude(statuses__status=NotificationStatus.StatusChoices.SOLVED)
                    .exists()
                ):
                    notification = NotificationModel.objects.create(
                        domain=domain,
                        issuing_ca=issuing_ca,
                        created_at=timezone.now(),
                        notification_source=NotificationModel.NotificationSource.ISSUING_CA,
                        notification_type=notification_type,
                        message_type=message_type,
                        event=event,
                        message_data=message_data,
                    )
                    notification.statuses.add(new_status)
        else:
            keys.add((event, issuing_ca.pk, None))
            if not (
                NotificationModel.objects.filter(event=event, issuing_ca=issuing_ca, domain__isnull=True)
                .exclude(statuses__status=NotificationStatus.StatusChoices.SOLVED)
                .exists()
            ):
                notification = NotificationModel.objects.create(
                    issuing_ca=issuing_ca,
                    created_at=timezone.now(),
                    notification_source=NotificationModel.NotificationSource.ISSUING_CA,
                    notification_type=notification_type,
                    message_type=message_type,
                    event=event,
                    message_data=message_data,
                )
                notification.statuses.add(new_status)
        return keys
