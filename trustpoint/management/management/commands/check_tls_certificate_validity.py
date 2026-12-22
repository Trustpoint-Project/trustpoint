# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Management command to check the validity of the Trustpoint TLS server certificate.

This module defines a Django management command that checks whether the active
Trustpoint TLS server certificate is expiring soon or has already expired.
Expiring certificates trigger a WARNING notification, while expired certificates
trigger a CRITICAL notification.
"""

from __future__ import annotations

from datetime import timedelta
from typing import Any

from django.core.management.base import BaseCommand
from django.utils import timezone

from management.models import NotificationConfig, NotificationModel
from management.notifications import notify_operational_issue, resolve_operational_issue
from pki.models.truststore import ActiveTrustpointTlsServerCredentialModel
from workflows2.integrations.management import emit_tls_expired


class Command(BaseCommand):
    """Management command to check the Trustpoint TLS server certificate validity.

    Creates a WARNING notification if the certificate is expiring within the
    configured threshold, or a CRITICAL notification if it has already expired.
    """

    help = 'Check the validity of the active Trustpoint TLS server certificate.'

    def handle(self, *args: Any, **kwargs: dict[str, Any]) -> None:  # noqa: ARG002
        """Entrypoint for the command.

        Args:
            *args: Additional positional arguments.
            **kwargs: Additional keyword arguments.
        """
        self._check_tls_certificate_validity()
        self.stdout.write(self.style.SUCCESS('TLS server certificate validity check completed.'))

    @staticmethod
    def _resolve_all() -> None:
        """Clear both TLS validity alerts when the active certificate is healthy or absent."""
        resolve_operational_issue('TLS_CERT_EXPIRED')
        resolve_operational_issue('TLS_CERT_EXPIRING')

    def _check_tls_certificate_validity(self) -> None:
        """Check the active Trustpoint TLS server certificate for expiry.

        Uses the certificate expiry warning threshold from the notification configuration.
        """
        try:
            active_tls = ActiveTrustpointTlsServerCredentialModel.objects.select_related(
                'credential__certificate',
            ).get(id=1)
        except ActiveTrustpointTlsServerCredentialModel.DoesNotExist:
            self.stdout.write(self.style.WARNING('No active TLS server credential configured.'))
            return

        credential = active_tls.credential
        if credential is None:
            self.stdout.write(self.style.WARNING('Active TLS credential has no linked credential.'))
            self._resolve_all()
            return

        certificate = credential.certificate
        if certificate is None:
            self.stdout.write(self.style.WARNING('Active TLS credential has no linked certificate.'))
            self._resolve_all()
            return

        not_valid_after = certificate.not_valid_after
        if not_valid_after is None:
            self._resolve_all()
            return

        config = NotificationConfig.get()
        current_time = timezone.now()
        expiring_threshold = current_time + timedelta(days=config.cert_expiry_warning_days)

        if not_valid_after <= current_time:
            emit_tls_expired(credential)
            resolve_operational_issue('TLS_CERT_EXPIRING')
            self._create_notification(
                event='TLS_CERT_EXPIRED',
                notification_type=NotificationModel.NotificationTypes.CRITICAL,
                message_type=NotificationModel.NotificationMessageType.TLS_CERT_EXPIRED,
                not_valid_after=not_valid_after,
            )
        elif not_valid_after <= expiring_threshold:
            resolve_operational_issue('TLS_CERT_EXPIRED')
            self._create_notification(
                event='TLS_CERT_EXPIRING',
                notification_type=NotificationModel.NotificationTypes.WARNING,
                message_type=NotificationModel.NotificationMessageType.TLS_CERT_EXPIRING,
                not_valid_after=not_valid_after,
            )
        else:
            self._resolve_all()

    @staticmethod
    def _create_notification(
        event: str,
        notification_type: NotificationModel.NotificationTypes,
        message_type: NotificationModel.NotificationMessageType,
        not_valid_after: Any,
    ) -> None:
        """Open or refresh an alert for the current TLS server certificate."""
        notify_operational_issue(
            event,
            message_type,
            notification_type,
            {'not_valid_after': not_valid_after.strftime('%Y-%m-%d %H:%M:%S')},
        )
