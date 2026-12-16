# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Runtime adapters for workflow side effects."""

from __future__ import annotations

from contextlib import suppress
from dataclasses import dataclass
from typing import Any, ClassVar, Protocol

from django.conf import settings
from django.core.mail import EmailMultiAlternatives
from django.db import transaction

from management.models import NotificationMessageModel, NotificationModel, NotificationStatus
from management.models.email import SmtpEmailConfig
from util.http import RequestsWebhookAdapter, WebhookResponse

__all__ = [
    'NotificationCreateRequest',
    'RequestsWebhookAdapter',
    'WebhookAdapter',
    'WebhookResponse',
]


@dataclass(frozen=True)
class NotificationCreateRequest:
    """Inputs required to create one Trustpoint notification."""

    severity: str
    source: str
    short: str
    long: str
    initial_status: str
    event: str
    related: dict[str, Any]


class EmailAdapter(Protocol):
    """Protocol for email-sending backends."""

    def send(
        self,
        *,
        to: list[str],
        cc: list[str],
        bcc: list[str],
        subject: str,
        body: str,
    ) -> None:
        """Send one email message."""
        ...


class NotificationAdapter(Protocol):
    """Protocol for Trustpoint notification backends."""

    def create(self, request: NotificationCreateRequest) -> dict[str, Any]:
        """Create one Trustpoint notification and return adapter output."""


class WebhookAdapter(Protocol):
    """Protocol for webhook HTTP backends."""

    def request(
        self,
        *,
        method: str,
        url: str,
        headers: dict[str, str],
        body: Any,
        timeout_seconds: int,
    ) -> WebhookResponse:
        """Execute one webhook request and return a normalized response."""
        ...


class DjangoEmailAdapter:
    """Send email through Django's configured email backend."""

    def __init__(self, *, default_from_email: str | None = None) -> None:
        """Initialize the adapter with an optional default sender address."""
        self.default_from_email = default_from_email

    def send(
        self,
        *,
        to: list[str],
        cc: list[str],
        bcc: list[str],
        subject: str,
        body: str,
    ) -> None:
        """Send one email message."""
        if not to:
            error_msg = 'email.to must not be empty'
            raise ValueError(error_msg)

        smtp_config = None
        with suppress(Exception):
            smtp_config = SmtpEmailConfig.get_existing()
        sender = smtp_config.default_from_email if smtp_config else getattr(settings, 'DEFAULT_FROM_EMAIL', None)
        email_message = EmailMultiAlternatives(
            subject=subject,
            body=body,
            from_email=self.default_from_email or sender,
            to=to,
            cc=cc,
            bcc=bcc,
        )
        if smtp_config is None:
            email_message.send(using='default')
        else:
            smtp_config.send_messages([email_message])


class DjangoNotificationAdapter:
    """Create notifications through Trustpoint's management notification models."""

    SEVERITY_MAP: ClassVar[dict[str, str]] = {
        'setup': 'SET',
        'info': 'INF',
        'warning': 'WAR',
        'critical': 'CRI',
    }
    SOURCE_MAP: ClassVar[dict[str, str]] = {
        'system': 'S',
        'domain': 'D',
        'device': 'E',
        'issuing_ca': 'I',
        'certificate': 'C',
    }
    STATUS_MAP: ClassVar[dict[str, str]] = {
        'new': 'NEW',
        'confirmed': 'CONF',
        'in_progress': 'PROG',
        'solved': 'SOLV',
        'not_solved': 'NOSOL',
        'escalated': 'ESC',
        'suspended': 'SUS',
        'rejected': 'REJ',
        'deleted': 'DEL',
        'closed': 'CLO',
        'acknowledged': 'ACK',
        'failed': 'FAIL',
        'expired': 'EXP',
        'pending': 'PEND',
    }

    @staticmethod
    def _optional_int(value: Any, *, field: str) -> int | None:
        if value in (None, ''):
            return None
        if isinstance(value, bool):
            error_msg = f'notification.related.{field} must be an integer id'
            raise TypeError(error_msg)
        if isinstance(value, int):
            return value
        if isinstance(value, str) and value.strip().isdigit():
            return int(value.strip())
        error_msg = f'notification.related.{field} must be an integer id'
        raise TypeError(error_msg)

    def create(self, request: NotificationCreateRequest) -> dict[str, Any]:
        """Create one custom Trustpoint notification."""
        notification_type = self.SEVERITY_MAP.get(request.severity)
        notification_source = self.SOURCE_MAP.get(request.source)
        status_code = self.STATUS_MAP.get(request.initial_status)
        if not notification_type:
            error_msg = f'Unsupported notification severity: {request.severity}'
            raise ValueError(error_msg)
        if not notification_source:
            error_msg = f'Unsupported notification source: {request.source}'
            raise ValueError(error_msg)
        if not status_code:
            error_msg = f'Unsupported notification status: {request.initial_status}'
            raise ValueError(error_msg)

        device_id = self._optional_int(request.related.get('device_id'), field='device_id')
        domain_id = self._optional_int(request.related.get('domain_id'), field='domain_id')
        certificate_id = self._optional_int(request.related.get('certificate_id'), field='certificate_id')
        issuing_ca_id = self._optional_int(request.related.get('issuing_ca_id'), field='issuing_ca_id')
        self._validate_related_ids(
            device_id=device_id,
            domain_id=domain_id,
            certificate_id=certificate_id,
            issuing_ca_id=issuing_ca_id,
        )

        with transaction.atomic():
            message = NotificationMessageModel.objects.create(
                short_description=request.short,
                long_description=request.long or 'No description provided',
            )
            notification = NotificationModel.objects.create(
                notification_type=notification_type,
                notification_source=notification_source,
                message_type=NotificationModel.NotificationMessageType.CUSTOM,
                message=message,
                event=request.event,
                device_id=device_id,
                domain_id=domain_id,
                certificate_id=certificate_id,
                issuing_ca_id=issuing_ca_id,
            )
            status, _ = NotificationStatus.objects.get_or_create(status=status_code)
            notification.statuses.add(status)

        return {
            'notification_id': str(notification.id),
            'message_id': str(message.id),
            'status': status_code,
        }

    @staticmethod
    def _validate_related_ids(
        *,
        device_id: int | None,
        domain_id: int | None,
        certificate_id: int | None,
        issuing_ca_id: int | None,
    ) -> None:
        """Reject missing related references before creating notification rows."""
        from devices.models import DeviceModel  # noqa: PLC0415
        from pki.models import CaModel, CertificateModel, DomainModel  # noqa: PLC0415

        for field, value, model in (
            ('device_id', device_id, DeviceModel),
            ('domain_id', domain_id, DomainModel),
            ('certificate_id', certificate_id, CertificateModel),
            ('issuing_ca_id', issuing_ca_id, CaModel),
        ):
            if value is not None and not model.objects.filter(pk=value).exists():
                error_msg = f'notification.related.{field} does not reference an existing record'
                raise ValueError(error_msg)
