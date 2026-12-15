# Copyright (c) 2024 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Management command to check for not onboarded devices."""

from __future__ import annotations

from typing import Any

from django.core.management.base import BaseCommand
from django.utils import timezone

from devices.models import DeviceModel
from management.models import NotificationModel, NotificationStatus
from management.notifications import resolve_absent_object_notifications
from onboarding.models import OnboardingStatus


class Command(BaseCommand):
    """Management command to check for devices not onboarded.

    This command identifies devices that have not been onboarded (status: `NO_ONBOARDING`)
    and generates informational notifications for each device. If a notification for
    a specific device already exists, it will be skipped.
    """

    help = 'Check for devices not onboarded.'

    def handle(self, *args: Any, **kwargs: dict[str, Any]) -> None:  # noqa: ARG002
        """Entrypoint for the command.

        Args:
            *args: Additional positional arguments.
            **kwargs: Additional keyword arguments.
        """
        self._check_non_onboarded_devices()
        self.stdout.write(self.style.SUCCESS('Non-onboarded devices check completed.'))

    def _check_non_onboarded_devices(self) -> None:
        """Task to create an info notification if a device is not onboarded."""
        new_status, _ = NotificationStatus.objects.get_or_create(status='NEW')
        non_onboarded_devices = DeviceModel.objects.filter(
            onboarding_config__onboarding_status=OnboardingStatus.PENDING
        ).select_related('domain')

        pending_device_ids: set[int] = set()
        for device in non_onboarded_devices:
            pending_device_ids.add(device.pk)
            if not (
                NotificationModel.objects.filter(event='DEVICE_NOT_ONBOARDED', device=device)
                .exclude(statuses__status=NotificationStatus.StatusChoices.SOLVED)
                .exists()
            ):
                device_name = device.common_name
                unique_name = device.domain.unique_name if device.domain is not None else ''

                message_data = {'device': device_name, 'domain': unique_name}

                notification = NotificationModel.objects.create(
                    domain=device.domain,
                    device=device,
                    created_at=timezone.now(),
                    notification_source=NotificationModel.NotificationSource.DEVICE,
                    notification_type=NotificationModel.NotificationTypes.INFO,
                    message_type=NotificationModel.NotificationMessageType.DEVICE_NOT_ONBOARDED,
                    event='DEVICE_NOT_ONBOARDED',
                    message_data=message_data,
                )
                notification.statuses.add(new_status)

        resolve_absent_object_notifications(event='DEVICE_NOT_ONBOARDED', field='device', keep_ids=pending_device_ids)
