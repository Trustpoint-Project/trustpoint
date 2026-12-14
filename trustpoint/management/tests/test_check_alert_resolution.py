# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Alert sweeps must clear notifications once the condition no longer applies."""

from __future__ import annotations

from typing import Any

import pytest
from django.utils import timezone

from management.management.commands.check_issuing_ca_validity import Command as IssuingCaCommand
from management.models import NotificationModel, NotificationStatus
from management.notifications import resolve_absent_object_notifications, resolve_stale_events


def _notification(event: str, **fields: Any) -> NotificationModel:
    notification = NotificationModel.objects.create(
        event=event,
        notification_source=NotificationModel.NotificationSource.SYSTEM,
        notification_type=NotificationModel.NotificationTypes.WARNING,
        message_type=NotificationModel.NotificationMessageType.CERT_EXPIRING,
        created_at=timezone.now(),
        **fields,
    )
    notification.statuses.add(NotificationStatus.objects.get_or_create(status='NEW')[0])
    return notification


def _is_solved(notification: NotificationModel) -> bool:
    return notification.statuses.filter(status=NotificationStatus.StatusChoices.SOLVED).exists()


@pytest.mark.django_db
def test_stale_event_is_resolved_and_active_event_kept() -> None:
    """A renewed CRL clears the old alert; the current one stays open."""
    stale = _notification('CRL_EXPIRED_7')
    active = _notification('CRL_EXPIRING_8')

    resolve_stale_events(prefix='CRL_', active_events={'CRL_EXPIRING_8'})

    assert _is_solved(stale)
    assert not _is_solved(active)


@pytest.mark.django_db
def test_object_event_is_resolved_when_the_object_leaves_the_set(device_instance: dict[str, Any]) -> None:
    """A device that is no longer pending must not keep an open alert."""
    device = device_instance['device']
    notification = _notification('DEVICE_NOT_ONBOARDED', device=device)

    resolve_absent_object_notifications(event='DEVICE_NOT_ONBOARDED', field='device', keep_ids=set())

    assert _is_solved(notification)


@pytest.mark.django_db
def test_issuing_ca_alert_follows_the_ca_state(issuing_ca_instance: dict[str, Any]) -> None:
    """The CA sweep keeps a current pair and resolves pairs that disappeared."""
    ca = issuing_ca_instance['issuing_ca']
    keep = _notification('ISSUING_CA_EXPIRING', issuing_ca=ca)
    remove = _notification('ISSUING_CA_EXPIRED', issuing_ca=ca)

    IssuingCaCommand._resolve_stale({('ISSUING_CA_EXPIRING', ca.pk, None)})  # noqa: SLF001

    assert not _is_solved(keep)
    assert _is_solved(remove)
