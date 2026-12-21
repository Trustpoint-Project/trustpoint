# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Tests for the CRL validity notification sweep."""

from datetime import timedelta
from types import SimpleNamespace
from typing import Any
from unittest.mock import Mock, patch

import pytest
from django.utils import timezone

from management.management.commands.check_crl_validity import Command
from management.models import NotificationModel, NotificationStatus
from pki.models import CrlModel


def _crl() -> SimpleNamespace:
    return SimpleNamespace(
        pk=7,
        ca_id=3,
        ca=SimpleNamespace(unique_name='CA one'),
        next_update=timezone.now(),
    )


@pytest.mark.django_db
def test_existing_event_is_not_created_again() -> None:
    """The preloaded event set replaces a per-domain exists() query."""
    with patch('management.management.commands.check_crl_validity.NotificationModel.objects.create') as create:
        Command()._create_notification(
            crl=_crl(),
            event='CRL_EXPIRED_7',
            notification_type=NotificationModel.NotificationTypes.CRITICAL,
            message_type=NotificationModel.NotificationMessageType.CRL_EXPIRED,
            new_status=Mock(),
            existing={('CRL_EXPIRED_7', 3, None)},
            domains_by_ca={},
        )

    create.assert_not_called()


@pytest.mark.django_db
def test_missing_crl_creates_and_resolves_notification(issuing_ca_instance: dict[str, Any]) -> None:
    """An active signing CA with periodic generation and no CRL gets a warning that resolves after generation."""
    ca = issuing_ca_instance['issuing_ca']
    CrlModel.objects.filter(ca=ca).delete()
    type(ca).objects.filter(pk=ca.pk).update(crl_cycle_enabled=True)
    Command()._check_crl_validity()
    notification = NotificationModel.objects.get(event=f'CRL_MISSING_{ca.pk}')
    assert notification.issuing_ca_id == ca.pk
    assert notification.message_type == NotificationModel.NotificationMessageType.CRL_MISSING
    assert notification.statuses.filter(status=NotificationStatus.StatusChoices.NEW).exists()

    now = timezone.now()
    CrlModel.objects.create(
        ca=ca,
        crl_pem='test',
        this_update=now,
        next_update=now + timedelta(days=30),
        is_active=True,
    )
    Command()._check_crl_validity()
    notification.refresh_from_db()
    assert notification.statuses.filter(status=NotificationStatus.StatusChoices.SOLVED).exists()
