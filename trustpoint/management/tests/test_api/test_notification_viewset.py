# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Tests for the notification REST API."""

from __future__ import annotations

import pytest
from django.contrib.auth import get_user_model
from django.contrib.auth.models import Group, Permission
from django.urls import reverse
from rest_framework import status
from rest_framework.test import APIClient

from management.models import NotificationMessageModel, NotificationModel, NotificationStatus

User = get_user_model()


@pytest.fixture
def api_client() -> APIClient:
    """Return an unauthenticated API client."""
    return APIClient()


@pytest.fixture
def notification() -> NotificationModel:
    """Return one unread custom notification."""
    message = NotificationMessageModel.objects.create(
        short_description='Backup is overdue',
        long_description='No database backup was written for three days.',
    )
    notification = NotificationModel.objects.create(
        notification_type=NotificationModel.NotificationTypes.WARNING,
        notification_source=NotificationModel.NotificationSource.SYSTEM,
        message_type=NotificationModel.NotificationMessageType.CUSTOM,
        message=message,
    )
    notification.statuses.add(NotificationStatus.objects.get_or_create(status=NotificationStatus.StatusChoices.NEW)[0])
    return notification


@pytest.fixture
def notification_client() -> APIClient:
    """Return a client allowed to manage notifications."""
    role, _created = Group.objects.get_or_create(name='NotificationManager')
    role.permissions.add(Permission.objects.get(codename='manage_notifications'))
    user = User.objects.create_user(username='notification-manager', password='testpass123', role=role)  # noqa: S106
    client = APIClient()
    client.force_authenticate(user=user)
    return client


@pytest.mark.django_db
class TestNotificationApi:
    """A monitoring integration can read alerts and acknowledge them over REST."""

    def test_requires_manage_notifications(self, api_client: APIClient, notification: NotificationModel) -> None:
        """Authentication alone is not enough to read operational alerts."""
        role, _created = Group.objects.get_or_create(name='PlainViewer')
        user = User.objects.create_user(username='plain-viewer', password='testpass123', role=role)  # noqa: S106
        api_client.force_authenticate(user=user)

        response = api_client.get(reverse('notification-list'))

        assert response.status_code == status.HTTP_403_FORBIDDEN

    def test_list_renders_message_and_state(
        self, notification_client: APIClient, notification: NotificationModel
    ) -> None:
        """The list exposes the rendered message rather than raw status codes."""
        response = notification_client.get(reverse('notification-list'))

        assert response.status_code == status.HTTP_200_OK
        entry = next(item for item in response.data['results'] if item['id'] == notification.pk)
        assert entry['title'] == 'Backup is overdue'
        assert entry['type_display'] == 'WARNING'
        assert entry['is_read'] is False
        assert entry['statuses'] == ['NEW']

    def test_mark_read_is_idempotent(self, notification_client: APIClient, notification: NotificationModel) -> None:
        """Clearing the NEW status twice keeps the notification read."""
        url = reverse('notification-mark-read', args=[notification.pk])

        first = notification_client.post(url)
        second = notification_client.post(url)

        assert first.status_code == status.HTTP_200_OK
        assert second.data['is_read'] is True
        assert 'NEW' not in second.data['statuses']

    def test_filters_unread_and_unsolved(self, notification_client: APIClient, notification: NotificationModel) -> None:
        """An alerting integration can ask for what still needs attention."""
        unread = notification_client.get(reverse('notification-list'), {'is_read': 'false', 'is_solved': 'false'})

        assert [item['id'] for item in unread.data['results']] == [notification.pk]

        notification_client.post(reverse('notification-mark-read', args=[notification.pk]))
        notification_client.post(reverse('notification-mark-solved', args=[notification.pk]))
        assert notification_client.get(reverse('notification-list'), {'is_read': 'false'}).data['results'] == []
        assert (
            notification_client.get(reverse('notification-list'), {'is_solved': 'true'}).data['results'][0]['id']
            == notification.pk
        )

    def test_mark_solved_sets_solved_status(
        self, notification_client: APIClient, notification: NotificationModel
    ) -> None:
        """An operator can close an alert without opening the browser."""
        response = notification_client.post(reverse('notification-mark-solved', args=[notification.pk]))

        assert response.status_code == status.HTTP_200_OK
        assert response.data['is_solved'] is True
        assert 'SOLV' in response.data['statuses']
