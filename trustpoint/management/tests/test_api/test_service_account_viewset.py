# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Tests for the service account REST API."""

from __future__ import annotations

import pytest
from django.contrib.auth import get_user_model
from django.contrib.auth.hashers import check_password
from django.contrib.auth.models import Group, Permission
from django.urls import reverse
from rest_framework import status
from rest_framework.test import APIClient

from management.models import AuditLog
from users.models import ServiceAccountCredential

User = get_user_model()


@pytest.fixture
def api_client() -> APIClient:
    """Return an unauthenticated API client."""
    return APIClient()


@pytest.fixture
def service_role() -> Group:
    """Return a non-Admin role that a new service account may take."""
    role, _created = Group.objects.get_or_create(name='API Operator')
    return role


@pytest.fixture
def service_account_client() -> APIClient:
    """Return a client allowed to manage service accounts."""
    role, _created = Group.objects.get_or_create(name='Service Account Manager')
    role.permissions.add(Permission.objects.get(codename='manage_service_accounts'))
    user = User.objects.create_user(username='sa-manager', password='testpass123', role=role)  # noqa: S106
    client = APIClient()
    client.force_authenticate(user=user)
    return client


@pytest.mark.django_db
class TestServiceAccountApi:
    """An integration operator can provision and retire API credentials without the browser."""

    def test_create_returns_the_secret_once(self, service_account_client: APIClient, service_role: Group) -> None:
        """Creation returns a working client id and secret, and never stores the plaintext."""
        response = service_account_client.post(
            reverse('service-account-list'),
            {'username': 'reporting-bot', 'role': service_role.name},
            format='json',
        )

        assert response.status_code == status.HTTP_201_CREATED, response.data
        assert response['Cache-Control'] == 'no-store'
        credential = ServiceAccountCredential.objects.get(client_id=response.data['client_id'])
        assert credential.service_account.username == 'reporting-bot'
        assert credential.service_account.account_type == User.AccountType.SERVICE
        assert check_password(response.data['client_secret'], credential.hashed_secret)

        listing = service_account_client.get(reverse('service-account-list'))
        assert response.data['client_secret'] not in str(listing.data)

        assert AuditLog.objects.filter(
            operation_type=AuditLog.OperationType.SERVICE_ACCOUNT_CREATED,
            target_object_id=str(response.data['id']),
        ).exists()
        assert AuditLog.objects.filter(
            operation_type=AuditLog.OperationType.SERVICE_ACCOUNT_CREDENTIAL_ISSUED,
            details__client_id=response.data['client_id'],
        ).exists()

    def test_create_rejects_the_admin_role(self, service_account_client: APIClient) -> None:
        """A service account may never take the Admin role."""
        Group.objects.get_or_create(name='Admin')

        response = service_account_client.post(
            reverse('service-account-list'),
            {'username': 'root-bot', 'role': 'Admin'},
            format='json',
        )

        assert response.status_code == status.HTTP_400_BAD_REQUEST

    def test_issue_and_revoke_additional_credential(
        self, service_account_client: APIClient, service_role: Group
    ) -> None:
        """Rotation issues a second credential and revoking it deactivates only that one."""
        created = service_account_client.post(
            reverse('service-account-list'),
            {'username': 'rotation-bot', 'role': service_role.name},
            format='json',
        )
        account_id = created.data['id']
        url = reverse('service-account-credentials', args=[account_id])

        issued = service_account_client.post(url)

        assert issued.status_code == status.HTTP_201_CREATED
        assert issued.data['client_id'] != created.data['client_id']

        revoked = service_account_client.post(
            reverse(
                'service-account-revoke-credential',
                args=[account_id, ServiceAccountCredential.objects.get(client_id=issued.data['client_id']).pk],
            )
        )
        assert revoked.status_code == status.HTTP_200_OK
        assert revoked.data['is_active'] is False
        assert ServiceAccountCredential.objects.get(client_id=created.data['client_id']).is_active is True
        assert AuditLog.objects.filter(
            operation_type=AuditLog.OperationType.SERVICE_ACCOUNT_CREDENTIAL_REVOKED,
            details__client_id=issued.data['client_id'],
        ).exists()

    def test_create_requires_manage_service_accounts(self, api_client: APIClient, service_role: Group) -> None:
        """Provisioning credentials needs the dedicated permission, not just authentication."""
        role, _created = Group.objects.get_or_create(name='PlainOperator')
        user = User.objects.create_user(username='plain-operator', password='testpass123', role=role)  # noqa: S106
        api_client.force_authenticate(user=user)

        response = api_client.post(
            reverse('service-account-list'),
            {'username': 'sneaky-bot', 'role': service_role.name},
            format='json',
        )

        assert response.status_code == status.HTTP_403_FORBIDDEN
        assert not ServiceAccountCredential.objects.filter(service_account__username='sneaky-bot').exists()

    def test_delete_removes_account_and_credentials(
        self, service_account_client: APIClient, service_role: Group
    ) -> None:
        """Deleting an account drops its credentials so no stale secret keeps working."""
        created = service_account_client.post(
            reverse('service-account-list'),
            {'username': 'retired-bot', 'role': service_role.name},
            format='json',
        )

        response = service_account_client.delete(reverse('service-account-detail', args=[created.data['id']]))

        assert response.status_code == status.HTTP_204_NO_CONTENT
        assert not ServiceAccountCredential.objects.filter(service_account_id=created.data['id']).exists()
        audit = AuditLog.objects.get(operation_type=AuditLog.OperationType.SERVICE_ACCOUNT_DELETED)
        assert audit.target_object_id == str(created.data['id'])

    def test_requires_manage_service_accounts(self, api_client: APIClient) -> None:
        """Reading service accounts needs the dedicated permission."""
        role, _created = Group.objects.get_or_create(name='PlainOperator')
        user = User.objects.create_user(username='plain-operator', password='testpass123', role=role)  # noqa: S106
        api_client.force_authenticate(user=user)

        response = api_client.get(reverse('service-account-list'))

        assert response.status_code == status.HTTP_403_FORBIDDEN
