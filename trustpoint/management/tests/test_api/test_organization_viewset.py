# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Tests for the organization REST API."""

from __future__ import annotations

import pytest
from unittest.mock import patch
from django.contrib.auth import get_user_model
from django.contrib.auth.models import Group, Permission
from django.urls import reverse
from rest_framework import status
from rest_framework.test import APIClient

from management.models import AuditLog, OrganizationModel

User = get_user_model()


@pytest.fixture
def api_client() -> APIClient:
    """Return an unauthenticated API client."""
    return APIClient()


@pytest.fixture
def superuser_client() -> APIClient:
    """Return a client authenticated as a superuser."""
    user = User.objects.create_superuser(username='org-admin', password='testpass123')  # noqa: S106
    client = APIClient()
    client.force_authenticate(user=user)
    return client


@pytest.mark.django_db
class TestOrganizationApi:
    """Organizations can be provisioned with the certificate subject attributes they carry."""

    def test_create_updates_and_audits(self, superuser_client: APIClient) -> None:
        """Creating an organization stores its subject fields and writes an audit entry."""
        response = superuser_client.post(
            reverse('organization-list'),
            {
                'name': 'Example GmbH',
                'organization': 'Example GmbH',
                'organization_unit': 'Industrial Security',
                'country': 'DE',
                'locality': 'Freudenstadt',
            },
            format='json',
        )

        assert response.status_code == status.HTTP_201_CREATED, response.data
        organization = OrganizationModel.objects.get(pk=response.data['id'])
        assert organization.organization_unit == 'Industrial Security'
        assert AuditLog.objects.filter(
            operation_type=AuditLog.OperationType.ORGANIZATION_UPDATED,
            target_object_id=str(organization.pk),
            details__action='created',
        ).exists()

    def test_update_and_delete(self, superuser_client: APIClient) -> None:
        """An organization can be renamed and removed; nothing cascades."""
        organization = OrganizationModel.objects.create(name='Old Name', organization='Old Name')

        updated = superuser_client.patch(
            reverse('organization-detail', args=[organization.pk]), {'name': 'New Name'}, format='json'
        )
        deleted = superuser_client.delete(reverse('organization-detail', args=[organization.pk]))

        assert updated.status_code == status.HTTP_200_OK
        assert updated.data['name'] == 'New Name'
        assert deleted.status_code == status.HTTP_204_NO_CONTENT
        assert not OrganizationModel.objects.filter(pk=organization.pk).exists()
        assert AuditLog.objects.filter(target_object_id=str(organization.pk), details__action='updated').exists()
        assert AuditLog.objects.filter(target_object_id=str(organization.pk), details__action='deleted').exists()

    def test_requires_superuser(self, api_client: APIClient) -> None:
        """The browser pages require a superuser; the API does too."""
        role, _created = Group.objects.get_or_create(name='Organization Manager')
        role.permissions.add(Permission.objects.get(codename='manage_organizations'))
        user = User.objects.create_user(username='org-manager', password='testpass123', role=role)  # noqa: S106
        api_client.force_authenticate(user=user)

        response = api_client.get(reverse('organization-list'))

        assert response.status_code == status.HTTP_403_FORBIDDEN


@pytest.mark.django_db
def test_audit_failure_rolls_back_the_organization(superuser_client: APIClient) -> None:
    """A failed audit append must not leave an unaudited organisation behind."""
    superuser_client.raise_request_exception = False

    with patch('management.views.organization_api.AuditLog.create_entry', side_effect=RuntimeError('audit down')):
        response = superuser_client.post(
            reverse('organization-list'),
            {'name': 'Lost GmbH', 'organization': 'Lost GmbH'},
            format='json',
        )

    assert response.status_code == 500
    assert not OrganizationModel.objects.filter(name='Lost GmbH').exists()
