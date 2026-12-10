# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Tests for the issued-credential REST API."""

from __future__ import annotations

from typing import Any

import pytest
from django.contrib.auth import get_user_model
from django.contrib.auth.models import Group, Permission
from django.urls import reverse
from rest_framework import status
from rest_framework.test import APIClient

from devices.models import DeviceModel
from pki.models import IssuedCredentialModel, RevokedCertificateModel
from pki.services.revocation import revoke_certificate
from pki.tests.credential_helpers import issue_test_credential

User = get_user_model()


@pytest.fixture
def api_client() -> APIClient:
    """Return an unauthenticated API client."""
    return APIClient()


@pytest.fixture
def credential(device_instance_onboarding: dict[str, Any]) -> IssuedCredentialModel:
    """Issue one real application credential for the shared test device."""
    device: DeviceModel = device_instance_onboarding['device']
    return issue_test_credential(device, 'tls_client')


@pytest.fixture
def reader_client() -> APIClient:
    """Return an authenticated client."""
    role, _created = Group.objects.get_or_create(name='Device Reader')
    role.permissions.add(Permission.objects.get(codename='manage_devices'))
    user = User.objects.create_user(username='credential-reader', password='testpass123', role=role)  # noqa: S106
    client = APIClient()
    client.force_authenticate(user=user)
    return client


@pytest.mark.django_db
class TestCredentialApi:
    """Issued credentials are discoverable over REST so their ids can be used for revocation."""

    def test_list_reports_certificate_state(
        self,
        reader_client: APIClient,
        credential: IssuedCredentialModel,
        device_instance_onboarding: dict[str, Any],
        django_assert_max_num_queries,
    ) -> None:
        """The list carries the certificate summary, including its state, without a query per row."""
        issue_test_credential(device_instance_onboarding['device'], 'tls_client', common_name='Second Credential')

        with django_assert_max_num_queries(6):
            response = reader_client.get(reverse('credential-list'))

        assert response.status_code == status.HTTP_200_OK
        assert len(response.data['results']) == 2
        entry = next(item for item in response.data['results'] if item['id'] == credential.pk)
        certificate = entry['certificate']
        assert certificate['id'] == credential.credential.certificate_id
        assert certificate['certificate_status'] == 'OK'
        assert certificate['revocation'] is None
        assert entry['device'] == credential.device_id

    def test_revoked_credential_reports_the_revocation(
        self, reader_client: APIClient, credential: IssuedCredentialModel
    ) -> None:
        """A revoked certificate is visible as revoked, with its reason and time."""
        revoke_certificate(
            credential.credential.certificate_or_error,
            reason=RevokedCertificateModel.ReasonCode.KEY_COMPROMISE,
            ca=credential.domain.issuing_ca if credential.domain else None,
        )

        response = reader_client.get(reverse('credential-detail', args=[credential.pk]))

        assert response.status_code == status.HTTP_200_OK
        certificate = response.data['certificate']
        assert certificate['certificate_status'] == 'REV'
        assert certificate['revocation']['revocation_reason'] == 'keyCompromise'
        assert certificate['revocation']['revoked_at'] is not None

    def test_filters_by_device(self, reader_client: APIClient, credential: IssuedCredentialModel) -> None:
        """Filtering by device keeps the caller from paging through the whole install."""
        response = reader_client.get(reverse('credential-list'), {'device': credential.device_id})

        assert response.status_code == status.HTTP_200_OK
        assert [item['id'] for item in response.data['results']] == [credential.pk]

    def test_requires_authentication(self, api_client: APIClient) -> None:
        """Credential metadata is not public."""
        response = api_client.get(reverse('credential-list'))

        assert response.status_code == status.HTTP_401_UNAUTHORIZED
