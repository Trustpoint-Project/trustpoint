# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Read-only inventory API for OPC UA GDS Push devices."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest
from django.contrib.auth import get_user_model
from django.contrib.auth.models import Permission
from django.urls import reverse
from django.utils import timezone
from rest_framework import status
from rest_framework.test import APIClient

from devices.models import DeviceModel, GdsPushCertificateMapping
from onboarding.models import OnboardingPkiProtocol, OnboardingProtocol
from pki.tests.credential_helpers import issue_test_credential

if TYPE_CHECKING:
    from django.contrib.auth.base_user import AbstractBaseUser


@pytest.fixture
def api_client() -> APIClient:
    """Return an unauthenticated API client."""
    return APIClient()


@pytest.fixture
def authenticated_client(api_client: APIClient, permissive_protocol_policy: None) -> APIClient:
    """Return an API client with device-management permission."""
    user = get_user_model().objects.create_user(username='inventory-reader', password='testpass123')  # noqa: S106
    user.role.permissions.add(Permission.objects.get(codename='manage_devices'))
    api_client.force_authenticate(user=user)
    return api_client


@pytest.fixture
def gds_device(device_instance_onboarding) -> DeviceModel:
    """Turn the shared domain device into a GDS Push device with its dedicated config."""
    device = device_instance_onboarding['device']
    device.device_type = DeviceModel.DeviceType.OPC_UA_GDS_PUSH
    device.ip_address = '127.0.0.1'
    device.onboarding_config.onboarding_protocol = OnboardingProtocol.OPC_GDS_PUSH
    device.onboarding_config.set_pki_protocols([OnboardingPkiProtocol.OPC_GDS_PUSH])
    device.onboarding_config.save()
    device.save()
    return device


@pytest.mark.django_db
class TestDeviceInventoryApi:
    """GET /api/devices/{id}/inventory/ returns persisted readback evidence."""

    def test_requires_authentication(self, api_client: APIClient, gds_device: DeviceModel) -> None:
        """Unauthenticated access is rejected."""
        response = api_client.get(reverse('device-inventory', args=[gds_device.pk]))
        assert response.status_code == status.HTTP_401_UNAUTHORIZED

    def test_non_gds_device_returns_404(self, authenticated_client: APIClient, device_instance) -> None:
        """A device without a GDS Push config must not pretend to have an empty inventory."""
        response = authenticated_client.get(reverse('device-inventory', args=[device_instance['device'].pk]))
        assert response.status_code == status.HTTP_404_NOT_FOUND

    def test_returns_persisted_readback_without_mappings(
        self, authenticated_client: APIClient, gds_device: DeviceModel
    ) -> None:
        """Stored inventory, observation time and an empty mapping list are returned."""
        observed_at = timezone.now()
        inventory = {'inventory_known': True, 'certificate_groups': [{'name': 'DefaultApplicationGroup'}]}
        config = gds_device.opc_ua_gds_push_config
        config.opc_gds_push_certificate_inventory = inventory
        config.opc_gds_push_certificate_inventory_updated_at = observed_at
        config.save(update_fields=['opc_gds_push_certificate_inventory', 'opc_gds_push_certificate_inventory_updated_at'])

        response = authenticated_client.get(reverse('device-inventory', args=[gds_device.pk]))

        assert response.status_code == status.HTTP_200_OK
        assert response.data['device'] == gds_device.pk
        assert response.data['opc_gds_push_certificate_inventory'] == inventory
        assert response.data['mappings'] == []
        assert response.data['opc_gds_push_certificate_inventory_updated_at'] is not None

    def test_returns_mapping_deployment_state(
        self, authenticated_client: APIClient, gds_device: DeviceModel
    ) -> None:
        """Mapped slots expose deployment status and observation timestamps, never secrets."""
        credential = issue_test_credential(gds_device, 'opc_ua', common_name='mapped-service')
        verified_at = timezone.now()
        mapping = GdsPushCertificateMapping.objects.create(
            device=gds_device,
            issued_credential=credential,
            certificate_group_id='ns=0;i=12555',
            certificate_group_name='DefaultApplicationGroup',
            certificate_type_id='ns=0;i=12560',
            certificate_type_name='RsaSha256ApplicationCertificateType',
            deployment_status=GdsPushCertificateMapping.DeploymentStatus.DEPLOYED,
            last_certificate_fingerprint='a' * 64,
            last_verified_at=verified_at,
        )

        response = authenticated_client.get(reverse('device-inventory', args=[gds_device.pk]))

        assert response.status_code == status.HTTP_200_OK
        assert len(response.data['mappings']) == 1
        entry = response.data['mappings'][0]
        assert entry['id'] == mapping.pk
        assert entry['deployment_status'] == 'deployed'
        assert entry['last_certificate_fingerprint'] == 'a' * 64
        assert entry['last_verified_at'] is not None
        assert 'opc_password' not in str(response.data)
