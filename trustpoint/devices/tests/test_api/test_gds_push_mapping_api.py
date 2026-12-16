# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Tests for the GDS Push certificate mapping REST API."""

from __future__ import annotations

from typing import Any
from unittest.mock import patch

import pytest
from django.contrib.auth import get_user_model
from django.contrib.auth.models import Group, Permission
from django.urls import reverse
from rest_framework import status
from rest_framework.test import APIClient

from devices.models import DeviceModel, GdsPushCertificateMapping
from devices.views.gds_push_api import GdsPushCertificateMappingSerializer
from onboarding.models import (
    NoOnboardingConfigModel,
    NoOnboardingPkiProtocol,
    OnboardingPkiProtocol,
    OnboardingProtocol,
)
from pki.tests.credential_helpers import issue_test_credential

User = get_user_model()


@pytest.fixture
def gds_device(device_instance_onboarding: dict[str, Any]) -> DeviceModel:
    """Turn the shared domain device into a GDS Push device."""
    device = device_instance_onboarding['device']
    device.device_type = DeviceModel.DeviceType.OPC_UA_GDS_PUSH
    device.onboarding_config.onboarding_protocol = OnboardingProtocol.OPC_GDS_PUSH
    device.onboarding_config.set_pki_protocols([OnboardingPkiProtocol.OPC_GDS_PUSH])
    device.onboarding_config.save()
    device.save()
    return device


@pytest.fixture
def api_client() -> APIClient:
    """Return an unauthenticated API client."""
    return APIClient()


@pytest.fixture
def mapping_client() -> APIClient:
    """Return a client allowed to manage devices and GDS Push mappings."""
    role, _created = Group.objects.get_or_create(name='GDS Mapping Manager')
    role.permissions.add(Permission.objects.get(codename='manage_devices'))
    role.permissions.add(Permission.objects.get(codename='manage_gds_push'))
    user = User.objects.create_user(username='gds-mapper', password='testpass123', role=role)  # noqa: S106
    client = APIClient()
    client.force_authenticate(user=user)
    return client


def _payload(device: DeviceModel, credential_id: int, **overrides: object) -> dict[str, object]:
    payload: dict[str, object] = {
        'device': device.pk,
        'issued_credential': credential_id,
        'certificate_group_id': 'ns=3;s=Applications',
        'certificate_group_name': 'Applications',
        'certificate_type_id': 'ns=3;s=HttpsServer',
        'certificate_type_name': 'HTTPS Server',
    }
    payload.update(overrides)
    return payload


@pytest.mark.django_db
class TestGdsPushMappingApi:
    """Mappings can be configured without opening the mapping page."""

    def test_create_mapping(self, mapping_client: APIClient, gds_device: DeviceModel) -> None:
        """A credential of the device can be mapped to a discovered slot."""
        credential = issue_test_credential(gds_device, 'tls_client')

        response = mapping_client.post(
            reverse('gds-push-mapping-list'), _payload(gds_device, credential.pk), format='json'
        )

        assert response.status_code == status.HTTP_201_CREATED, response.data
        assert response.data['certificate_type_name'] == 'HTTPS Server'
        assert response.data['deployment_status'] == GdsPushCertificateMapping.DeploymentStatus.UNKNOWN
        assert GdsPushCertificateMapping.objects.filter(device=gds_device).count() == 1

    def test_rejects_a_credential_from_another_device(self, mapping_client: APIClient, gds_device: DeviceModel) -> None:
        """The mapping page's ownership rule also holds over the API."""
        config = NoOnboardingConfigModel()
        config.set_pki_protocols([NoOnboardingPkiProtocol.MANUAL])
        config.full_clean()
        config.save()
        other_device = DeviceModel.objects.create(
            common_name='other-device',
            serial_number='SN-OTHER',
            domain=gds_device.domain,
            no_onboarding_config=config,
        )
        foreign = issue_test_credential(other_device, 'tls_client')

        response = mapping_client.post(
            reverse('gds-push-mapping-list'), _payload(gds_device, foreign.pk), format='json'
        )

        assert response.status_code == status.HTTP_400_BAD_REQUEST

    def test_rejects_a_non_gds_device(self, mapping_client: APIClient, gds_device: DeviceModel) -> None:
        """A slot only means something on an OPC UA GDS Push device."""
        credential = issue_test_credential(gds_device, 'tls_client')
        gds_device.device_type = DeviceModel.DeviceType.GENERIC_DEVICE
        gds_device.save(update_fields=['device_type'])

        response = mapping_client.post(
            reverse('gds-push-mapping-list'), _payload(gds_device, credential.pk), format='json'
        )

        assert response.status_code == status.HTTP_400_BAD_REQUEST

    def test_losing_the_slot_race_is_a_400(self, mapping_client: APIClient, gds_device: DeviceModel) -> None:
        """When the uniqueness check is outrun, the database error still surfaces as a 400."""
        first = issue_test_credential(gds_device, 'tls_client')
        second = issue_test_credential(gds_device, 'tls_client', common_name='Second')
        mapping_client.post(reverse('gds-push-mapping-list'), _payload(gds_device, first.pk), format='json')

        # Skip the model-level uniqueness check so the insert itself hits the constraint.
        with patch.object(GdsPushCertificateMappingSerializer, 'validate', lambda self, attrs: attrs):
            response = mapping_client.post(
                reverse('gds-push-mapping-list'), _payload(gds_device, second.pk), format='json'
            )

        assert response.status_code == status.HTTP_400_BAD_REQUEST

    def test_rejects_a_second_mapping_for_the_same_slot(
        self, mapping_client: APIClient, gds_device: DeviceModel
    ) -> None:
        """One slot holds one mapping; the database constraint surfaces as a 400, not a 500."""
        first = issue_test_credential(gds_device, 'tls_client')
        second = issue_test_credential(gds_device, 'tls_client', common_name='Second')
        mapping_client.post(reverse('gds-push-mapping-list'), _payload(gds_device, first.pk), format='json')

        response = mapping_client.post(reverse('gds-push-mapping-list'), _payload(gds_device, second.pk), format='json')

        assert response.status_code == status.HTTP_400_BAD_REQUEST

    def test_list_filters_by_device(self, mapping_client: APIClient, gds_device: DeviceModel) -> None:
        """The list is scoped to a device like the mapping page."""
        credential = issue_test_credential(gds_device, 'tls_client')
        created = mapping_client.post(
            reverse('gds-push-mapping-list'), _payload(gds_device, credential.pk), format='json'
        )

        response = mapping_client.get(reverse('gds-push-mapping-list'), {'device': gds_device.pk})

        assert response.status_code == status.HTTP_200_OK
        assert [item['id'] for item in response.data['results']] == [created.data['id']]

    def test_requires_manage_devices(self, api_client: APIClient) -> None:
        """Reading mappings needs the device permission."""
        role, _created = Group.objects.get_or_create(name='PlainViewer')
        user = User.objects.create_user(username='mapping-viewer', password='testpass123', role=role)  # noqa: S106
        api_client.force_authenticate(user=user)

        response = api_client.get(reverse('gds-push-mapping-list'))

        assert response.status_code == status.HTTP_403_FORBIDDEN

    def test_requires_manage_gds_push(self, api_client: APIClient, gds_device: DeviceModel) -> None:
        """The REST API enforces the dedicated GDS Push permission like the browser page."""
        role, _created = Group.objects.get_or_create(name='GDS Device Manager Only')
        role.permissions.set(Permission.objects.filter(codename='manage_devices'))
        user = User.objects.create_user(username='device-only', password='testpass123', role=role)  # noqa: S106
        api_client.force_authenticate(user=user)
        credential = issue_test_credential(gds_device, 'tls_client')

        assert api_client.get(reverse('gds-push-mapping-list')).status_code == status.HTTP_403_FORBIDDEN
        response = api_client.post(
            reverse('gds-push-mapping-list'), _payload(gds_device, credential.pk), format='json'
        )
        assert response.status_code == status.HTTP_403_FORBIDDEN

    def test_rejects_management_slot(self, mapping_client: APIClient, gds_device: DeviceModel) -> None:
        """The managed server-certificate slot is reserved for the GDS Push workflow."""
        config = gds_device.opc_ua_gds_push_config
        config.opc_gds_push_certificate_groups = [
            {
                'node_id': 'ns=0;i=14156',
                'name': 'DefaultApplicationGroup',
                'is_application': True,
                'managed_type_id': 'ns=0;i=12560',
                'certificate_types': [
                    {'id': 'ns=0;i=12560', 'name': 'RsaSha256ApplicationCertificateType'},
                ],
            }
        ]
        config.save(update_fields=['opc_gds_push_certificate_groups'])
        credential = issue_test_credential(gds_device, 'tls_client')

        response = mapping_client.post(
            reverse('gds-push-mapping-list'),
            _payload(
                gds_device,
                credential.pk,
                certificate_group_id='ns=0;i=14156',
                certificate_type_id='ns=0;i=12560',
            ),
            format='json',
        )

        assert response.status_code == status.HTTP_400_BAD_REQUEST
