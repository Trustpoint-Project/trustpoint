# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Read-only inventory and lifecycle-trigger API for OPC UA GDS Push devices."""

from __future__ import annotations

from collections.abc import Callable
from datetime import timedelta
from typing import TYPE_CHECKING
from unittest.mock import patch
from uuid import uuid4

import pytest
from django.conf import settings
from django.contrib.auth import get_user_model
from django.contrib.auth.models import Permission
from django.urls import reverse
from django.utils import timezone
from rest_framework import status
from rest_framework.test import APIClient

from devices.models import DeviceModel, GdsPushCertificateMapping, GdsPushOperationLock
from management.models import AuditLog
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
        config.save(
            update_fields=['opc_gds_push_certificate_inventory', 'opc_gds_push_certificate_inventory_updated_at']
        )

        response = authenticated_client.get(reverse('device-inventory', args=[gds_device.pk]))

        assert response.status_code == status.HTTP_200_OK
        assert response.data['device'] == gds_device.pk
        assert response.data['opc_gds_push_certificate_inventory'] == inventory
        assert response.data['mappings'] == []
        assert response.data['opc_gds_push_certificate_inventory_updated_at'] is not None

    def test_returns_mapping_deployment_state(self, authenticated_client: APIClient, gds_device: DeviceModel) -> None:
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


class OperatorClient(APIClient):
    """API client that remembers the user it was authenticated as."""

    tp_user: AbstractBaseUser


@pytest.fixture
def operator_client() -> Callable[..., OperatorClient]:
    """Build authenticated clients holding exactly the named permissions."""

    def build(*codenames: str) -> OperatorClient:
        user = get_user_model().objects.create_user(username=f'gds-op-{uuid4().hex[:8]}', password='testpass123')  # noqa: S106
        user.role.permissions.set(Permission.objects.filter(codename__in=codenames))
        client = OperatorClient()
        client.force_authenticate(user=user)
        client.tp_user = user
        return client

    return build


@pytest.mark.django_db
class TestDeviceOperationsApi:
    """POST /api/devices/{id}/operations/ queues existing GDS Push tasks."""

    def test_requires_manage_gds_push(self, operator_client, gds_device: DeviceModel) -> None:
        """The dedicated GDS Push permission is required in addition to the view permission."""
        client = operator_client('manage_devices')

        with patch('devices.views.device_api.async_task') as enqueue:
            response = client.post(
                reverse('device-operations', args=[gds_device.pk]),
                {'operation': 'refresh_inventory'},
                format='json',
            )

        assert response.status_code == status.HTTP_403_FORBIDDEN
        enqueue.assert_not_called()

    def test_conflict_when_another_operation_holds_the_lock(self, operator_client, gds_device: DeviceModel) -> None:
        """A live per-device lock makes the queued task a no-op, so the request is refused instead."""
        client = operator_client('manage_devices', 'manage_gds_push')
        GdsPushOperationLock.objects.create(
            device=gds_device,
            acquired_at=timezone.now(),
            expires_at=timezone.now() + timedelta(minutes=5),
        )

        with patch('devices.views.device_api.async_task') as enqueue:
            response = client.post(
                reverse('device-operations', args=[gds_device.pk]),
                {'operation': 'refresh_inventory'},
                format='json',
            )

        assert response.status_code == status.HTTP_409_CONFLICT
        enqueue.assert_not_called()

    def test_expired_lock_does_not_block(self, operator_client, gds_device: DeviceModel) -> None:
        """Only a lock that has not expired refuses the request."""
        client = operator_client('manage_devices', 'manage_gds_push')
        GdsPushOperationLock.objects.create(
            device=gds_device,
            acquired_at=timezone.now() - timedelta(hours=2),
            expires_at=timezone.now() - timedelta(minutes=1),
        )

        with patch('devices.views.device_api.async_task') as enqueue:
            response = client.post(
                reverse('device-operations', args=[gds_device.pk]),
                {'operation': 'refresh_inventory'},
                format='json',
            )

        assert response.status_code == status.HTTP_202_ACCEPTED
        enqueue.assert_called_once()

    def test_operation_status_reports_lock_and_recent_results(self, operator_client, gds_device: DeviceModel) -> None:
        """A caller that received a 202 can read the lock and the last recorded result."""
        client = operator_client('manage_devices', 'manage_gds_push')
        expires_at = timezone.now() + timedelta(minutes=5)
        GdsPushOperationLock.objects.create(device=gds_device, acquired_at=timezone.now(), expires_at=expires_at)
        AuditLog.create_entry(
            operation_type=AuditLog.OperationType.GDS_PUSH_UPDATE,
            target=gds_device,
            target_display=f'Device: {gds_device.common_name}',
            details={
                'protocol': 'OPC UA GDS Push',
                'result': 'success',
                'message': 'Trustlist applied.',
                'duration_seconds': 4.2,
            },
        )

        response = client.get(reverse('device-operation-status', args=[gds_device.pk]))

        assert response.status_code == status.HTTP_200_OK
        assert response.data['running'] is True
        assert response.data['lock_expires_at'] is not None
        assert response.data['recent_operations'][0]['result'] == 'success'
        assert response.data['recent_operations'][0]['message'] == 'Trustlist applied.'

    def test_operation_status_is_idle_without_a_lock(self, operator_client, gds_device: DeviceModel) -> None:
        """No lock and no audit entry is a valid idle answer, not a 404."""
        client = operator_client('manage_devices', 'manage_gds_push')

        response = client.get(reverse('device-operation-status', args=[gds_device.pk]))

        assert response.status_code == status.HTTP_200_OK
        assert response.data == {
            'device': gds_device.pk,
            'running': False,
            'lock_expires_at': None,
            'recent_operations': [],
        }

    def test_permission_is_checked_before_device_lookup(self, operator_client) -> None:
        """A user without the operation permission must not learn which device ids exist."""
        client = operator_client('manage_devices')

        response = client.post(
            reverse('device-operations', args=[999_999]),
            {'operation': 'refresh_inventory'},
            format='json',
        )

        assert response.status_code == status.HTTP_403_FORBIDDEN

    def test_unknown_operation_is_rejected(self, operator_client, gds_device: DeviceModel) -> None:
        """Only declared operations are accepted."""
        client = operator_client('manage_devices', 'manage_gds_push')

        response = client.post(
            reverse('device-operations', args=[gds_device.pk]),
            {'operation': 'delete_everything'},
            format='json',
        )

        assert response.status_code == status.HTTP_400_BAD_REQUEST

    @pytest.mark.parametrize(
        ('operation', 'task_path'),
        [
            ('refresh_inventory', 'devices.tasks.refresh_gds_push_certificate_inventory'),
            ('refresh_groups', 'devices.tasks.refresh_gds_push_certificate_groups'),
            ('update_trustlist', 'devices.tasks.update_gds_push_trustlist'),
        ],
    )
    def test_queues_device_operation(
        self, operator_client, gds_device: DeviceModel, operation: str, task_path: str
    ) -> None:
        """Queuing delegates to the same task the browser view uses."""
        client = operator_client('manage_devices', 'manage_gds_push')

        with patch('devices.views.device_api.async_task') as enqueue:
            response = client.post(
                reverse('device-operations', args=[gds_device.pk]),
                {'operation': operation},
                format='json',
            )

        assert response.status_code == status.HTTP_202_ACCEPTED
        assert response.data['device'] == gds_device.pk
        assert response.data['operation'] == operation
        assert response.data['status'] == 'queued'
        assert response.data['task_id'] == str(enqueue.return_value)
        args, kwargs = enqueue.call_args
        assert args[0] == task_path
        assert args[1] == gds_device.pk
        assert args[2] == client.tp_user.pk
        assert kwargs == {'timeout': settings.GDS_PUSH_TASK_TIMEOUT_SECONDS}

    @pytest.mark.parametrize('operation', ['update_server_certificate', 'update_mapped_credentials'])
    def test_issuance_operations_require_issue_certificates(
        self, operator_client, gds_device: DeviceModel, operation: str
    ) -> None:
        """Operations that create credentials keep the stricter browser-view permission."""
        client = operator_client('manage_devices', 'manage_gds_push')

        with patch('devices.views.device_api.async_task') as enqueue:
            denied = client.post(
                reverse('device-operations', args=[gds_device.pk]),
                {'operation': operation},
                format='json',
            )
        assert denied.status_code == status.HTTP_403_FORBIDDEN
        enqueue.assert_not_called()

        issuer = operator_client('manage_gds_push', 'issue_certificates')
        with patch('devices.views.device_api.async_task') as enqueue:
            accepted = issuer.post(
                reverse('device-operations', args=[gds_device.pk]),
                {'operation': operation},
                format='json',
            )
        assert accepted.status_code == status.HTTP_202_ACCEPTED
        enqueue.assert_called_once()

        # The action-level gate must not leak into the rest of the viewset.
        assert issuer.get(reverse('device-list')).status_code == status.HTTP_403_FORBIDDEN

    def test_non_gds_device_returns_404(self, operator_client, device_instance) -> None:
        """A device without a GDS Push config has no such operations."""
        client = operator_client('manage_devices', 'manage_gds_push')

        response = client.post(
            reverse('device-operations', args=[device_instance['device'].pk]),
            {'operation': 'refresh_inventory'},
            format='json',
        )

        assert response.status_code == status.HTTP_404_NOT_FOUND

    def test_requires_authentication(self, api_client: APIClient, gds_device: DeviceModel) -> None:
        """Unauthenticated requests are rejected."""
        response = api_client.post(
            reverse('device-operations', args=[gds_device.pk]),
            {'operation': 'refresh_inventory'},
            format='json',
        )
        assert response.status_code == status.HTTP_401_UNAUTHORIZED
