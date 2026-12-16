# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Tests for DeviceViewSet API endpoints.

DeviceViewSet is a standard ModelViewSet registered at /api/devices/.
All endpoints require authentication (global IsAuthenticated permission).
The serializer uses fields='__all__', so all model fields appear in responses.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest
from django.contrib.auth import get_user_model
from django.contrib.auth.models import Permission
from django.urls import reverse
from rest_framework import status
from rest_framework.test import APIClient

from devices.models import DeviceModel
from management.models import SecurityConfig
from onboarding.models import (
    NoOnboardingConfigModel,
    NoOnboardingPkiProtocol,
    OnboardingPkiProtocol,
    OnboardingProtocol,
)

if TYPE_CHECKING:
    from django.contrib.auth.base_user import AbstractBaseUser


@pytest.fixture
def api_client() -> APIClient:
    """Return an unauthenticated API client."""
    return APIClient()


@pytest.fixture
def user() -> AbstractBaseUser:
    """Create a test user."""
    user_model = get_user_model()
    test_user = user_model.objects.create_user(username='device_api_testuser', password='testpass123')  # noqa: S106
    manage_devices_perm = Permission.objects.get(codename='manage_devices')
    test_user.role.permissions.add(manage_devices_perm)
    return test_user


@pytest.fixture
def authenticated_client(api_client: APIClient, user: AbstractBaseUser) -> APIClient:
    """Return an API client authenticated as a regular user."""
    api_client.force_authenticate(user=user)
    return api_client


@pytest.fixture
def no_onboarding_config() -> NoOnboardingConfigModel:
    """Create a minimal NoOnboardingConfigModel with MANUAL protocol."""
    config = NoOnboardingConfigModel()
    config.set_pki_protocols([NoOnboardingPkiProtocol.MANUAL])
    config.full_clean()
    config.save()
    return config


@pytest.fixture
def device(no_onboarding_config: NoOnboardingConfigModel) -> DeviceModel:
    """Create a DeviceModel without domain for API testing."""
    return DeviceModel.objects.create(
        common_name='api-test-device',
        serial_number='SN-API-001',
        no_onboarding_config=no_onboarding_config,
    )


@pytest.mark.django_db
class TestDeviceViewSetAuthentication:
    """Verify that unauthenticated requests are rejected."""

    def test_list_requires_authentication(self, api_client: APIClient) -> None:
        """Unauthenticated GET /api/devices/ returns 401."""
        response = api_client.get(reverse('device-list'))
        assert response.status_code == status.HTTP_401_UNAUTHORIZED

    def test_retrieve_requires_authentication(self, api_client: APIClient, device: DeviceModel) -> None:
        """Unauthenticated GET /api/devices/{id}/ returns 401."""
        response = api_client.get(reverse('device-detail', args=[device.pk]))
        assert response.status_code == status.HTTP_401_UNAUTHORIZED


@pytest.mark.django_db
class TestDeviceViewSetList:
    """Tests for GET /api/devices/."""

    def test_list_returns_200(self, authenticated_client: APIClient) -> None:
        """Authenticated list request returns 200."""
        response = authenticated_client.get(reverse('device-list'))
        assert response.status_code == status.HTTP_200_OK

    def test_list_contains_created_device(self, authenticated_client: APIClient, device: DeviceModel) -> None:
        """Devices present in the DB appear in the list response."""
        response = authenticated_client.get(reverse('device-list'))
        assert response.status_code == status.HTTP_200_OK
        ids = [item['id'] for item in response.data['results']]
        assert device.pk in ids

    def test_list_exposes_expected_fields(self, authenticated_client: APIClient, device: DeviceModel) -> None:
        """Each list item includes core device fields."""
        response = authenticated_client.get(reverse('device-list'))
        assert response.status_code == status.HTTP_200_OK
        item = next(d for d in response.data['results'] if d['id'] == device.pk)
        for field in ('id', 'common_name', 'serial_number', 'device_type', 'created_at', 'rfc_4122_uuid'):
            assert field in item

    def test_list_filters_by_device_type(self, authenticated_client: APIClient, device: DeviceModel) -> None:
        """A caller can narrow the list instead of paging through every device."""
        other_type = next(value for value, _label in DeviceModel.DeviceType.choices if value != device.device_type)

        response = authenticated_client.get(reverse('device-list'), {'device_type': other_type})

        assert response.status_code == status.HTTP_200_OK
        assert device.pk not in [item['id'] for item in response.data['results']]

    def test_list_searches_common_name(self, authenticated_client: APIClient, device: DeviceModel) -> None:
        """Free-text search matches the device's main identifier."""
        match = authenticated_client.get(reverse('device-list'), {'search': 'api-test-device'})
        miss = authenticated_client.get(reverse('device-list'), {'search': 'no-such-device'})

        assert [item['id'] for item in match.data['results']] == [device.pk]
        assert miss.data['results'] == []


@pytest.mark.django_db
class TestDeviceViewSetRetrieve:
    """Tests for GET /api/devices/{id}/."""

    def test_retrieve_existing_returns_200(self, authenticated_client: APIClient, device: DeviceModel) -> None:
        """Retrieving an existing device returns 200 with correct data."""
        response = authenticated_client.get(reverse('device-detail', args=[device.pk]))
        assert response.status_code == status.HTTP_200_OK
        assert response.data['id'] == device.pk
        assert response.data['common_name'] == 'api-test-device'
        assert response.data['serial_number'] == 'SN-API-001'

    def test_retrieve_returns_uuid(self, authenticated_client: APIClient, device: DeviceModel) -> None:
        """Retrieved device includes the auto-generated rfc_4122_uuid field."""
        response = authenticated_client.get(reverse('device-detail', args=[device.pk]))
        assert response.status_code == status.HTTP_200_OK
        assert response.data['rfc_4122_uuid'] == str(device.rfc_4122_uuid)

    def test_retrieve_missing_returns_404(self, authenticated_client: APIClient) -> None:
        """Retrieving a non-existent id returns 404."""
        response = authenticated_client.get(reverse('device-detail', args=[99999]))
        assert response.status_code == status.HTTP_404_NOT_FOUND


@pytest.mark.django_db
@pytest.mark.usefixtures('permissive_protocol_policy')
class TestDeviceViewSetCreate:
    """Tests for POST /api/devices/."""

    def test_create_with_valid_data_returns_201(
        self, authenticated_client: APIClient, no_onboarding_config: NoOnboardingConfigModel
    ) -> None:
        """Valid POST creates a device and returns 201."""
        payload = {
            'common_name': 'new-api-device',
            'no_onboarding_config': {'pki_protocols': no_onboarding_config.pki_protocols},
        }
        response = authenticated_client.post(reverse('device-list'), payload, format='json')
        assert response.status_code == status.HTTP_201_CREATED

    def test_create_without_configuration_returns_400(self, authenticated_client: APIClient) -> None:
        """The model requires one configuration; the API must not create a device the UI cannot open."""
        response = authenticated_client.post(
            reverse('device-list'),
            {'common_name': 'no-config-device', 'serial_number': 'SN-NO-CONFIG'},
            format='json',
        )
        assert response.status_code == status.HTTP_400_BAD_REQUEST
        assert 'onboarding_config' in response.data

    def test_create_device_exists_in_database(
        self, authenticated_client: APIClient, no_onboarding_config: NoOnboardingConfigModel
    ) -> None:
        """After successful POST the device exists in the database."""
        payload = {
            'common_name': 'db-check-device',
            'no_onboarding_config': {'pki_protocols': no_onboarding_config.pki_protocols},
        }
        authenticated_client.post(reverse('device-list'), payload, format='json')
        assert DeviceModel.objects.filter(common_name='db-check-device').exists()

    def test_create_response_contains_id_and_uuid(
        self, authenticated_client: APIClient, no_onboarding_config: NoOnboardingConfigModel
    ) -> None:
        """Created response body includes id and the auto-generated rfc_4122_uuid."""
        payload = {
            'common_name': 'uuid-test-device',
            'no_onboarding_config': {'pki_protocols': no_onboarding_config.pki_protocols},
        }
        response = authenticated_client.post(reverse('device-list'), payload, format='json')
        assert response.status_code == status.HTTP_201_CREATED
        assert 'id' in response.data
        assert response.data['rfc_4122_uuid'] is not None

    def test_create_invalid_common_name_returns_400(
        self, authenticated_client: APIClient, no_onboarding_config: NoOnboardingConfigModel
    ) -> None:
        """POST with unsafe common name characters returns the shared validation message."""
        payload = {
            'common_name': 'bad@host',
            'no_onboarding_config': {'pki_protocols': no_onboarding_config.pki_protocols},
        }
        response = authenticated_client.post(reverse('device-list'), payload, format='json')
        assert response.status_code == status.HTTP_400_BAD_REQUEST
        assert 'Common name can only contain letters, numbers, spaces, underscores, and hyphens.' in str(response.data)

    def test_create_invalid_device_type_returns_400(
        self, authenticated_client: APIClient, no_onboarding_config: NoOnboardingConfigModel
    ) -> None:
        """POST with an invalid device_type choice returns 400."""
        payload = {
            'common_name': 'invalid-type-device',
            'no_onboarding_config': {'pki_protocols': no_onboarding_config.pki_protocols},
            'device_type': 999,
        }
        response = authenticated_client.post(reverse('device-list'), payload, format='json')
        assert response.status_code == status.HTTP_400_BAD_REQUEST

    def test_create_duplicate_common_name_returns_400(
        self,
        authenticated_client: APIClient,
        device: DeviceModel,
        no_onboarding_config: NoOnboardingConfigModel,
    ) -> None:
        """POST with a common_name that already exists returns 400 (unique constraint)."""
        payload = {
            'common_name': device.common_name,
            'no_onboarding_config': {'pki_protocols': no_onboarding_config.pki_protocols},
        }
        response = authenticated_client.post(reverse('device-list'), payload, format='json')
        assert response.status_code == status.HTTP_400_BAD_REQUEST


@pytest.mark.django_db
class TestDeviceViewSetUpdate:
    """Tests for PATCH /api/devices/{id}/."""

    def test_patch_updates_field(self, authenticated_client: APIClient, device: DeviceModel) -> None:
        """PATCH with a new serial_number updates the device and returns 200."""
        url = reverse('device-detail', args=[device.pk])
        response = authenticated_client.patch(url, {'serial_number': 'SN-UPDATED'}, format='json')
        assert response.status_code == status.HTTP_200_OK
        assert response.data['serial_number'] == 'SN-UPDATED'
        device.refresh_from_db()
        assert device.serial_number == 'SN-UPDATED'

    def test_patch_writes_a_device_update_audit_entry(
        self, authenticated_client: APIClient, device: DeviceModel
    ) -> None:
        """A field change is recorded with the changed field and the actor."""
        from management.models.audit_log import AuditLog

        url = reverse('device-detail', args=[device.pk])

        response = authenticated_client.patch(url, {'serial_number': 'SN-AUDITED'}, format='json')

        assert response.status_code == status.HTTP_200_OK
        entry = AuditLog.objects.get(
            operation_type=AuditLog.OperationType.DEVICE_UPDATED, target_object_id=str(device.pk)
        )
        assert entry.details['changed_fields'] == {
            'serial_number': {'before': device.serial_number, 'after': 'SN-AUDITED'}
        }

    def test_patch_missing_device_returns_404(self, authenticated_client: APIClient) -> None:
        """PATCH on a non-existent device returns 404."""
        response = authenticated_client.patch(
            reverse('device-detail', args=[99999]), {'serial_number': 'X'}, format='json'
        )
        assert response.status_code == status.HTTP_404_NOT_FOUND


@pytest.mark.django_db
class TestDeviceViewSetDelete:
    """Tests for DELETE /api/devices/{id}/."""

    def test_delete_existing_returns_204(self, authenticated_client: APIClient, device: DeviceModel) -> None:
        """Deleting an existing device returns 204."""
        response = authenticated_client.delete(reverse('device-detail', args=[device.pk]))
        assert response.status_code == status.HTTP_204_NO_CONTENT

    def test_delete_removes_device_from_database(self, authenticated_client: APIClient, device: DeviceModel) -> None:
        """After DELETE the device no longer exists in the database."""
        pk = device.pk
        authenticated_client.delete(reverse('device-detail', args=[pk]))
        assert not DeviceModel.objects.filter(pk=pk).exists()

    def test_delete_missing_returns_404(self, authenticated_client: APIClient) -> None:
        """Deleting a non-existent id returns 404."""
        response = authenticated_client.delete(reverse('device-detail', args=[99999]))
        assert response.status_code == status.HTTP_404_NOT_FOUND


@pytest.mark.django_db
class TestDeviceViewSetWithOnboardingConfig:
    """Tests for creating and updating devices with onboarding_config."""

    @pytest.fixture(autouse=True)
    def enable_custom_secrets(self) -> None:
        """These tests explicitly supply custom credentials under the opt-in policy."""
        policy = SecurityConfig.objects.create(pk=1)
        policy.apply_security_settings()
        policy.allow_user_defined_device_secrets = True
        policy.save(update_fields=['allow_user_defined_device_secrets'])

    def test_create_device_with_onboarding_config_cmp_shared_secret(self, authenticated_client: APIClient) -> None:
        """POST with nested onboarding_config creates both device and config."""
        payload = {
            'common_name': 'device-with-onboarding',
            'serial_number': 'SN-ONBOARD-001',
            'onboarding_config': {
                'onboarding_protocol': OnboardingProtocol.CMP_SHARED_SECRET,
                'cmp_shared_secret': 'my-secret-12345678',
                'pki_protocols': [OnboardingPkiProtocol.CMP],
            },
        }
        response = authenticated_client.post(reverse('device-list'), payload, format='json')

        assert response.status_code == status.HTTP_201_CREATED
        assert 'onboarding_config' in response.data
        assert response.data['onboarding_config'] is not None

        device = DeviceModel.objects.get(pk=response.data['id'])
        assert device.onboarding_config is not None
        assert device.onboarding_config.onboarding_protocol == OnboardingProtocol.CMP_SHARED_SECRET
        assert device.onboarding_config.cmp_shared_secret == 'my-secret-12345678'  # noqa: S105

    def test_create_returns_generated_secret_once(self, authenticated_client: APIClient) -> None:
        """An auto-generated CMP secret is returned in the create response, never in lists."""
        payload = {
            'common_name': 'device-generated-secret',
            'onboarding_config': {
                'onboarding_protocol': OnboardingProtocol.CMP_SHARED_SECRET,
                'pki_protocols': [OnboardingPkiProtocol.CMP],
            },
        }

        response = authenticated_client.post(reverse('device-list'), payload, format='json')

        assert response.status_code == status.HTTP_201_CREATED
        secret = response.data['initial_secrets']['cmp_shared_secret']
        assert secret

        list_response = authenticated_client.get(reverse('device-list'))
        assert all('initial_secrets' not in device for device in list_response.data['results'])

    def test_create_device_with_onboarding_config_est_username_password(self, authenticated_client: APIClient) -> None:
        """POST with EST username/password onboarding creates device correctly."""
        payload = {
            'common_name': 'device-est-onboarding',
            'serial_number': 'SN-EST-001',
            'onboarding_config': {
                'onboarding_protocol': OnboardingProtocol.EST_USERNAME_PASSWORD,
                'est_password': 'est-password-456789',
                'pki_protocols': [OnboardingPkiProtocol.EST],
            },
        }
        response = authenticated_client.post(reverse('device-list'), payload, format='json')
        assert response.status_code == status.HTTP_201_CREATED

        # Verify onboarding config
        device = DeviceModel.objects.get(pk=response.data['id'])
        assert device.onboarding_config is not None
        assert device.onboarding_config.onboarding_protocol == OnboardingProtocol.EST_USERNAME_PASSWORD
        assert device.onboarding_config.est_password == 'est-password-456789'  # noqa: S105

    def test_create_device_with_onboarding_config_multiple_pki_protocols(self, authenticated_client: APIClient) -> None:
        """POST with multiple PKI protocols creates device correctly."""
        payload = {
            'common_name': 'device-multi-pki',
            'serial_number': 'SN-MULTI-001',
            'onboarding_config': {
                'onboarding_protocol': OnboardingProtocol.CMP_SHARED_SECRET,
                'cmp_shared_secret': 'multi-secret-12345',
                'pki_protocols': [OnboardingPkiProtocol.CMP, OnboardingPkiProtocol.EST],
            },
        }
        response = authenticated_client.post(reverse('device-list'), payload, format='json')
        assert response.status_code == status.HTTP_201_CREATED

        device = DeviceModel.objects.get(pk=response.data['id'])
        assert device.onboarding_config is not None
        assert device.onboarding_config.has_pki_protocol(OnboardingPkiProtocol.CMP)
        assert device.onboarding_config.has_pki_protocol(OnboardingPkiProtocol.EST)

    def test_update_cannot_switch_configuration_type(
        self,
        authenticated_client: APIClient,
        device: DeviceModel,
    ) -> None:
        """PATCH cannot attach onboarding configuration to a no-onboarding device."""
        url = reverse('device-detail', args=[device.pk])
        payload = {
            'onboarding_config': {
                'onboarding_protocol': OnboardingProtocol.CMP_SHARED_SECRET,
                'cmp_shared_secret': 'updated-secret-123',
                'pki_protocols': [OnboardingPkiProtocol.CMP],
            },
        }
        response = authenticated_client.patch(url, payload, format='json')
        assert response.status_code == status.HTTP_400_BAD_REQUEST

        # The existing configuration remains attached.
        device.refresh_from_db()
        assert device.onboarding_config is None
        assert device.no_onboarding_config is not None

    def test_create_device_without_onboarding_config_is_still_valid(
        self, authenticated_client: APIClient, no_onboarding_config: NoOnboardingConfigModel
    ) -> None:
        """POST creates a nested no-onboarding configuration."""
        payload = {
            'common_name': 'device-no-onboarding',
            'serial_number': 'SN-NO-ONBOARD',
            'no_onboarding_config': {'pki_protocols': no_onboarding_config.pki_protocols},
        }
        response = authenticated_client.post(reverse('device-list'), payload, format='json')
        assert response.status_code == status.HTTP_201_CREATED
        assert response.data['onboarding_config'] is None

    def test_create_device_with_auto_generated_cmp_shared_secret(self, authenticated_client: APIClient) -> None:
        """POST without cmp_shared_secret auto-generates a secure secret."""
        payload = {
            'common_name': 'device-auto-secret',
            'serial_number': 'SN-AUTO-001',
            'onboarding_config': {
                'onboarding_protocol': OnboardingProtocol.CMP_SHARED_SECRET,
                'pki_protocols': [OnboardingPkiProtocol.CMP],
            },
        }
        response = authenticated_client.post(reverse('device-list'), payload, format='json')
        assert response.status_code == status.HTTP_201_CREATED

        # Verify device was created with auto-generated secret
        device = DeviceModel.objects.get(pk=response.data['id'])
        assert device.onboarding_config is not None
        assert device.onboarding_config.onboarding_protocol == OnboardingProtocol.CMP_SHARED_SECRET
        assert device.onboarding_config.cmp_shared_secret != ''
        assert len(device.onboarding_config.cmp_shared_secret) > 20  # Should be a long secure secret

    def test_create_device_with_auto_generated_est_password(self, authenticated_client: APIClient) -> None:
        """POST without est_password auto-generates a secure password."""
        payload = {
            'common_name': 'device-auto-est',
            'serial_number': 'SN-AUTO-EST-001',
            'onboarding_config': {
                'onboarding_protocol': OnboardingProtocol.EST_USERNAME_PASSWORD,
                'pki_protocols': [OnboardingPkiProtocol.EST],
            },
        }
        response = authenticated_client.post(reverse('device-list'), payload, format='json')
        assert response.status_code == status.HTTP_201_CREATED

        # Verify device was created with auto-generated password
        device = DeviceModel.objects.get(pk=response.data['id'])
        assert device.onboarding_config is not None
        assert device.onboarding_config.onboarding_protocol == OnboardingProtocol.EST_USERNAME_PASSWORD
        assert device.onboarding_config.est_password != ''
        assert len(device.onboarding_config.est_password) > 20  # Should be a long secure password

    def test_create_device_user_provided_secret_not_overridden(self, authenticated_client: APIClient) -> None:
        """POST with explicit cmp_shared_secret does not auto-generate."""
        user_secret = 'user-provided-secret-123'
        payload = {
            'common_name': 'device-user-secret',
            'serial_number': 'SN-USER-001',
            'onboarding_config': {
                'onboarding_protocol': OnboardingProtocol.CMP_SHARED_SECRET,
                'cmp_shared_secret': user_secret,
                'pki_protocols': [OnboardingPkiProtocol.CMP],
            },
        }
        response = authenticated_client.post(reverse('device-list'), payload, format='json')
        assert response.status_code == status.HTTP_201_CREATED

        # Verify user-provided secret is preserved
        device = DeviceModel.objects.get(pk=response.data['id'])
        assert device.onboarding_config is not None
        assert device.onboarding_config.cmp_shared_secret == user_secret

    def test_create_device_with_pki_protocol_enum_names(self, authenticated_client: APIClient) -> None:
        """POST with PKI protocol enum names (strings) works correctly."""
        payload = {
            'common_name': 'device-enum-names',
            'serial_number': 'SN-ENUM-001',
            'onboarding_config': {
                'onboarding_protocol': OnboardingProtocol.CMP_SHARED_SECRET,
                'cmp_shared_secret': 'test-secret-12345',
                'pki_protocols': ['CMP', 'EST'],  # Using enum names instead of values
            },
        }
        response = authenticated_client.post(reverse('device-list'), payload, format='json')
        assert response.status_code == status.HTTP_201_CREATED

        # Verify protocols are correctly parsed
        device = DeviceModel.objects.get(pk=response.data['id'])
        assert device.onboarding_config is not None
        assert device.onboarding_config.has_pki_protocol(OnboardingPkiProtocol.CMP)
        assert device.onboarding_config.has_pki_protocol(OnboardingPkiProtocol.EST)

    def test_create_device_with_mixed_pki_protocol_format(self, authenticated_client: APIClient) -> None:
        """POST with mixed PKI protocol formats (names and values) works."""
        payload = {
            'common_name': 'device-mixed-format',
            'serial_number': 'SN-MIXED-001',
            'onboarding_config': {
                'onboarding_protocol': OnboardingProtocol.CMP_SHARED_SECRET,
                'cmp_shared_secret': 'test-secret-12345',
                'pki_protocols': ['CMP', 2],  # Mix of enum name and integer value
            },
        }
        response = authenticated_client.post(reverse('device-list'), payload, format='json')
        assert response.status_code == status.HTTP_201_CREATED

        # Verify protocols are correctly parsed
        device = DeviceModel.objects.get(pk=response.data['id'])
        assert device.onboarding_config is not None
        assert device.onboarding_config.has_pki_protocol(OnboardingPkiProtocol.CMP)
        assert device.onboarding_config.has_pki_protocol(OnboardingPkiProtocol.EST)

    def test_create_device_with_lowercase_pki_protocol_names(self, authenticated_client: APIClient) -> None:
        """POST with lowercase PKI protocol names works (case-insensitive)."""
        payload = {
            'common_name': 'device-lowercase',
            'serial_number': 'SN-LOWER-001',
            'onboarding_config': {
                'onboarding_protocol': OnboardingProtocol.CMP_SHARED_SECRET,
                'cmp_shared_secret': 'test-secret-12345',
                'pki_protocols': ['cmp', 'est'],  # Lowercase enum names
            },
        }
        response = authenticated_client.post(reverse('device-list'), payload, format='json')
        assert response.status_code == status.HTTP_201_CREATED

        # Verify protocols are correctly parsed
        device = DeviceModel.objects.get(pk=response.data['id'])
        assert device.onboarding_config is not None
        assert device.onboarding_config.has_pki_protocol(OnboardingPkiProtocol.CMP)
        assert device.onboarding_config.has_pki_protocol(OnboardingPkiProtocol.EST)

    def test_create_device_with_invalid_pki_protocol_name_returns_400(self, authenticated_client: APIClient) -> None:
        """POST with invalid PKI protocol name returns 400."""
        payload = {
            'common_name': 'device-invalid-proto',
            'serial_number': 'SN-INVALID-001',
            'onboarding_config': {
                'onboarding_protocol': OnboardingProtocol.CMP_SHARED_SECRET,
                'cmp_shared_secret': 'test-secret-12345',
                'pki_protocols': ['INVALID_PROTOCOL'],
            },
        }
        response = authenticated_client.post(reverse('device-list'), payload, format='json')
        assert response.status_code == status.HTTP_400_BAD_REQUEST
        # Error can be in response.data directly or nested under onboarding_config
        assert 'INVALID_PROTOCOL' in str(response.data)
