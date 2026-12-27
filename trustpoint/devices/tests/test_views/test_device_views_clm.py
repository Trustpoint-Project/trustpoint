# Copyright (c) 2025 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Additional tests for CLM POST operations and credential management."""

from http import HTTPStatus
from typing import Any

import pytest
from django.contrib.auth import get_user_model
from django.contrib.auth.models import Permission
from django.test import Client
from django.urls import reverse

from devices.models import DeviceModel
from onboarding.models import NoOnboardingConfigModel, NoOnboardingPkiProtocol


@pytest.fixture(autouse=True)
def grant_manage_devices_to_admin_client(admin_client: Client) -> None:
    """Grant the shared web-test user access to protected device operations."""
    user_id = admin_client.session['_auth_user_id']
    user = get_user_model().objects.get(pk=user_id)
    manage_devices_perm = Permission.objects.get(codename='manage_devices')
    user.role.permissions.add(manage_devices_perm)


@pytest.mark.django_db
class TestCLMPostOperations:
    """Test POST operations on CLM view."""

    def test_clm_post_handles_form_submission(self, admin_client: Client, domain_instance: dict[str, Any]) -> None:
        """Test that POST to CLM view processes form correctly."""
        domain = domain_instance['domain']

        # Create device with no_onboarding_config
        no_onboarding_config = NoOnboardingConfigModel()
        no_onboarding_config.set_pki_protocols([NoOnboardingPkiProtocol.MANUAL])
        no_onboarding_config.full_clean()
        no_onboarding_config.save()

        device = DeviceModel.objects.create(
            common_name='test-clm-post',
            serial_number='SN-POST-1',
            domain=domain,
            device_type=DeviceModel.DeviceType.GENERIC_DEVICE,
            no_onboarding_config=no_onboarding_config,
        )

        # POST without required data should return 200 with form errors
        post_data = {}

        url = reverse('devices:devices_certificate_lifecycle_management', kwargs={'pk': device.pk})
        response = admin_client.post(url, data=post_data)

        # Form validation should fail, returning 200
        assert response.status_code == 200


@pytest.mark.django_db
class TestCredentialExpiration:
    """Test credential expiration display in CLM view."""

    def test_clm_view_has_credentials_context(self, admin_client: Client, device_instance: dict[str, Any]) -> None:
        """Test that CLM view provides credentials in context."""
        device = device_instance['device']

        url = reverse('devices:devices_certificate_lifecycle_management', kwargs={'pk': device.pk})
        response = admin_client.get(url)

        assert response.status_code == 200

        # Check that credentials are in context
        assert 'domain_credentials' in response.context
        assert 'application_credentials' in response.context


@pytest.mark.django_db
class TestCLMContextUrls:
    """Test that CLM view provides correct URL context."""

    def test_clm_view_provides_main_url(self, admin_client: Client, device_instance: dict[str, Any]) -> None:
        """Test that CLM view provides main_url in context."""
        device = device_instance['device']

        url = reverse('devices:devices_certificate_lifecycle_management', kwargs={'pk': device.pk})
        response = admin_client.get(url)

        assert response.status_code == 200
        assert 'main_url' in response.context
        assert response.context['main_url'] == 'devices:devices'

    def test_clm_view_with_est_onboarding_provides_domain_cred_url(
        self, admin_client: Client, domain_instance: dict[str, Any]
    ) -> None:
        """Test CLM view with EST onboarding provides domain credential URL."""
        from onboarding.models import OnboardingConfigModel, OnboardingProtocol, OnboardingPkiProtocol

        domain = domain_instance['domain']

        # Create onboarding config with EST
        onboarding_config = OnboardingConfigModel()
        onboarding_config.onboarding_protocol = OnboardingProtocol.EST_USERNAME_PASSWORD
        onboarding_config.set_pki_protocols([OnboardingPkiProtocol.EST])
        onboarding_config.est_password = 'test_password_12345'
        onboarding_config.full_clean()
        onboarding_config.save()

        device = DeviceModel.objects.create(
            common_name='test-est-device',
            serial_number='SN-EST-1',
            domain=domain,
            device_type=DeviceModel.DeviceType.GENERIC_DEVICE,
            onboarding_config=onboarding_config,
        )

        url = reverse('devices:devices_certificate_lifecycle_management', kwargs={'pk': device.pk})
        response = admin_client.get(url)

        assert response.status_code == 200
        assert 'issue_domain_cred_onboarding_url' in response.context
        assert response.context['issue_domain_cred_onboarding_url'] == reverse(
            'devices:devices_certificate_lifecycle_management_issue_domain_credential_est_username_password',
            kwargs={'pk': device.pk},
        )

    @pytest.mark.usefixtures('cert_profile_instance')
    def test_clm_view_with_manual_onboarding_provides_choose_method_url(
        self,
        admin_client: Client,
        device_instance_onboarding: dict[str, Any],
    ) -> None:
        """Test CLM view with manual onboarding links to the domain credential method selection."""
        device = device_instance_onboarding['device']

        url = reverse('devices:devices_certificate_lifecycle_management', kwargs={'pk': device.pk})
        response = admin_client.get(url)

        assert response.status_code == 200
        assert response.context['issue_domain_cred_onboarding_url'] == reverse(
            'devices:devices_certificate_lifecycle_management_choose_domain_credential_issuance_method',
            kwargs={'pk': device.pk, 'profile_id': device.domain.get_domain_credential_profile().pk},
        )

    @pytest.mark.usefixtures('cert_profile_instance')
    def test_clm_domain_credential_link_requires_target_permissions(
        self,
        client: Client,
        django_user_model: Any,
        device_instance_onboarding: dict[str, Any],
        domain_instance: dict[str, Any],
    ) -> None:
        """A manage-only viewer sees no domain credential button that would return 403."""
        from django.contrib.auth.models import Group
        from onboarding.models import OnboardingConfigModel, OnboardingPkiProtocol, OnboardingProtocol

        role = Group.objects.create(name='CLM viewer')
        role.permissions.add(Permission.objects.get(codename='manage_devices'))
        user = django_user_model.objects.create_user(username='clm-viewer', role=role)
        client.force_login(user)

        manual_device = device_instance_onboarding['device']
        est_config = OnboardingConfigModel(
            onboarding_protocol=OnboardingProtocol.EST_USERNAME_PASSWORD, est_password='test_password_12345'
        )
        est_config.set_pki_protocols([OnboardingPkiProtocol.EST])
        est_config.full_clean()
        est_config.save()
        est_device = DeviceModel.objects.create(
            common_name='clm-est-device',
            domain=domain_instance['domain'],
            onboarding_config=est_config,
        )
        manual_clm = reverse('devices:devices_certificate_lifecycle_management', kwargs={'pk': manual_device.pk})
        est_clm = reverse('devices:devices_certificate_lifecycle_management', kwargs={'pk': est_device.pk})

        assert client.get(manual_clm).context['issue_domain_cred_onboarding_url'] == ''
        assert client.get(est_clm).context['issue_domain_cred_onboarding_url'] == ''

        user.user_permissions.add(Permission.objects.get(codename='issue_certificates'))
        assert client.get(manual_clm).context['issue_domain_cred_onboarding_url'] == reverse(
            'devices:devices_certificate_lifecycle_management_choose_domain_credential_issuance_method',
            kwargs={'pk': manual_device.pk, 'profile_id': manual_device.domain.get_domain_credential_profile().pk},
        )
        assert client.get(est_clm).context['issue_domain_cred_onboarding_url'] == ''

        user.user_permissions.add(Permission.objects.get(codename='view_help_pages'))
        assert client.get(est_clm).context['issue_domain_cred_onboarding_url'] == ''

        user.user_permissions.add(Permission.objects.get(codename='download_credentials'))
        assert client.get(est_clm).context['issue_domain_cred_onboarding_url'] == reverse(
            'devices:devices_certificate_lifecycle_management_issue_domain_credential_est_username_password',
            kwargs={'pk': est_device.pk},
        )


@pytest.mark.django_db
class TestDeviceViewSetAPI:
    """Test DeviceViewSet API endpoints."""

    def test_device_viewset_list(self, admin_client: Client, device_instance: dict[str, Any]) -> None:
        """Test API list endpoint for devices."""

        # API endpoint
        url = '/api/devices/'
        response = admin_client.get(url)

        # Should return 200, 401 (unauthorized), or 404 if REST framework URLs aren't configured
        assert response.status_code in [200, 401, 404]


@pytest.mark.django_db
class TestOpcUaGdsPushCLMView:
    """Test OPC UA GDS Push CLM view specific functionality."""

    def test_opcua_gds_push_clm_view_provides_correct_main_url(
        self, admin_client: Client, device_instance_onboarding: dict[str, Any]
    ) -> None:
        """Test that OPC UA GDS Push CLM view provides correct main_url."""
        device = device_instance_onboarding['device']
        # Change device type to GDS Push
        device.device_type = DeviceModel.DeviceType.OPC_UA_GDS_PUSH
        device.save()

        url = reverse('devices:opc_ua_gds_push_certificate_lifecycle_management', kwargs={'pk': device.pk})
        response = admin_client.get(url)

        assert response.status_code == 200
        assert 'main_url' in response.context
        assert response.context['main_url'] == 'devices:devices'


@pytest.mark.django_db
class TestDeviceTableFiltering:
    """Test device table filtering functionality."""

    def test_device_table_with_search_filter(self, admin_client: Client, device_instance: dict[str, Any]) -> None:
        """Test device table with search filter."""
        device = device_instance['device']

        # Search for device by name
        url = reverse('devices:devices') + f'?search={device.common_name}'
        response = admin_client.get(url)

        assert response.status_code == 200
        assert device in response.context['object_list']


@pytest.mark.django_db
class TestNoOnboardingCredentialSections:
    """Test that credential issuance sections show correct protocol status."""

    def test_sections_show_disabled_protocols(self, admin_client: Client, domain_instance: dict[str, Any]) -> None:
        """Test that sections correctly show disabled protocols."""
        domain = domain_instance['domain']

        # Create device with only MANUAL protocol enabled
        no_onboarding_config = NoOnboardingConfigModel()
        no_onboarding_config.set_pki_protocols([NoOnboardingPkiProtocol.MANUAL])
        no_onboarding_config.full_clean()
        no_onboarding_config.save()

        device = DeviceModel.objects.create(
            common_name='test-sections',
            serial_number='SN-SECTIONS',
            domain=domain,
            device_type=DeviceModel.DeviceType.GENERIC_DEVICE,
            no_onboarding_config=no_onboarding_config,
        )

        url = reverse('devices:devices_no_onboarding_clm_issue_application_credential', kwargs={'pk': device.pk})
        response = admin_client.get(url)

        assert response.status_code == 200
        sections = response.context['sections']

        # Check CMP is disabled
        cmp_section = next(s for s in sections if s['protocol'] == 'cmp-shared-secret')
        assert not cmp_section['enabled']

        # Check EST is disabled
        est_section = next(s for s in sections if s['protocol'] == 'est-username-password')
        assert not est_section['enabled']

        # Check MANUAL is enabled
        manual_section = next(s for s in sections if s['protocol'] == 'manual')
        assert manual_section['enabled']


@pytest.mark.django_db
class TestDeviceCreateOnboardingProtocols:
    """Test device creation with different onboarding protocols."""

    @pytest.mark.usefixtures('permissive_protocol_policy')
    def test_create_device_with_manual_onboarding(self, admin_client: Client, domain_instance: dict[str, Any]) -> None:
        """Test MANUAL onboarding can be created from the onboarding create view without a PKI protocol."""
        domain = domain_instance['domain']

        from onboarding.models import OnboardingProtocol

        post_data = {
            'common_name': 'manual-onboarding-device',
            'serial_number': 'SN-MANUAL',
            'domain': domain.pk,
            'onboarding_protocol': str(OnboardingProtocol.MANUAL.value),
            'onboarding_pki_protocols': [],
        }

        url = reverse('devices:devices_create_onboarding')
        response = admin_client.post(url, data=post_data)

        assert response.status_code == HTTPStatus.FOUND
        device = DeviceModel.objects.get(common_name='manual-onboarding-device')
        assert device.onboarding_config is not None
        assert device.onboarding_config.onboarding_protocol == OnboardingProtocol.MANUAL
        assert device.onboarding_config.get_pki_protocols() == []


@pytest.mark.django_db
class TestCLMViewWithoutDomain:
    """Test CLM view behavior for devices without domain."""

    def test_clm_view_device_without_domain_no_issue_urls(self, admin_client: Client) -> None:
        """Test that device without domain has empty issue credential URLs."""
        # Create device without domain
        no_onboarding_config = NoOnboardingConfigModel()
        no_onboarding_config.set_pki_protocols([NoOnboardingPkiProtocol.MANUAL])
        no_onboarding_config.full_clean()
        no_onboarding_config.save()

        device = DeviceModel.objects.create(
            common_name='test-no-domain-clm',
            serial_number='SN-NO-DOMAIN',
            domain=None,
            device_type=DeviceModel.DeviceType.GENERIC_DEVICE,
            no_onboarding_config=no_onboarding_config,
        )

        url = reverse('devices:devices_certificate_lifecycle_management', kwargs={'pk': device.pk})
        response = admin_client.get(url)

        assert response.status_code == 200
        context = response.context
        # Without domain, issue URLs should be empty
        assert context['issue_app_cred_no_onboarding_url'] == ''


@pytest.mark.django_db
@pytest.mark.parametrize('descending', [False, True])
def test_clm_can_sort_profiles_after_profile_label_column_is_removed(tls_client_credential_instance, descending):
    from django.test import RequestFactory
    from devices.views.clm import DeviceCertificateLifecycleManagementSummaryView
    from pki.tests.credential_helpers import issue_test_credential

    issued = tls_client_credential_instance['issued_credential']
    profile = issued.certificate_profile
    profile.display_name = 'zebra'
    profile.save(update_fields=['display_name'])
    second = issue_test_credential(
        issued.device,
        'alpha_sort',
        common_name='sort-test',
        profile_data=profile.profile,
    )
    second.certificate_profile.display_name = ''
    second.certificate_profile.save(update_fields=['display_name'])
    view = DeviceCertificateLifecycleManagementSummaryView()
    sort = '-issued_using_cert_profile' if descending else 'issued_using_cert_profile'
    view.request = RequestFactory().get('/', {'sort': sort})
    expected = [issued.pk, second.pk] if descending else [second.pk, issued.pk]
    assert list(view.get_issued_creds_qs().filter(pk__in=expected).values_list('pk', flat=True)) == expected
