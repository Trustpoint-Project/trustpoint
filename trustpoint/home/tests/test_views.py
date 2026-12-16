# Copyright (c) 2025 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Test cases for home app views."""

from datetime import timedelta
from types import SimpleNamespace
from unittest.mock import Mock, patch

from devices.models import DeviceModel
from django.contrib.auth import get_user_model
from django.contrib.auth.models import Permission
from django.test import RequestFactory, TestCase
from django.urls import reverse
from django.utils import timezone
from pki.models import CertificateModel, CertificateProfileModel, CaModel, IssuedCredentialModel

from ..views import (
    DashboardChartsAndCountsView,
    DashboardView,
    IndexView,
)

User = get_user_model()


class IndexViewTests(TestCase):
    """Test cases for IndexView."""

    def setUp(self) -> None:
        """Set up test fixtures."""
        self.factory = RequestFactory()
        self.user = User.objects.create_user(username='viewuser', password='testpass123')

    def test_index_redirects_to_dashboard(self) -> None:
        """Test that IndexView redirects to dashboard in standard mode."""
        view = IndexView()
        view.request = self.factory.get(reverse('home:index'))
        view.request.user = self.user
        redirect_url = view.get_redirect_url()
        assert redirect_url == reverse('home:dashboard')
        assert view.permanent is False

    def test_index_redirects_to_simplified_overview(self) -> None:
        """Test that IndexView redirects to simplified overview in simplified mode."""
        self.user.view_mode = User.ViewModeChoices.SIMPLIFIED
        self.user.save(update_fields=['view_mode'])
        self.user.user_permissions.set(
            Permission.objects.filter(
                content_type__app_label='users',
                codename__in=('manage_domains', 'manage_devices'),
            )
        )

        view = IndexView()
        view.request = self.factory.get(reverse('home:index'))
        view.request.user = self.user
        redirect_url = view.get_redirect_url()
        assert redirect_url == reverse('home:simplified_overview')
        assert view.permanent is False


class DashboardViewTests(TestCase):
    """Test cases for DashboardView."""

    def setUp(self) -> None:
        """Set up test fixtures."""
        self.factory = RequestFactory()
        self.url = reverse('home:dashboard')

    def test_template_name(self) -> None:
        """Test that DashboardView uses the correct template."""
        view = DashboardView()
        assert view.template_name == 'home/dashboard.html'

    def test_get_context_data(self) -> None:
        """Test that get_context_data returns correct page context."""
        request = self.factory.get(self.url)
        request.user = User(username='dashboarduser', date_format='0', timezone='Europe/Berlin')
        view = DashboardView()
        view.request = request
        view.kwargs = {}
        context = view.get_context_data()
        assert context['page_category'] == 'home'
        assert context['page_name'] == 'dashboard'
        assert context['dashboard_date_format'] == '%d/%m/%Y %H:%M'
        assert context['dashboard_timezone'] == 'Europe/Berlin'


class DashboardChartsAndCountsViewTests(TestCase):
    """Test cases for DashboardChartsAndCountsView."""

    def setUp(self) -> None:
        """Set up test fixtures."""
        self.factory = RequestFactory()
        self.view = DashboardChartsAndCountsView()

    def test_get_with_invalid_date_format(self) -> None:
        """Test GET with invalid date format."""
        request = self.factory.get('/dashboard_data/', {'start_date': 'invalid-date'})

        response = self.view.get(request)

        assert response.status_code == 400
        assert b'Invalid start_date format' in response.content

    def test_get_with_start_date_after_end_date(self) -> None:
        """Test GET with an invalid date range."""
        request = self.factory.get('/dashboard_data/', {'start_date': '2026-04-15', 'end_date': '2026-04-01'})

        response = self.view.get(request)

        assert response.status_code == 400
        assert b'start_date must be on or before end_date' in response.content

    @patch.object(DashboardChartsAndCountsView, 'get_device_count_by_onboarding_status')
    @patch.object(DashboardChartsAndCountsView, 'get_cert_counts')
    @patch.object(DashboardChartsAndCountsView, 'get_issuing_ca_counts')
    def test_get_success(
        self,
        mock_issuing_ca: Mock,
        mock_cert_counts: Mock,
        mock_device_counts: Mock,
    ) -> None:
        """Test successful GET request."""
        mock_device_counts.return_value = {'total': 10}
        mock_cert_counts.return_value = {'total': 20}
        mock_issuing_ca.return_value = {'total': 5}

        request = self.factory.get('/dashboard_data/')

        response = self.view.get(request)

        assert response.status_code == 200
        assert b'device_counts' in response.content
        assert b'cert_counts' in response.content

    @patch('home.views.cache')
    def test_get_dashboard_cache_key_includes_timezone(self, mock_cache: Mock) -> None:
        """Users in different timezones must not share date-filtered cache entries."""
        mock_cache.get.return_value = {}
        request = self.factory.get('/dashboard_data/', {'start_date': '2026-04-15'})

        with timezone.override('Europe/Berlin'):
            self.view.get(request)
        berlin_key = mock_cache.get.call_args.args[0]
        with timezone.override('UTC'):
            self.view.get(request)
        utc_key = mock_cache.get.call_args.args[0]

        assert berlin_key != utc_key

    def test_get_device_count_by_onboarding_status(self) -> None:
        """Test get_device_count_by_onboarding_status method."""
        start_date = timezone.now() - timedelta(days=7)

        with patch.object(DeviceModel.objects, 'filter') as mock_filter:
            mock_filter.return_value.values.return_value.annotate.return_value = []
            result = self.view.get_device_count_by_onboarding_status(start_date)

        assert isinstance(result, dict)
        assert 'total' in result

    def test_get_cert_counts(self) -> None:
        """Test get_cert_counts method."""
        with patch.object(CertificateModel.objects, 'aggregate') as mock_aggregate:
            mock_aggregate.return_value = {
                'total': 10,
                'active': 8,
                'expired': 2,
                'expiring_in_7_days': 1,
                'expiring_in_1_day': 0,
                'expiring_tomorrow': 2,
                'expiring_in_30_days': 3,
            }
            result = self.view.get_cert_counts()

        assert result['total'] == 10
        assert result['active'] == 8
        assert result['expired'] == 2
        assert result['expiring_tomorrow'] == 2
        assert result['expiring_in_30_days'] == 3

    def test_get_issuing_ca_counts(self) -> None:
        """Test get_issuing_ca_counts method."""
        with patch.object(CaModel.objects, 'aggregate') as mock_aggregate:
            mock_aggregate.return_value = {'total': 5, 'active': 4, 'expired': 1}
            result = self.view.get_issuing_ca_counts()

        assert result['total'] == 5
        assert result['active'] == 4

    def test_get_expiring_device_counts(self) -> None:
        """Test get_expiring_device_counts method."""
        with patch.object(DeviceModel.objects, 'filter') as mock_filter:
            mock_filter.return_value.distinct.return_value.count.return_value = 3
            result = self.view.get_expiring_device_counts()

        assert 'expiring_in_1_day' in result
        assert 'expiring_in_7_days' in result
        assert 'expiring_in_30_days' in result

    def test_get_expired_or_revoked_device_counts(self) -> None:
        """Test get_expired_or_revoked_device_counts method."""
        with patch('home.views.filter_expired_or_revoked_devices') as mock_filter_expired_devices:
            mock_filter_expired_devices.return_value.count.return_value = 2
            result = self.view.get_expired_or_revoked_device_counts()

        assert 'expired' in result
        assert result['expired'] == 2

    def test_get_expiring_issuing_ca_counts(self) -> None:
        """Test get_expiring_issuing_ca_counts method."""
        with patch.object(CaModel.objects, 'filter') as mock_filter:
            mock_filter.return_value.distinct.return_value.count.return_value = 1
            result = self.view.get_expiring_issuing_ca_counts()

        assert 'expiring_in_1_day' in result
        assert 'expiring_tomorrow' in result
        assert 'expiring_in_7_days' in result
        assert 'expiring_in_30_days' in result
        assert 'expiring_in_365_days' in result

    def test_get_device_count_by_onboarding_protocol(self) -> None:
        """Test get_device_count_by_onboarding_protocol method."""
        start_date = timezone.now() - timedelta(days=7)

        with patch.object(DeviceModel.objects, 'filter') as mock_filter:
            mock_filter.return_value.values.return_value.annotate.return_value = []
            result = self.view.get_device_count_by_onboarding_protocol(start_date)

        assert isinstance(result, dict)

    def test_get_device_count_by_domain(self) -> None:
        """Test get_device_count_by_domain method."""
        start_date = timezone.now() - timedelta(days=7)

        with patch.object(DeviceModel.objects, 'filter') as mock_filter:
            mock_filter.return_value.values.return_value.annotate.return_value = []
            result = self.view.get_device_count_by_domain(start_date)

        assert isinstance(result, list)

    @patch('home.views.filter_credential_health')
    @patch('home.views.filter_devices_with_expired_or_revoked_domain_credential')
    @patch('home.views.filter_devices_with_expiring_domain_credential')
    @patch('home.views.filter_devices_with_valid_domain_credential')
    @patch('home.views.filter_devices_without_domain_credential')
    @patch.object(type(DeviceModel.objects), 'filter')
    def test_get_device_domain_credential_counts_uses_only_onboarding_devices(
        self,
        mock_devices_filter: Mock,
        mock_without_domain_credential: Mock,
        mock_valid_domain_credential: Mock,
        mock_expiring_domain_credential: Mock,
        mock_expired_domain_credential: Mock,
        mock_future_domain_credential: Mock,
    ) -> None:
        """Domain-credential chart should scope itself to devices with onboarding."""
        onboarding_devices = Mock()
        mock_devices_filter.return_value = onboarding_devices
        mock_without_domain_credential.return_value.count.return_value = 1
        mock_valid_domain_credential.return_value.count.return_value = 2
        mock_expiring_domain_credential.return_value.count.return_value = 3
        mock_expired_domain_credential.return_value.count.return_value = 4
        mock_future_domain_credential.return_value.count.return_value = 5

        result = self.view.get_device_domain_credential_counts()

        mock_devices_filter.assert_called_once_with(onboarding_config__isnull=False)
        mock_without_domain_credential.assert_called_once_with(onboarding_devices)
        assert result['not_yet_valid'] == 5
        assert result['total'] == 15

    @patch('home.views.filter_credential_health')
    @patch('home.views.filter_devices_with_expired_or_revoked_application_certificates')
    @patch('home.views.filter_devices_with_active_application_certificates')
    @patch('home.views.filter_devices_without_application_certificates')
    @patch('home.views.filter_no_onboarding_devices')
    @patch.object(type(DeviceModel.objects), 'all')
    def test_get_device_application_certificate_counts_uses_only_no_onboarding_devices(
        self,
        mock_all_devices: Mock,
        mock_no_onboarding_devices: Mock,
        mock_without_application_certificates: Mock,
        mock_active_application_certificates: Mock,
        mock_expired_application_certificates: Mock,
        mock_future_application_certificates: Mock,
    ) -> None:
        """Application-certificate chart should scope itself to manual devices."""
        all_devices = Mock()
        no_onboarding_devices = Mock()
        mock_all_devices.return_value = all_devices
        mock_no_onboarding_devices.return_value = no_onboarding_devices
        mock_without_application_certificates.return_value.count.return_value = 1
        mock_active_application_certificates.return_value.count.return_value = 2
        mock_expired_application_certificates.return_value.count.return_value = 3
        mock_future_application_certificates.return_value.count.return_value = 4

        result = self.view.get_device_application_certificate_counts()

        mock_all_devices.assert_called_once_with()
        mock_no_onboarding_devices.assert_called_once_with(all_devices)
        mock_without_application_certificates.assert_called_once_with(no_onboarding_devices)
        assert result['not_yet_valid'] == 4
        assert result['total'] == 10

    def test_get_cert_counts_by_status(self) -> None:
        """Test get_cert_counts_by_status method."""
        start_date = timezone.now() - timedelta(days=7)

        with patch.object(CertificateModel.objects, 'filter') as mock_filter:
            mock_filter.return_value = []
            result = self.view.get_cert_counts_by_status(start_date)

        assert isinstance(result, dict)

    def test_get_cert_counts_by_issuing_ca(self) -> None:
        """Test get_cert_counts_by_issuing_ca method."""
        start_date = timezone.now() - timedelta(days=7)

        with patch.object(CertificateModel.objects, 'filter') as mock_filter:
            mock_filter.return_value.filter.return_value.values.return_value.annotate.return_value = []
            result = self.view.get_cert_counts_by_issuing_ca(start_date)

        assert isinstance(result, list)

    def test_get_cert_counts_by_issuing_ca_groups_counts_in_one_query(self) -> None:
        """All CA counts come from one grouped query and CAs without certificates get zero."""
        first_ca = SimpleNamespace(unique_name='first', credential=SimpleNamespace(certificate_id=1))
        second_ca = SimpleNamespace(unique_name='second', credential=SimpleNamespace(certificate_id=2))

        with (
            patch('home.views.CaModel.objects.filter') as ca_filter,
            patch('home.views.CertificateModel.objects.filter') as cert_filter,
        ):
            ca_filter.return_value.exclude.return_value.select_related.return_value.order_by.return_value = [
                first_ca,
                second_ca,
                SimpleNamespace(unique_name='no-credential', credential=None),
                SimpleNamespace(unique_name='no-certificate', credential=SimpleNamespace(certificate_id=None)),
            ]
            cert_filter.return_value.exclude.return_value.filter.return_value.values.return_value.annotate.return_value = [
                {'issuer_id': 1, 'cert_count': 3},
            ]

            result = self.view.get_cert_counts_by_issuing_ca(None)

        assert result == [
            {'ca_name': 'first', 'cert_count': 3},
            {'ca_name': 'second', 'cert_count': 0},
        ]
        cert_filter.assert_called_once_with(issuer_id__in={1, 2})

    def test_get_cert_counts_by_profile(self) -> None:
        """Test get_cert_counts_by_profile method."""
        start_date = timezone.now() - timedelta(days=7)

        with patch.object(CertificateProfileModel.objects, 'all') as mock_all:
            mock_all.return_value = []
            with patch.object(IssuedCredentialModel.objects, 'filter') as mock_filter:
                mock_filter.return_value.values.return_value.annotate.return_value = []
                result = self.view.get_cert_counts_by_profile(start_date)

        assert isinstance(result, dict)

    @patch.object(DashboardChartsAndCountsView, 'get_device_enrollment_counts')
    @patch.object(DashboardChartsAndCountsView, 'get_device_domain_credential_counts')
    @patch.object(DashboardChartsAndCountsView, 'get_device_application_certificate_counts')
    @patch.object(DashboardChartsAndCountsView, 'get_expiring_application_certificate_counts')
    @patch.object(DashboardChartsAndCountsView, 'get_device_count_by_onboarding_protocol')
    @patch.object(DashboardChartsAndCountsView, 'get_device_count_by_domain')
    def test_get_device_charts_data(
        self,
        mock_domain: Mock,
        mock_protocol: Mock,
        mock_expiring_application_certificates: Mock,
        mock_application_certificates: Mock,
        mock_domain_credentials: Mock,
        mock_enrollment: Mock,
    ) -> None:
        """Test get_device_charts_data method."""
        mock_enrollment.return_value = {'total': 10}
        mock_domain_credentials.return_value = {'total': 7}
        mock_application_certificates.return_value = {'total': 4}
        mock_expiring_application_certificates.return_value = {'expiring_in_1_day': 1, 'expiring_in_7_days': 2}
        mock_protocol.return_value = {'CMP': 5}
        mock_domain.return_value = [{'domain_name': 'test', 'count': 10}]

        dashboard_data: dict = {}
        start_date = timezone.now()
        reference_date = timezone.now()

        self.view.get_device_charts_data(dashboard_data, start_date, reference_date)

        assert 'device_enrollment_counts' in dashboard_data
        assert 'device_domain_credential_counts' in dashboard_data
        assert 'device_application_certificate_counts' in dashboard_data
        assert 'expiring_application_certificate_counts' in dashboard_data
        assert 'device_counts_by_op' in dashboard_data
        assert 'device_counts_by_domain' in dashboard_data

    @patch.object(DashboardChartsAndCountsView, 'get_cert_counts_by_status')
    @patch.object(DashboardChartsAndCountsView, 'get_cert_counts_by_profile')
    def test_get_cert_charts_data(
        self,
        mock_profile: Mock,
        mock_status: Mock,
    ) -> None:
        """Test get_cert_charts_data method."""
        mock_status.return_value = {'Valid': 10}
        mock_profile.return_value = {'Default': 10}

        dashboard_data: dict = {}
        start_date = timezone.now()
        end_date = timezone.now()
        reference_date = timezone.now()

        self.view.get_cert_charts_data(dashboard_data, start_date, end_date, reference_date)

        assert 'cert_counts_by_status' in dashboard_data
        assert 'cert_counts_by_profile' in dashboard_data

    @patch.object(DashboardChartsAndCountsView, 'get_cert_counts_by_issuing_ca')
    def test_get_ca_charts_data(
        self,
        mock_ca: Mock,
    ) -> None:
        """Test get_ca_charts_data method."""
        mock_ca.return_value = [{'ca_name': 'test', 'count': 10}]

        dashboard_data: dict = {}
        start_date = timezone.now()
        end_date = timezone.now()

        self.view.get_ca_charts_data(dashboard_data, start_date, end_date)

        assert 'cert_counts_by_issuing_ca' in dashboard_data
