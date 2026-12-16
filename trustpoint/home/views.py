# Copyright (c) 2024 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Contains views that handle HTTP requests and return appropriate responses for the application."""

from __future__ import annotations

import hashlib
from collections import Counter
from datetime import datetime, time, timedelta
from typing import Any

from django.contrib.auth.mixins import LoginRequiredMixin
from django.core.cache import cache
from django.db.models import Case, CharField, Count, F, Q, QuerySet, Value, When
from django.http import HttpRequest, JsonResponse
from django.urls import reverse
from django.utils import dateparse, timezone
from django.views.generic import TemplateView, View
from django.views.generic.base import RedirectView

from crypto.models import CryptoProviderProfileModel
from devices.dashboard_filters import (
    filter_active_devices,
    filter_devices_with_active_application_certificates,
    filter_devices_with_expired_or_revoked_application_certificates,
    filter_devices_with_expired_or_revoked_domain_credential,
    filter_devices_with_expiring_domain_credential,
    filter_devices_with_expiring_domain_credential_in_1_day,
    filter_devices_with_expiring_domain_credential_in_7_days,
    filter_devices_with_expiring_domain_credential_in_30_days,
    filter_devices_with_valid_domain_credential,
    filter_devices_without_application_certificates,
    filter_devices_without_domain_credential,
    filter_expired_or_revoked_devices,
    filter_no_onboarding_devices,
    filter_onboarded_devices,
    filter_pending_devices,
)
from devices.health import filter_credential_health
from devices.models import DeviceModel
from management.i18n import DATE_FORMATS, DEFAULT_DATE_FORMAT, DEFAULT_TIMEZONE
from management.models.security import SecurityConfig
from onboarding.models import OnboardingProtocol, OnboardingStatus
from pki.models import CaModel, CertificateModel, CertificateProfileModel, IssuedCredentialModel
from pki.models.truststore import ActiveTrustpointTlsServerCredentialModel
from pki.services.certificate_health import certificate_health_conditions, classify_certificate
from trustpoint.logger import LoggerMixin
from users.permissions import AppPermissions

from .metrics import SUPPORTED_EXPIRY_DAYS, certificate_health_counts
from .notifications import get_notification_payload

SUCCESS = 25
ERROR = 40


class IndexView(RedirectView):
    """Redirects authenticated users to the dashboard or simplified view based on UI config."""

    permanent = False

    def get_redirect_url(self, *args: Any, **kwargs: Any) -> str | None:
        """Get the redirect URL based on UI configuration."""
        del args, kwargs
        if getattr(self.request.user, 'view_mode', 'standard') == 'simplified' and self.request.user.has_perms(
            (AppPermissions.MANAGE_DOMAINS, AppPermissions.MANAGE_DEVICES)
        ):
            return reverse('home:simplified_overview')
        return reverse('home:dashboard')


class DashboardView(LoginRequiredMixin, TemplateView):
    """Render the main dashboard for authenticated users."""

    template_name = 'home/dashboard.html'

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        """Return the dashboard navigation context."""
        context = super().get_context_data(**kwargs)
        context['page_category'] = 'home'
        context['page_name'] = 'dashboard'
        date_format = getattr(self.request.user, 'date_format', DEFAULT_DATE_FORMAT)
        context['dashboard_date_format'] = DATE_FORMATS.get(date_format, DATE_FORMATS[DEFAULT_DATE_FORMAT])
        context['dashboard_timezone'] = getattr(self.request.user, 'timezone', DEFAULT_TIMEZONE)
        return context


def device_linked_certificate_queryset() -> QuerySet[CertificateModel]:
    """Conservative provisional scope: end-entity leaf certificates of issued device credentials.

    NOT a complete all-managed-certificates queryset. This excludes certificates only
    observed, trusted, or externally managed outside IssuedCredentialModel.
    """
    credential_certificates = IssuedCredentialModel.objects.exclude(credential__certificate__isnull=True).values(
        'credential__certificate_id'
    )
    return CertificateModel.objects.filter(pk__in=credential_certificates).filter(
        Q(basic_constraints_extension__ca=False) | Q(basic_constraints_extension__isnull=True)
    )


def get_overview_payload(*, expiry_days: int, as_of: datetime | None = None) -> dict[str, Any]:
    """Return one timestamp-consistent and read-only snapshot."""
    timestamp = as_of or timezone.now()
    health = certificate_health_counts(device_linked_certificate_queryset(), expiry_days=expiry_days, as_of=timestamp)
    # Deliberately exclude keyless CAs and RA-only CA configurations.
    issuing_types = (
        CaModel.CaTypeChoice.AUTOGEN_ROOT,
        CaModel.CaTypeChoice.AUTOGEN,
        CaModel.CaTypeChoice.LOCAL_UNPROTECTED,
        CaModel.CaTypeChoice.LOCAL_PKCS11,
        CaModel.CaTypeChoice.SELF_SIGNED,
        CaModel.CaTypeChoice.REMOTE_ISSUING_EST,
        CaModel.CaTypeChoice.REMOTE_ISSUING_CMP,
        CaModel.CaTypeChoice.REMOTE_ISSUING_CSR,
    )
    enabled_issuing_cas = CaModel.objects.filter(
        is_active=True,
        ca_type__in=issuing_types,
        credential__isnull=False,
    ).count()
    return {
        'as_of': timestamp.isoformat(),
        'expiry_days': expiry_days,
        'scope': 'device_linked_issued_end_entity_certificates',
        'scope_complete': False,
        'certificates': health,
        'devices': {'managed': DeviceModel.objects.count()},
        'issuing_cas': {'enabled': enabled_issuing_cas, 'availability_verified': False},
    }


def get_security_posture_payload(*, as_of: datetime | None = None) -> dict[str, Any]:
    """Observable checks only; not a security score, policy audit, or cryptographic assurance rating."""
    now = as_of or timezone.now()
    profile = CryptoProviderProfileModel.objects.filter(active=True).first()
    backend = {
        'kind': profile.get_backend_kind_display() if profile else 'Not configured',
        'probe_status': profile.get_last_probe_status_display() if profile else 'Unknown',
        'last_probe_at': profile.last_probe_at.isoformat() if profile and profile.last_probe_at else None,
    }
    active_tls = (
        ActiveTrustpointTlsServerCredentialModel.objects.select_related('credential__certificate').filter(pk=1).first()
    )
    certificate = active_tls.credential.certificate if active_tls and active_tls.credential else None
    if certificate is None:
        tls: dict[str, str | int | None] = {'state': 'missing', 'expires_at': None, 'days_remaining': None}
    else:
        state = classify_certificate(
            not_valid_before=certificate.not_valid_before,
            not_valid_after=certificate.not_valid_after,
            revoked=hasattr(certificate, 'revoked_certificate'),
            as_of=now,
            expiry_days=0,
        )
        tls = {
            'state': state,
            'expires_at': certificate.not_valid_after.isoformat(),
            'days_remaining': max(0, (certificate.not_valid_after - now).days),
        }
    try:
        security = SecurityConfig.get_single()
    except (SecurityConfig.DoesNotExist, SecurityConfig.MultipleObjectsReturned):
        security = None
    security_mode = {
        'value': security.security_mode if security else None,
        'label': str(security.get_security_mode_display()) if security else 'Not configured',
    }
    return {
        'as_of': now.isoformat(),
        'tls_certificate': tls,
        'crypto_backend': backend,
        'security_config': security_mode,
        'assessment': 'Individual configuration and freshness checks; no overall security score.',
    }


class DashboardSecurityAPIView(LoginRequiredMixin, View):
    """Read-only operational security indicators with no implied security rating."""

    http_method_names = ('get', 'head', 'options')

    def get(self, request: HttpRequest, *args: Any, **kwargs: Any) -> JsonResponse:
        """Return the requested dashboard snapshot."""
        del request, args, kwargs
        return JsonResponse(get_security_posture_payload())


class DashboardOverviewAPIView(LoginRequiredMixin, View):
    """GET-only endpoint; no notification refresh or state changes on read."""

    http_method_names = ('get', 'head', 'options')

    def get(self, request: HttpRequest, *args: Any, **kwargs: Any) -> JsonResponse:
        """Return the requested dashboard snapshot."""
        del args, kwargs
        raw_days = request.GET.get('expiry_days', '30')
        try:
            days = int(raw_days)
        except (ValueError, TypeError):
            return JsonResponse({'error': 'expiry_days must be 7, 30, or 90'}, status=400)
        if days not in SUPPORTED_EXPIRY_DAYS:
            return JsonResponse({'error': 'expiry_days must be 7, 30, or 90'}, status=400)
        return JsonResponse(get_overview_payload(expiry_days=days))


class DashboardNotificationsAPIView(LoginRequiredMixin, View):
    """Read-only notification view; never invokes notification generation."""

    http_method_names = ('get', 'head', 'options')

    def get(self, request: HttpRequest, *args: Any, **kwargs: Any) -> JsonResponse:
        """Return the requested dashboard snapshot."""
        del args, kwargs
        try:
            days = int(request.GET.get('activity_days', '30'))
        except (ValueError, TypeError):
            return JsonResponse({'error': 'activity_days must be 7, 30, or 90'}, status=400)
        if days not in (7, 30, 90):
            return JsonResponse({'error': 'activity_days must be 7, 30, or 90'}, status=400)
        return JsonResponse(get_notification_payload(activity_days=days))


class DashboardChartsAndCountsView(LoggerMixin, TemplateView):
    """View to mark the notification as Solved."""

    @staticmethod
    def _parse_dashboard_query_date(value: str, default_time: time) -> datetime | None:
        """Parse a dashboard query date from either YYYY-MM-DD or an ISO datetime string."""
        try:
            parsed_datetime = dateparse.parse_datetime(value)
            parsed_date = dateparse.parse_date(value)
        except ValueError:
            return None
        if parsed_datetime:
            if timezone.is_naive(parsed_datetime):
                return timezone.make_aware(parsed_datetime)
            return parsed_datetime

        if parsed_date:
            return timezone.make_aware(datetime.combine(parsed_date, default_time))

        return None

    @staticmethod
    def _apply_created_at_date_range(
        queryset: QuerySet[Any],
        start_date: datetime | None = None,
        end_date: datetime | None = None,
    ) -> QuerySet[Any]:
        """Apply an inclusive created-at date range to a queryset."""
        if start_date is not None:
            queryset = queryset.filter(created_at__gte=start_date)

        if end_date is not None:
            queryset = queryset.filter(created_at__lt=end_date + timedelta(days=1))

        return queryset

    def _get_dashboard_dates(
        self,
        request: HttpRequest,
    ) -> tuple[datetime | None, datetime | None, datetime] | JsonResponse:
        """Parse and validate the dashboard date query parameters."""
        start_date = request.GET.get('start_date')
        end_date = request.GET.get('end_date')
        reference_date = request.GET.get('reference_date')
        current_time = timezone.now()
        start_date_object: datetime | None = None
        end_date_object: datetime | None = None
        reference_date_object = current_time
        local_time = timezone.localtime(current_time).time()

        if start_date:
            parsed_start_date = self._parse_dashboard_query_date(start_date, datetime.min.time())
            if not parsed_start_date:
                return JsonResponse({'error': 'Invalid start_date format. Use YYYY-MM-DD.'}, status=400)
            start_date_object = timezone.make_aware(datetime.combine(parsed_start_date.date(), datetime.min.time()))

        if end_date:
            parsed_end_date = self._parse_dashboard_query_date(end_date, datetime.min.time())
            if not parsed_end_date:
                return JsonResponse({'error': 'Invalid end_date format. Use YYYY-MM-DD.'}, status=400)
            end_date_object = timezone.make_aware(datetime.combine(parsed_end_date.date(), datetime.min.time()))

        if start_date_object is not None and end_date_object is not None and start_date_object > end_date_object:
            return JsonResponse({'error': 'start_date must be on or before end_date.'}, status=400)

        if reference_date:
            parsed_reference_date = self._parse_dashboard_query_date(reference_date, local_time)
            if not parsed_reference_date:
                return JsonResponse({'error': 'Invalid reference_date format. Use YYYY-MM-DD.'}, status=400)
            reference_date_object = parsed_reference_date
        elif end_date_object is not None:
            reference_date_object = timezone.make_aware(datetime.combine(end_date_object.date(), time.max))
        elif start_date_object is not None:
            reference_date_object = timezone.make_aware(datetime.combine(start_date_object.date(), local_time))

        return start_date_object, end_date_object, reference_date_object

    def get(self, request: HttpRequest, *args: Any, **kwargs: Any) -> JsonResponse:
        """Get dashboard data for panels, tables and charts.

        Args:
            request: The HTTP request object.
            *args: Additional positional arguments.
            **kwargs: Keyword arguments passed to super().get_context_data.

        Returns:
            The JSON response containing dashboard data.
        """
        del args
        del kwargs

        parsed_dates = self._get_dashboard_dates(request)
        if isinstance(parsed_dates, JsonResponse):
            return parsed_dates
        start_date_object, end_date_object, reference_date_object = parsed_dates
        cache_signature = f'{timezone.get_current_timezone_name()}:{request.GET.urlencode()}'
        cache_key = (
            'home.dashboard.analytics.'
            f'{hashlib.sha256(cache_signature.encode()).hexdigest()}'
            f'.{int(timezone.now().timestamp() // 30)}'
        )
        cached = cache.get(cache_key)
        if isinstance(cached, dict):
            return JsonResponse(cached)
        dashboard_data: dict[str, Any] = {}

        device_dashboard_counts = self.get_device_dashboard_card_counts(reference_date_object)
        if device_dashboard_counts:
            dashboard_data['device_dashboard_counts'] = device_dashboard_counts

        expiring_device_counts = self.get_expiring_domain_credential_counts(reference_date_object)
        device_counts = self.get_device_count_by_onboarding_status(
            start_date_object, expiring_device_counts=expiring_device_counts
        )
        if expiring_device_counts:
            device_counts.update(expiring_device_counts)

        dashboard_data['device_counts'] = device_counts
        self.logger.debug('device counts %s', device_counts)

        cert_counts = self.get_cert_counts(reference_date_object)
        if cert_counts:
            dashboard_data['cert_counts'] = cert_counts

        expiring_issuing_ca_counts = self.get_expiring_issuing_ca_counts(reference_date_object)
        issuing_ca_counts = self.get_issuing_ca_counts(
            reference_date_object, expiring_issuing_ca_counts=expiring_issuing_ca_counts
        )
        if issuing_ca_counts:
            dashboard_data['issuing_ca_counts'] = issuing_ca_counts

        if expiring_issuing_ca_counts:
            dashboard_data['expiring_issuing_ca_counts'] = expiring_issuing_ca_counts

        self.get_device_charts_data(dashboard_data, start_date_object, reference_date_object)
        self.get_cert_charts_data(dashboard_data, start_date_object, end_date_object, reference_date_object)
        self.get_ca_charts_data(dashboard_data, start_date_object, end_date_object)

        cache.set(cache_key, dashboard_data, 35)
        return JsonResponse(dashboard_data)

    def get_device_charts_data(
        self,
        dashboard_data: dict[str, Any],
        start_date: datetime | None,
        reference_date: datetime,
    ) -> None:
        """Fetch data from database for device charts and add to dashboard data object.

        Args:
            dashboard_data: The dashboard data object.
            start_date: The start date for fetching device data.
            reference_date: The reference date for expiry-based device data.

        Returns:
            It returns nothing. It adds the device related data in dashboard_data object.
        """
        device_enrollment_counts = self.get_device_enrollment_counts(start_date)
        if device_enrollment_counts:
            dashboard_data['device_enrollment_counts'] = device_enrollment_counts

        device_domain_credential_counts = self.get_device_domain_credential_counts(reference_date)
        if device_domain_credential_counts:
            dashboard_data['device_domain_credential_counts'] = device_domain_credential_counts

        device_application_certificate_counts = self.get_device_application_certificate_counts(reference_date)
        if device_application_certificate_counts:
            dashboard_data['device_application_certificate_counts'] = device_application_certificate_counts

        expiring_application_certificate_counts = self.get_expiring_application_certificate_counts(reference_date)
        if expiring_application_certificate_counts:
            dashboard_data['expiring_application_certificate_counts'] = expiring_application_certificate_counts

        device_counts_by_op = self.get_device_count_by_onboarding_protocol(start_date)
        if device_counts_by_op:
            dashboard_data['device_counts_by_op'] = device_counts_by_op

        device_counts_by_domain = self.get_device_count_by_domain(start_date)
        if device_counts_by_domain:
            dashboard_data['device_counts_by_domain'] = device_counts_by_domain

    def get_cert_charts_data(
        self,
        dashboard_data: dict[str, Any],
        start_date: datetime | None,
        end_date: datetime | None,
        reference_date: datetime,
    ) -> None:
        """Fetch data from database for certificate charts and add to dashboard data object.

        Args:
            dashboard_data: The dashboard data object.
            start_date: The start date for fetching certificate data.
            end_date: The optional inclusive end date for period-based certificate charts.
            reference_date: The reference date for expiry-based certificate data.

        Returns:
            It returns nothing. It adds the certificate related data in dashboard_data object.
        """
        cert_counts_by_status = self.get_cert_counts_by_status(start_date, end_date, reference_date)
        if cert_counts_by_status:
            dashboard_data['cert_counts_by_status'] = cert_counts_by_status

        cert_counts_by_profile = self.get_cert_counts_by_profile(start_date, end_date)
        if cert_counts_by_profile:
            dashboard_data['cert_counts_by_profile'] = cert_counts_by_profile

    def get_ca_charts_data(
        self,
        dashboard_data: dict[str, Any],
        start_date: datetime | None,
        end_date: datetime | None,
    ) -> None:
        """Fetch data from database for issuing ca charts and add to dashboard data object.

        Args:
            dashboard_data: The dashboard data object.
            start_date: The start date for fetching issuing ca data.
            end_date: The optional inclusive end date for period-based issuing CA charts.

        Returns:
            It returns nothing. It adds the issuing ca related data in dashboard_data object.
        """
        cert_counts_by_issuing_ca = self.get_cert_counts_by_issuing_ca(start_date, end_date)
        if cert_counts_by_issuing_ca:
            dashboard_data['cert_counts_by_issuing_ca'] = cert_counts_by_issuing_ca

    def get_device_dashboard_card_counts(self, reference_date: datetime | None = None) -> dict[str, Any]:
        """Fetch device dashboard card counts based on real table filters."""
        try:
            devices = DeviceModel.objects.all()
            reference_time = reference_date or timezone.now()
            expiring_in_1_day = filter_devices_with_expiring_domain_credential_in_1_day(devices, reference_time).count()
            expiring_in_7_days = filter_devices_with_expiring_domain_credential_in_7_days(
                devices, reference_time
            ).count()
            expiring_in_30_days = filter_devices_with_expiring_domain_credential_in_30_days(
                devices,
                reference_time,
            ).count()

            return {
                'pending': filter_pending_devices(devices).count(),
                'valid': filter_devices_with_valid_domain_credential(devices, reference_time).count(),
                'expiring_in_1_day': expiring_in_1_day,
                'expiring_in_7_days': expiring_in_7_days,
                'expiring_in_30_days': expiring_in_30_days,
                'expired': filter_expired_or_revoked_devices(devices, reference_time).count(),
                'expiring': expiring_in_1_day + expiring_in_7_days + expiring_in_30_days,
            }
        except Exception as exception:
            err_msg = f'Error occurred in device dashboard card count query: {exception}'
            self.logger.exception(err_msg)
            return {}

    def get_device_enrollment_counts(self, start_date: datetime | None) -> dict[str, Any]:
        """Fetch device counts grouped by enrollment state."""
        try:
            del start_date
            devices = DeviceModel.objects.all()
            no_onboarding_count = filter_no_onboarding_devices(devices).count()
            pending_count = filter_pending_devices(devices).count()
            onboarded_count = filter_onboarded_devices(devices).count()

            return {
                'no_onboarding': no_onboarding_count,
                'pending': pending_count,
                'onboarded': onboarded_count,
                'total': no_onboarding_count + pending_count + onboarded_count,
            }
        except Exception as exception:
            err_msg = f'Error occurred in device enrollment count query: {exception}'
            self.logger.exception(err_msg)
            return {}

    def get_device_domain_credential_counts(self, reference_date: datetime | None = None) -> dict[str, Any]:
        """Fetch domain-credential states for devices that use onboarding."""
        try:
            devices = DeviceModel.objects.filter(onboarding_config__isnull=False)
            reference_time = reference_date or timezone.now()
            no_domain_credential_count = filter_devices_without_domain_credential(devices).count()
            valid_count = filter_devices_with_valid_domain_credential(devices, reference_time).count()
            expiring_count = filter_devices_with_expiring_domain_credential(devices, reference_time).count()
            expired_or_revoked_count = filter_devices_with_expired_or_revoked_domain_credential(
                devices, reference_time
            ).count()
            not_yet_valid_count = filter_credential_health(
                devices,
                IssuedCredentialModel.IssuedCredentialType.DOMAIN_CREDENTIAL,
                ['not_yet_valid'],
                as_of=reference_time,
            ).count()

            return {
                'none': no_domain_credential_count,
                'valid': valid_count,
                'expiring': expiring_count,
                'expired': expired_or_revoked_count,
                'not_yet_valid': not_yet_valid_count,
                'total': (
                    no_domain_credential_count
                    + valid_count
                    + expiring_count
                    + expired_or_revoked_count
                    + not_yet_valid_count
                ),
            }
        except Exception as exception:
            err_msg = f'Error occurred in device domain credential count query: {exception}'
            self.logger.exception(err_msg)
            return {}

    def get_device_application_certificate_counts(self, reference_date: datetime | None = None) -> dict[str, Any]:
        """Fetch application-certificate states for devices without onboarding."""
        try:
            devices = filter_no_onboarding_devices(DeviceModel.objects.all())
            reference_time = reference_date or timezone.now()
            none_count = filter_devices_without_application_certificates(devices).count()
            active_count = filter_devices_with_active_application_certificates(devices, reference_time).count()
            expired_or_revoked_count = filter_devices_with_expired_or_revoked_application_certificates(
                devices, reference_time
            ).count()
            not_yet_valid_count = filter_credential_health(
                devices,
                IssuedCredentialModel.IssuedCredentialType.APPLICATION_CREDENTIAL,
                ['not_yet_valid'],
                as_of=reference_time,
            ).count()

            return {
                'none': none_count,
                'active': active_count,
                'expired': expired_or_revoked_count,
                'not_yet_valid': not_yet_valid_count,
                'total': none_count + active_count + expired_or_revoked_count + not_yet_valid_count,
            }
        except Exception as exception:
            err_msg = f'Error occurred in device application certificate count query: {exception}'
            self.logger.exception(err_msg)
            return {}

    def get_device_count_by_onboarding_status(
        self,
        start_date: datetime | None,
        *,
        expiring_device_counts: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Fetch device count by onboarding status from database.

        Active devices: Devices with NoOnboardingConfigModel OR OnboardingConfigModel with ONBOARDED status
        Pending devices: Devices with OnboardingConfigModel with PENDING status

        Args:
            start_date: The start date for fetching data.
            expiring_device_counts: Precomputed domain-credential expiry buckets, if already loaded.

        Returns:
            It returns device counts grouped by device onboarding status.
        """
        try:
            device_counts_expiring = (
                expiring_device_counts
                if expiring_device_counts is not None
                else self.get_expiring_device_counts(start_date or timezone.now())
            )
            devices_after_start = self._apply_created_at_date_range(DeviceModel.objects.all(), start_date)
            device_counts_expired = self.get_expired_or_revoked_device_counts(devices_after_start)

            active_count = filter_active_devices(devices_after_start).count()
            pending_count = filter_pending_devices(devices_after_start).count()

            device_os_counts = {
                'Onboarded': active_count,
                'Pending': pending_count,
            }

            device_os_counts.update(device_counts_expiring)
            device_os_counts.update(device_counts_expired)
            device_os_counts['total'] = active_count + pending_count

            device_os_counts['active'] = active_count
            device_os_counts['pending'] = pending_count
            device_os_counts['expiring'] = (
                device_counts_expiring.get('expiring_in_1_day', 0)
                + device_counts_expiring.get('expiring_in_7_days', 0)
                + device_counts_expiring.get('expiring_in_30_days', 0)
            )
            device_os_counts['expired'] = device_counts_expired.get('expired', 0)

        except Exception as exception:
            err_msg = f'Error occurred in device count by onboarding protocol query: {exception}'
            self.logger.exception(err_msg)
            device_os_counts = {}

        return device_os_counts

    def get_cert_counts(self, reference_date: datetime | None = None) -> dict[str, Any]:
        """Count the existing certificate population using shared health predicates."""
        now = reference_date if reference_date is not None else timezone.now()
        conditions = certificate_health_conditions(as_of=now, expiry_days=30)
        current = conditions['valid'] | conditions['expiring']
        try:
            return CertificateModel.objects.aggregate(
                total=Count('id'),
                active=Count('id', filter=conditions['valid']),
                expiring_in_1_day=Count('id', filter=current & Q(not_valid_after__lte=now + timedelta(days=1))),
                expiring_tomorrow=Count(
                    'id',
                    filter=current
                    & Q(
                        not_valid_after__gt=now + timedelta(days=1),
                        not_valid_after__lte=now + timedelta(days=2),
                    ),
                ),
                expiring_in_7_days=Count(
                    'id',
                    filter=current
                    & Q(
                        not_valid_after__gt=now + timedelta(days=1),
                        not_valid_after__lte=now + timedelta(days=7),
                    ),
                ),
                expiring_in_30_days=Count(
                    'id',
                    filter=current
                    & Q(
                        not_valid_after__gt=now + timedelta(days=7),
                        not_valid_after__lte=now + timedelta(days=30),
                    ),
                ),
                expired=Count('id', filter=conditions['expired']),
            )
        except Exception:
            self.logger.exception('Error occurred in certificate count query')
            return {}

    def get_expiring_certificate_counts(self, reference_date: datetime | None = None) -> dict[str, int]:
        """Return only the expiring-certificate windows for charting."""
        cert_counts = self.get_cert_counts(reference_date)
        return {
            'expiring_in_1_day': cert_counts.get('expiring_in_1_day', 0),
            'expiring_tomorrow': cert_counts.get('expiring_tomorrow', 0),
            'expiring_in_7_days': cert_counts.get('expiring_in_7_days', 0),
            'expiring_in_30_days': cert_counts.get('expiring_in_30_days', 0),
        }

    def get_cert_counts_by_status(
        self,
        start_date: datetime | None,
        end_date: datetime | None = None,
        reference_date: datetime | None = None,
    ) -> dict[str, Any]:
        """Fetch certs count by onboarding status from database.

        Args:
            start_date: The start date for fetching data.
            end_date: The optional inclusive end date for the created-at range.
            end_date: The inclusive end date for fetching data.
            reference_date: The point in time to evaluate certificate status at.

        Returns:
            It returns device counts grouped by device onboarding status.
        """
        status_mapping = {key: str(value) for key, value in CertificateModel.CertificateStatus.choices}
        cert_status_counts = dict.fromkeys(status_mapping.values(), 0)
        try:
            as_of_date = reference_date or end_date or timezone.now()
            cert_queryset = self._apply_created_at_date_range(
                CertificateModel.objects.all(),
                start_date,
                end_date,
            )
            conditions = certificate_health_conditions(
                as_of=as_of_date,
                expiry_days=0,
                revoked_condition=Q(revoked_certificate__revoked_at__lte=as_of_date),
            )
            cert_status_qr = (
                cert_queryset.annotate(
                    status_as_of=Case(
                        When(
                            conditions['revoked'],
                            then=Value(CertificateModel.CertificateStatus.REVOKED),
                        ),
                        When(
                            conditions['not_yet_valid'],
                            then=Value(CertificateModel.CertificateStatus.NOT_YET_VALID),
                        ),
                        When(
                            conditions['expired'],
                            then=Value(CertificateModel.CertificateStatus.EXPIRED),
                        ),
                        default=Value(CertificateModel.CertificateStatus.OK),
                        output_field=CharField(),
                    )
                )
                .values('status_as_of')
                .annotate(cert_count=Count('id'))
            )
            cert_status_counts.update(
                {status_mapping[item['status_as_of']]: item['cert_count'] for item in cert_status_qr}
            )
        except Exception as exception:
            err_msg = f'Error occurred in cert counts by status query: {exception}'
            self.logger.exception(err_msg)
        return cert_status_counts

    def get_issuing_ca_counts(
        self,
        reference_date: datetime | None = None,
        *,
        expiring_issuing_ca_counts: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Fetch issuing CA count from database.

        Args:
            reference_date: The reference date to calculate expiration windows from.
                If None, uses current time.
            expiring_issuing_ca_counts: Precomputed CA expiry buckets, if already loaded.

        Returns:
            It returns total, active and expired issuing CA counts.
        """
        reference_time = reference_date or timezone.now()
        issuing_ca_counts = {}
        try:
            if expiring_issuing_ca_counts is None:
                expiring_issuing_ca_counts = self.get_expiring_issuing_ca_counts(reference_time)
            conditions = certificate_health_conditions(
                as_of=reference_time,
                expiry_days=30,
                prefix='credential__certificate__',
            )
            issuing_ca_counts = CaModel.objects.aggregate(
                total=Count('id'),
                active=Count('id', filter=conditions['valid']),
                expired=Count('id', filter=conditions['expired']),
            )
            issuing_ca_counts.update(expiring_issuing_ca_counts)
        except Exception as exception:
            err_msg = f'Error occurred in issuing ca count query: {exception}'
            self.logger.exception(err_msg)

        return issuing_ca_counts

    def get_device_count_by_onboarding_protocol(self, start_date: datetime | None) -> dict[str, Any]:
        """Fetch device count by onboarding protocol from database.

        Args:
            start_date: The start date for fetching data.
            end_date: The optional inclusive end date for the created-at range.

        Returns:
            It returns device count by onboarding protocol.
        """
        device_op_counts = {str(status): 0 for _, status in OnboardingProtocol.choices}
        try:
            device_op_qr = (
                self._apply_created_at_date_range(
                    DeviceModel.objects.filter(onboarding_config__isnull=False),
                    start_date,
                )
                .values('onboarding_config__onboarding_protocol')
                .annotate(count=Count('onboarding_config__onboarding_protocol'))
            )

            protocol_mapping = {key: str(value) for key, value in OnboardingProtocol.choices}
            device_op_counts = {
                protocol_mapping[item['onboarding_config__onboarding_protocol']]: item['count'] for item in device_op_qr
            }

        except Exception as exception:
            err_msg = f'Error occurred in device count by onboarding protocol query: {exception}'
            self.logger.exception(err_msg)

        return device_op_counts

    def get_device_count_by_domain(self, start_date: datetime | None) -> list[dict[str, Any]]:
        """Fetch onboarded devices count grouped by domain from database.

        Args:
            start_date: The start date for fetching data.
            end_date: The optional inclusive end date for the created-at range.

        Returns:
            It returns onboarded devices count grouped by domain.
        """
        try:
            device_domain_qr = (
                self._apply_created_at_date_range(
                    DeviceModel.objects.filter(Q(onboarding_config__onboarding_status=OnboardingStatus.ONBOARDED)),
                    start_date,
                )
                .values(domain_name=F('domain__unique_name'))
                .annotate(onboarded_device_count=Count('id'))
            )

        except Exception as exception:
            err_msg = f'Error occurred in device count by domain query: {exception}'
            self.logger.exception(err_msg)
            return []

        return list(device_domain_qr)

    def get_cert_counts_by_issuing_ca(
        self,
        start_date: datetime | None,
        end_date: datetime | None = None,
    ) -> list[dict[str, Any]]:
        """Fetch certificate count grouped by issuing ca from database.

        Args:
            start_date: The start date for fetching data.
            end_date: The optional inclusive end date for the created-at range.

        Returns:
            It returns certificate count grouped by the issuing CA model.
        """
        cert_counts_by_issuing_ca = []
        try:
            issuing_cas = [
                (issuing_ca.unique_name, credential.certificate_id)
                for issuing_ca in CaModel.objects.filter(
                    credential__isnull=False, credential__certificate__isnull=False
                )
                .exclude(
                    ca_type=CaModel.CaTypeChoice.AUTOGEN_ROOT,
                )
                .select_related('credential')
                .order_by('unique_name')
                if (credential := issuing_ca.credential) is not None and credential.certificate_id is not None
            ]
            # Count all issuers at once instead of running one count per CA.
            ca_certificate_ids = {certificate_id for _, certificate_id in issuing_cas}
            counts = {
                row['issuer_id']: row['cert_count']
                for row in self._apply_created_at_date_range(
                    CertificateModel.objects.filter(issuer_id__in=ca_certificate_ids)
                    .exclude(pk__in=ca_certificate_ids)
                    .filter(
                        Q(basic_constraints_extension__ca=False) | Q(basic_constraints_extension__isnull=True),
                        credential_set__issued_credential__isnull=False,
                    ),
                    start_date,
                    end_date,
                )
                .values('issuer_id')
                .annotate(cert_count=Count('pk', distinct=True))
            }

            cert_counts_by_issuing_ca = [
                {
                    'ca_name': ca_name,
                    'cert_count': counts.get(certificate_id, 0),
                }
                for ca_name, certificate_id in issuing_cas
            ]
        except Exception as exception:
            err_msg = f'Error occurred in certificate count by issuing ca query: {exception}'
            self.logger.exception(err_msg)

        return cert_counts_by_issuing_ca

    def get_cert_counts_by_profile(
        self,
        start_date: datetime | None,
        end_date: datetime | None = None,
    ) -> dict[str, Any]:
        """Fetch certificate count grouped by profile from database.

        Args:
            start_date: The start date for fetching data.
            end_date: The optional inclusive end date for the created-at range.

        Returns:
            Dict of certificate count for each certificate profile, plus CA certificates.
        """
        ca_label = 'CA Certificates'
        profile_mapping: dict[int, str] = {}
        profiles = list(CertificateProfileModel.objects.order_by('pk'))
        label_counts = Counter(profile.display_name or profile.unique_name for profile in profiles)
        used_labels = {ca_label}
        for profile in profiles:
            label = profile.display_name or profile.unique_name
            if label == ca_label or label_counts[label] > 1:
                label = f'{label} ({profile.unique_name})'
            while label in used_labels:
                label = f'{label} (#{profile.pk})'
            used_labels.add(label)
            profile_mapping[profile.pk] = label
        cert_counts_by_profile = dict.fromkeys(profile_mapping.values(), 0)
        try:
            # Count device certificates by profile
            cert_profile_qr = (
                self._apply_created_at_date_range(
                    CertificateModel.objects.filter(credential__issued_credential__isnull=False),
                    start_date,
                    end_date,
                )
                .values(cert_type=F('credential__issued_credential__certificate_profile_id'))
                .annotate(count=Count('pk', distinct=True))
            )

            for item in cert_profile_qr:
                profile_id = item['cert_type']
                display_name = profile_mapping.get(profile_id, str(profile_id))
                cert_counts_by_profile[display_name] = cert_counts_by_profile.get(display_name, 0) + item['count']

            ca_cert_count = (
                self._apply_created_at_date_range(
                    CertificateModel.objects.all(),
                    start_date,
                    end_date,
                )
                .filter(basic_constraints_extension__ca=True)
                .exclude(credential__issued_credential__isnull=False)
                .distinct()
                .count()
            )
            if ca_cert_count > 0:
                cert_counts_by_profile[ca_label] = ca_cert_count
        except Exception as exception:
            err_msg = f'Error occurred in certificate count by profile query: {exception}'
            self.logger.exception(err_msg)

        return cert_counts_by_profile

    def _get_expiring_credential_counts(
        self,
        credential_type: IssuedCredentialModel.IssuedCredentialType,
        reference_date: datetime | None,
    ) -> dict[str, Any]:
        """Apply the common current-certificate rule before counting credential expiry windows."""
        now = reference_date if reference_date is not None else timezone.now()
        current = certificate_health_conditions(
            as_of=now,
            expiry_days=0,
            prefix='credential__certificate__',
        )['valid']
        try:
            return IssuedCredentialModel.objects.filter(current, issued_credential_type=credential_type).aggregate(
                expiring_in_1_day=Count(
                    'pk',
                    filter=Q(
                        credential__certificate__not_valid_after__lte=now + timedelta(days=1),
                    ),
                ),
                expiring_in_7_days=Count(
                    'pk',
                    filter=Q(
                        credential__certificate__not_valid_after__gt=now + timedelta(days=1),
                        credential__certificate__not_valid_after__lte=now + timedelta(days=7),
                    ),
                ),
                expiring_in_30_days=Count(
                    'pk',
                    filter=Q(
                        credential__certificate__not_valid_after__gt=now + timedelta(days=7),
                        credential__certificate__not_valid_after__lte=now + timedelta(days=30),
                    ),
                ),
            )
        except Exception:
            self.logger.exception('Error occurred in credential expiry count query')
            return {}

    def get_expiring_device_counts(self, reference_date: datetime | None = None) -> dict[str, Any]:
        """Count unexpired, currently usable credentials in each expiry interval."""
        return self._get_expiring_credential_counts(
            IssuedCredentialModel.IssuedCredentialType.DOMAIN_CREDENTIAL,
            reference_date,
        )

    def get_expiring_domain_credential_counts(self, reference_date: datetime | None = None) -> dict[str, Any]:
        """Return expiring domain-credential windows for charting."""
        return self.get_expiring_device_counts(reference_date)

    def get_expiring_application_certificate_counts(self, reference_date: datetime | None = None) -> dict[str, Any]:
        """Count unexpired, currently usable credentials in each expiry interval."""
        return self._get_expiring_credential_counts(
            IssuedCredentialModel.IssuedCredentialType.APPLICATION_CREDENTIAL,
            reference_date,
        )

    def get_expiring_issuing_ca_counts(self, reference_date: datetime | None = None) -> dict[str, Any]:
        """Fetch expiring issuing CA counts from database.

        Args:
            reference_date: The reference date for calculating expiration windows. If None, uses current time.

        Returns:
            It returns counts of issuing CAs with expiring certificates.
            expiring_in_1_day: 0-24 hours
            expiring_tomorrow: 24-48 hours
            expiring_in_7_days: 2-7 days
            expiring_in_30_days: 8-30 days
            expiring_in_365_days: 31-365 days
        """
        now = reference_date or timezone.now()
        current = certificate_health_conditions(as_of=now, expiry_days=0, prefix='credential__certificate__')['valid']
        next_24_hours = now + timedelta(hours=24)
        next_48_hours = now + timedelta(hours=48)
        next_7_days = now + timedelta(days=7)
        next_30_days = now + timedelta(days=30)
        next_365_days = now + timedelta(days=365)
        expiring_issuing_ca_counts = {}
        try:
            expiring_issuing_ca_counts = {
                'expiring_in_1_day': CaModel.objects.filter(
                    current,
                    credential__certificate__not_valid_after__gt=now,
                    credential__certificate__not_valid_after__lte=next_24_hours,
                )
                .distinct()
                .count(),
                'expiring_tomorrow': CaModel.objects.filter(
                    current,
                    credential__certificate__not_valid_after__gt=next_24_hours,
                    credential__certificate__not_valid_after__lte=next_48_hours,
                )
                .distinct()
                .count(),
                'expiring_in_7_days': CaModel.objects.filter(
                    current,
                    credential__certificate__not_valid_after__gt=next_24_hours,
                    credential__certificate__not_valid_after__lte=next_7_days,
                )
                .distinct()
                .count(),
                'expiring_in_30_days': CaModel.objects.filter(
                    current,
                    credential__certificate__not_valid_after__gt=next_7_days,
                    credential__certificate__not_valid_after__lte=next_30_days,
                )
                .distinct()
                .count(),
                'expiring_in_365_days': CaModel.objects.filter(
                    current,
                    credential__certificate__not_valid_after__gt=next_30_days,
                    credential__certificate__not_valid_after__lte=next_365_days,
                )
                .distinct()
                .count(),
            }
        except Exception as exception:
            err_msg = f'Error occurred in expiring issuing CA count query: {exception}'
            self.logger.exception(err_msg)

        return expiring_issuing_ca_counts

    def get_expired_or_revoked_device_counts(
        self,
        queryset: Any = None,
        reference_date: datetime | None = None,
    ) -> dict[str, Any]:
        """Fetch expired-or-revoked device counts from database.

        Expired devices either lost their last usable domain credential or, for
        non-onboarding devices, only have expired or revoked application certificates left.

        Returns:
            It returns counts of expired devices.
        """
        expired_device_counts = {}
        try:
            device_queryset = queryset if queryset is not None else DeviceModel.objects.all()
            expired_device_counts = {
                'expired': filter_expired_or_revoked_devices(device_queryset, reference_date).count()
            }
        except Exception as exception:
            err_msg = f'Error occurred in expired device count query: {exception}'
            self.logger.exception(err_msg)

        return expired_device_counts
