# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""PKI filters."""

from datetime import datetime, time, timedelta

import django_filters
from django import forms
from django.db.models import Q, QuerySet
from django.utils import timezone
from django.utils.translation import gettext_lazy as _

from pki.models import CaModel, CertificateModel, CrlModel
from pki.models.domain import DomainModel
from pki.models.truststore import TruststoreModel
from pki.services.certificate_health import certificate_health_conditions


class CertificateFilter(django_filters.FilterSet):
    """FilterSet for the certificates list page."""

    common_name = django_filters.CharFilter(
        label='Certificate',
        lookup_expr='icontains',
        widget=forms.TextInput(attrs={'class': 'form-control form-control-sm', 'placeholder': _('Search…')}),
    )
    status = django_filters.ChoiceFilter(
        label=_('Status'),
        choices=(
            ('ok', _('OK')),
            ('expired', _('Expired')),
            ('revoked', _('Revoked')),
            ('not_yet_valid', _('Not Yet Valid')),
        ),
        method='filter_status',
        widget=forms.Select(attrs={'class': 'form-select form-select-sm'}),
    )
    expiry_window = django_filters.ChoiceFilter(
        label=_('Expires In'),
        choices=(
            ('today', _('Today')),
            ('tomorrow', _('Tomorrow')),
            ('7_days', _('Within 7 Days')),
            ('30_days', _('Within 30 Days')),
            ('90_days', _('Within 90 Days')),
            ('after_30_days', _('After 30 Days')),
        ),
        method='filter_expiry_window',
        widget=forms.Select(attrs={'class': 'form-select form-select-sm'}),
    )
    is_self_signed = django_filters.ChoiceFilter(
        label=_('Self-Signed'),
        choices=(
            ('true', _('Yes')),
            ('false', _('No')),
        ),
        method='filter_is_self_signed',
        widget=forms.Select(attrs={'class': 'form-select form-select-sm'}),
    )
    created_at_from = django_filters.DateFilter(
        field_name='created_at',
        label=_('Created from'),
        lookup_expr='date__gte',
        widget=forms.DateInput(
            attrs={
                'class': 'form-control form-control-sm',
                'type': 'date',
            }
        ),
    )
    created_at_to = django_filters.DateFilter(
        field_name='created_at',
        label=_('Created to'),
        lookup_expr='date__lte',
        widget=forms.DateInput(
            attrs={
                'class': 'form-control form-control-sm',
                'type': 'date',
            }
        ),
    )

    def filter_status(
        self,
        queryset: QuerySet[CertificateModel],
        name: str,
        value: str,
    ) -> QuerySet[CertificateModel]:
        """Filter certificates by their current status."""
        del name

        now = timezone.now()
        conditions = certificate_health_conditions(as_of=now, expiry_days=0)
        condition = {
            'ok': conditions['valid'],
            'expired': conditions['expired'],
            'revoked': conditions['revoked'],
            'not_yet_valid': conditions['not_yet_valid'],
        }.get(value)
        if condition is not None:
            return queryset.filter(condition)
        return queryset

    def filter_expiry_window(
        self,
        queryset: QuerySet[CertificateModel],
        name: str,
        value: str,
    ) -> QuerySet[CertificateModel]:
        """Filter certificates by expiry horizon."""
        del name

        now = timezone.now()
        today = timezone.localdate(now)
        zone = timezone.get_current_timezone()
        tomorrow = datetime.combine(today + timedelta(days=1), time.min, tzinfo=zone)
        day_after_tomorrow = datetime.combine(today + timedelta(days=2), time.min, tzinfo=zone)
        next_30_days = now + timedelta(days=30)

        base_queryset = queryset.filter(certificate_health_conditions(as_of=now, expiry_days=0)['valid'])

        if value == 'today':
            return base_queryset.filter(not_valid_after__lt=tomorrow)
        if value == 'tomorrow':
            return base_queryset.filter(
                not_valid_after__gte=tomorrow,
                not_valid_after__lt=day_after_tomorrow,
            )
        horizon_days = {'7_days': 7, '30_days': 30, '90_days': 90}.get(value)
        if horizon_days is not None:
            return base_queryset.filter(not_valid_after__lte=now + timedelta(days=horizon_days))
        if value == 'after_30_days':
            return base_queryset.filter(not_valid_after__gt=next_30_days)
        return queryset

    def filter_is_self_signed(
        self,
        queryset: QuerySet[CertificateModel],
        name: str,
        value: str,
    ) -> QuerySet[CertificateModel]:
        """Filter certificates by self-signed flag."""
        del name

        if value == 'true':
            return queryset.filter(is_self_signed=True)
        if value == 'false':
            return queryset.filter(is_self_signed=False)
        return queryset

    class Meta:
        """Meta class configuration."""

        model = CertificateModel
        fields = (
            'common_name',
            'status',
            'expiry_window',
            'is_self_signed',
            'created_at_from',
            'created_at_to',
        )


class CertificateApiFilter(django_filters.FilterSet):
    """Query filters for the certificate REST list, including the issuing device."""

    device = django_filters.NumberFilter(method='filter_device', label=_('Device'))

    def filter_device(
        self,
        queryset: QuerySet[CertificateModel],
        name: str,
        value: int,
    ) -> QuerySet[CertificateModel]:
        """Limit certificates to the credentials issued to one device."""
        del name
        return queryset.filter(
            Q(credential__issued_credential__device_id=value)
            | Q(credential__remote_issued_credential__device_id=value)
        ).distinct()

    class Meta:
        """Meta class configuration."""

        model = CertificateModel
        fields = ('serial_number', 'not_valid_before', 'device')


class TruststoreFilter(django_filters.FilterSet):
    """FilterSet for the truststores list page.

    Exposes two fields:
      * unique_name: case-insensitive substring match
      * intended_usage: exact match via dropdown
    """

    unique_name = django_filters.CharFilter(
        label='Truststore',
        lookup_expr='icontains',
        widget=forms.TextInput(attrs={'class': 'form-control form-control-sm', 'placeholder': _('Search…')}),
    )
    intended_usage = django_filters.ChoiceFilter(
        choices=TruststoreModel.IntendedUsage.choices,
        label='Intended Usage',
        widget=forms.Select(attrs={'class': 'form-select form-select-sm'}),
    )

    class Meta:
        """Meta class configuration."""

        model = TruststoreModel
        fields = ('unique_name', 'intended_usage')


class DomainFilter(django_filters.FilterSet):
    """FilterSet for the domains list page."""

    unique_name = django_filters.CharFilter(
        label=_('Domain Name'),
        lookup_expr='icontains',
        widget=forms.TextInput(
            attrs={
                'class': 'form-control form-control-sm',
                'placeholder': _('Search…'),
            }
        ),
    )
    issuing_ca = django_filters.ModelChoiceFilter(
        queryset=CaModel.objects.filter(ca_role=CaModel.CaRole.ISSUING),
        label=_('Issuing CA'),
        widget=forms.Select(attrs={'class': 'form-select form-select-sm'}),
    )
    created_at_from = django_filters.DateFilter(
        field_name='created_at',
        label=_('Created from'),
        lookup_expr='date__gte',
        widget=forms.DateInput(
            attrs={
                'class': 'form-control form-control-sm',
                'type': 'date',
            }
        ),
    )
    created_at_to = django_filters.DateFilter(
        field_name='created_at',
        label=_('Created to'),
        lookup_expr='date__lte',
        widget=forms.DateInput(
            attrs={
                'class': 'form-control form-control-sm',
                'type': 'date',
            }
        ),
    )

    class Meta:
        """Meta class configuration."""

        model = DomainModel
        fields = ('unique_name', 'issuing_ca')


class CaFilter(django_filters.FilterSet):
    """FilterSet for the CA list page."""

    unique_name = django_filters.CharFilter(
        label=_('CA Name'),
        lookup_expr='icontains',
        widget=forms.TextInput(
            attrs={
                'class': 'form-control form-control-sm',
                'placeholder': _('Search…'),
            }
        ),
    )
    ca_type_group = django_filters.ChoiceFilter(
        label=_('Type'),
        choices=(
            ('ca', _('CA')),
            ('ra', _('RA')),
            ('keyless', _('Keyless CA')),
        ),
        method='filter_ca_type_group',
        widget=forms.Select(attrs={'class': 'form-select form-select-sm'}),
    )
    is_active = django_filters.ChoiceFilter(
        label=_('Status'),
        choices=(
            ('true', _('Active')),
            ('false', _('Inactive')),
        ),
        method='filter_is_active',
        widget=forms.Select(attrs={'class': 'form-select form-select-sm'}),
    )

    def filter_ca_type_group(
        self,
        queryset: QuerySet[CaModel],
        name: str,
        value: str,
    ) -> QuerySet[CaModel]:
        """Filter CAs by display type group (CA / RA / Keyless)."""
        del name
        if value == 'ca':
            return queryset.exclude(
                ca_type__in=[
                    CaModel.CaTypeChoice.KEYLESS,
                    CaModel.CaTypeChoice.REMOTE_EST_RA,
                    CaModel.CaTypeChoice.REMOTE_CMP_RA,
                ]
            )
        if value == 'ra':
            return queryset.filter(
                ca_type__in=[
                    CaModel.CaTypeChoice.REMOTE_EST_RA,
                    CaModel.CaTypeChoice.REMOTE_CMP_RA,
                ]
            )
        if value == 'keyless':
            return queryset.filter(ca_type=CaModel.CaTypeChoice.KEYLESS)
        return queryset

    def filter_is_active(
        self,
        queryset: QuerySet[CaModel],
        name: str,
        value: str,
    ) -> QuerySet[CaModel]:
        """Filter CAs by active/inactive status."""
        del name
        if value == 'true':
            return queryset.filter(is_active=True)
        if value == 'false':
            return queryset.filter(is_active=False)
        return queryset

    class Meta:
        """Meta class configuration."""

        model = CaModel
        fields = ('unique_name',)


class CrlFilter(django_filters.FilterSet):
    """FilterSet for the CRL list page."""

    ca = django_filters.ModelChoiceFilter(
        queryset=CaModel.objects.all(),
        label=_('CA'),
        widget=forms.Select(attrs={'class': 'form-select form-select-sm'}),
    )
    is_active = django_filters.ChoiceFilter(
        label=_('Status'),
        choices=(
            ('true', _('Active')),
            ('false', _('Inactive')),
        ),
        method='filter_is_active',
        widget=forms.Select(attrs={'class': 'form-select form-select-sm'}),
    )
    this_update_from = django_filters.DateFilter(
        field_name='this_update',
        label=_('Updated from'),
        lookup_expr='date__gte',
        widget=forms.DateInput(
            attrs={
                'class': 'form-control form-control-sm',
                'type': 'date',
            }
        ),
    )
    this_update_to = django_filters.DateFilter(
        field_name='this_update',
        label=_('Updated to'),
        lookup_expr='date__lte',
        widget=forms.DateInput(
            attrs={
                'class': 'form-control form-control-sm',
                'type': 'date',
            }
        ),
    )

    def filter_is_active(
        self,
        queryset: QuerySet[CrlModel],
        name: str,
        value: str,
    ) -> QuerySet[CrlModel]:
        """Filter CRLs by active/inactive status."""
        del name
        if value == 'true':
            return queryset.filter(is_active=True)
        if value == 'false':
            return queryset.filter(is_active=False)
        return queryset

    class Meta:
        """Meta class configuration."""

        model = CrlModel
        fields = ('ca',)
