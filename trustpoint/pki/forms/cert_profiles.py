# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Django forms for certificate profile configuration."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any, ClassVar, cast

from django import forms
from django.core.exceptions import ValidationError
from django.utils.html import format_html
from django.utils.translation import gettext as _t
from django.utils.translation import gettext_lazy as _
from pydantic import ValidationError as PydanticValidationError

from management.models import SecurityConfig
from pki.models.cert_profile import CertificateProfileModel
from pki.util.cert_profile import (
    CERT_PROFILE_KEYWORDS,
    JSONProfileVerifier,
    validate_ca_credential_type,
    validity_days,
)
from pki.util.cert_profile import CertProfileModel as CertProfilePydanticModel
from pki.util.cert_req_converter import JSONCertRequestConverter
from pki.util.crl_urls import validate_crl_url
from pki.util.san import SAN_FIELDS, SanValidationError, normalize_san_values, split_san_values
from request.request_context import ManualCredentialRequestContext
from request.template_vars import (
    build_variable_map_from_models,
    resolve_crl_urls,
    resolve_string,
    resolve_template_variables,
)
from trustpoint.logger import LoggerMixin

if TYPE_CHECKING:
    from cryptography.x509.base import CertificateBuilder

    from devices.models import DeviceModel
    from pki.models.domain import DomainModel
    from request.request_context import BaseRequestContext


def _format_field_label(label: str, *, required: bool) -> str:
    """Escape a dynamic profile label and optionally append the required badge."""
    label = _t(label)
    if required:
        return format_html('{} <span class="badge bg-danger text-white">{}</span>', label, _t('Required'))
    return label


def _validity_days_from_components(
    days: float | None = None,
    hours: float | None = None,
    minutes: float | None = None,
    seconds: float | None = None,
    duration_seconds: float | None = None,
) -> float:
    """Return the total validity expressed in days from individual time components."""
    total: float = 0.0
    if days:
        total += float(days)
    if hours:
        total += float(hours) / 24
    if minutes:
        total += float(minutes) / 1440
    if seconds:
        total += float(seconds) / 86400
    if duration_seconds:
        total += duration_seconds / 86400
    return total


def check_validity_days_against_security_config(total_days: float, *, credential_type: str = 'application') -> None:
    """Raise :class:`~django.core.exceptions.ValidationError` if *total_days* exceeds the policy limit.

    The policy limit applies to application and domain certificates only. CA and
    traceability certificates are exempt.
    """
    if credential_type not in (
        CertificateProfileModel.ProfileCredentialType.APPLICATION,
        CertificateProfileModel.ProfileCredentialType.DOMAIN,
    ):
        return
    try:
        cfg = SecurityConfig.get_single()
    except SecurityConfig.DoesNotExist:
        return
    except SecurityConfig.MultipleObjectsReturned as exc:
        msg = _('Exactly one security policy is required to check certificate validity.')
        raise ValidationError(msg) from exc

    max_days: int | None = cfg.max_cert_validity_days
    if max_days is None:
        return

    if total_days > float(max_days):
        raise ValidationError(
            _(
                'The requested certificate validity of %(req_days).1f days exceeds the maximum of '
                '%(max_days)d days permitted by the active security policy.'
            )
            % {
                'req_days': total_days,
                'max_days': max_days,
            }
        )


def parse_cert_profile_json(profile_json: Any) -> dict[str, Any]:
    """Parse certificate profile JSON input into a dictionary."""
    if isinstance(profile_json, dict):
        return dict(profile_json)
    try:
        parsed = json.loads(str(profile_json))
    except json.JSONDecodeError as e:
        error_message = f'Invalid JSON format: {e!s}'
        raise forms.ValidationError(error_message) from e
    if not isinstance(parsed, dict):
        error_message = 'This JSON is not a valid certificate profile: expected a JSON object.'
        raise forms.ValidationError(error_message)
    return parsed


def validate_cert_profile_dict(json_dict: dict[str, Any]) -> CertProfilePydanticModel:
    """Validate a parsed profile object against the profile model and security policy."""
    try:
        validated = CertProfilePydanticModel.model_validate(json_dict)
        validate_ca_credential_type(validated)
    except PydanticValidationError as e:
        error_message = f'This JSON is not a valid certificate profile: {e!s}'
        raise forms.ValidationError(error_message) from e
    except ValueError as e:
        raise forms.ValidationError(str(e)) from e
    max_name_length = CertificateProfileModel.MAX_DISPLAY_NAME_LENGTH
    if validated.display_name is not None and len(validated.display_name) > max_name_length:
        raise ValidationError(_('The profile display name is too long.'))
    check_validity_days_against_security_config(
        validity_days(validated.validity.model_dump()) or 0.0,
        credential_type=validated.credential_type,
    )
    return validated


class CertProfileConfigForm(LoggerMixin, forms.ModelForm[CertificateProfileModel]):
    """Form for creating or updating Certificate Profiles.

    This form is based on the CertificateProfileModel and allows users to
    create or update certificate profiles by specifying a unique name and
    profile JSON configuration.

    Attributes:
        unique_name (CharField): A unique name for the certificate profile.
        profile_json (JSONField): The JSON configuration for the certificate profile.
    """

    class Meta:
        """Meta information for the CertProfileConfigForm."""

        model = CertificateProfileModel
        fields: ClassVar[list[str]] = ['unique_name', 'display_name', 'credential_type', 'profile_json', 'is_default']

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        """Allow older callers that submit only profile JSON to omit metadata fields."""
        super().__init__(*args, **kwargs)
        self.fields['credential_type'].required = False

    def clean_unique_name(self) -> str:
        """Validates the unique name to ensure it is not already in use.

        Raises:
            ValidationError: If the unique name is already associated with an existing certificate profile.
        """
        unique_name = self.cleaned_data['unique_name']
        qs = CertificateProfileModel.objects.filter(unique_name=unique_name)
        if self.instance.pk:
            qs = qs.exclude(pk=self.instance.pk)
        if qs.exists():
            error_message = 'Unique name is already taken. Choose another one.'
            raise ValidationError(error_message)
        return cast('str', unique_name)

    def clean_profile_json(self) -> str:
        """Validates the profile JSON to ensure it is a valid certificate profile.

        Raises:
            ValidationError: If the profile JSON is not a valid certificate profile,
                or if the configured validity exceeds the security policy limit.
        """
        json_dict = parse_cert_profile_json(self.cleaned_data['profile_json'])
        if 'display_name' in self.data:
            json_dict['display_name'] = self.cleaned_data.get('display_name') or ''
        if 'credential_type' in self.data:
            credential_type = self.cleaned_data.get('credential_type')
            if credential_type:
                json_dict['credential_type'] = credential_type
        validated = validate_cert_profile_dict(json_dict)
        self.instance.validate_credential_type_change(validated.credential_type)
        self.instance.display_name = validated.display_name or ''
        self.instance.credential_type = validated.credential_type
        self.cleaned_data['display_name'] = self.instance.display_name
        self.cleaned_data['credential_type'] = self.instance.credential_type
        return json.dumps(json_dict)

    @staticmethod
    def _validity_total_days(validated: CertProfilePydanticModel) -> float:
        """Return the total validity of *validated*, including absolute dates."""
        return validity_days(validated.validity.model_dump()) or 0.0

    @staticmethod
    def _check_validity_against_security_config(validated: CertProfilePydanticModel) -> None:
        """Raise ValidationError if the profile's validity exceeds the security policy limit."""
        total_days = CertProfileConfigForm._validity_total_days(validated)
        check_validity_days_against_security_config(total_days, credential_type=validated.credential_type)


class ProfileBasedFormFieldBuilder(LoggerMixin):
    """Django form field builder that leverages JSONProfileVerifier.

    This builder uses JSONProfileVerifier.get_sample_request() to understand the
    profile structure, eliminating the need for manual profile parsing logic.

    Attributes:
        profile: The certificate profile definition
        verifier: JSONProfileVerifier instance for profile interpretation
        fields: Dictionary of generated Django form fields
    """

    SUBJECT_LABELS: ClassVar[dict[str, str]] = {
        'cn': 'Common Name (CN)',
        'common_name': 'Common Name (CN)',
        'o': 'Organization (O)',
        'organization_name': 'Organization (O)',
        'ou': 'Organizational Unit (OU)',
        'organizational_unit_name': 'Organizational Unit (OU)',
        'c': 'Country (C)',
        'country_name': 'Country (C)',
        'st': 'State or Province (ST)',
        'state_or_province_name': 'State or Province (ST)',
        'l': 'Locality (L)',
        'locality_name': 'Locality (L)',
        'emailAddress': 'Email Address',
        'email_address': 'Email Address',
        'serial_number': 'Serial Number',
    }

    SAN_LABELS: ClassVar[dict[str, str]] = {
        'dns_names': 'DNS Names (comma separated)',
        'ip_addresses': 'IP Addresses (comma separated)',
        'rfc822_names': 'Email Addresses (comma separated)',
        'uris': 'URIs (comma separated)',
    }

    VALIDITY_LABELS: ClassVar[dict[str, str]] = {
        'not_before': 'Not Before',
        'not_after': 'Not After',
        'days': 'Days',
        'hours': 'Hours',
        'minutes': 'Minutes',
        'seconds': 'Seconds',
    }

    def __init__(self, profile: dict[str, Any]) -> None:
        """Initialize the builder with a profile.

        Args:
            profile: Certificate profile definition
        """
        self.profile = profile
        self.verifier = JSONProfileVerifier(profile)
        self.fields: dict[str, forms.Field] = {}

    def build_all_fields(self) -> dict[str, forms.Field]:
        """Build all fields from the profile by analyzing a sample request.

        This leverages JSONProfileVerifier.get_sample_request() to understand
        the profile structure, eliminating manual parsing.
        """
        sample_request = self.profile  # Use the normalized profile for field generation

        self._build_fields_from_sample(sample_request)

        return self.fields

    def _build_fields_from_sample(self, sample_request: dict[str, Any]) -> None:
        """Build form fields based on the sample request structure."""
        subject = sample_request.get('subject', {})
        profile_subject = self.profile.get('subject', {})

        if profile_subject.get('allow') == '*':
            self._build_all_subject_fields(profile_subject)
        elif subject:
            self._build_subject_fields_from_sample(subject)

        extensions = sample_request.get('extensions', {})
        if extensions:
            san = extensions.get('subject_alternative_name', {})
            profile_extensions = self.profile.get('extensions', {})
            profile_san = profile_extensions.get('subject_alternative_name', profile_extensions.get('san', {}))

            if isinstance(profile_san, dict) and profile_san.get('allow') == '*':
                self._build_all_san_fields(profile_san)
            elif san:
                self._build_san_fields_from_sample(san)

            crl = extensions.get('crl_distribution_points')
            if isinstance(crl, dict) and 'uris' in crl:
                spec = crl['uris']
                inherited_mutable = extensions.get('mutable', self.profile.get('mutable', False))
                if isinstance(spec, dict):
                    value = spec.get('value', spec.get('default', []))
                    mutable = spec.get('mutable', crl.get('mutable', inherited_mutable))
                    required = spec.get('required', False)
                else:
                    value = spec or []
                    mutable = crl.get('mutable', inherited_mutable)
                    required = False
                self.fields['crl_distribution_point_uris'] = forms.CharField(
                    label=_('CRL Distribution Point URLs (comma separated)'),
                    initial=', '.join(value or []),
                    required=required,
                    disabled=not mutable,
                    widget=forms.TextInput(attrs={'class': 'form-control'}),
                )

        validity = sample_request.get('validity', {})
        if validity:
            self._build_validity_fields_from_sample(validity)

    def _build_all_subject_fields(self, profile_subject: dict[str, Any]) -> None:
        """Build all possible subject fields when allow='*'."""
        for field_name in self.SUBJECT_LABELS:
            if field_name in ('cn', 'o', 'ou', 'c', 'st', 'l', 'emailAddress'):
                continue

            field_spec = profile_subject.get(field_name, {})
            if isinstance(field_spec, dict):
                is_required = field_spec.get('required', False)
                is_mutable = field_spec.get('mutable', True)
                field_value = field_spec.get('value', field_spec.get('default', ''))
            else:
                is_required = False
                is_mutable = True
                field_value = ''

            display_label = _format_field_label(
                self.SUBJECT_LABELS.get(field_name, field_name.replace('_', ' ').title()),
                required=is_required,
            )

            initial_value = field_value or ''

            if field_name in ('c', 'country_name'):
                self.fields[field_name] = forms.CharField(
                    required=is_required,
                    label=display_label,
                    initial=initial_value,
                    disabled=not is_mutable,
                    widget=forms.TextInput(attrs={'class': 'form-control'}),
                    min_length=2,
                    max_length=2,
                )
            else:
                self.fields[field_name] = forms.CharField(
                    required=is_required,
                    label=display_label,
                    initial=initial_value,
                    disabled=not is_mutable,
                    widget=forms.TextInput(attrs={'class': 'form-control'}),
                )

    def _build_all_san_fields(self, profile_san: dict[str, Any]) -> None:
        """Build all possible SAN fields when allow='*'."""
        for field_name in self.SAN_LABELS:
            field_spec = profile_san.get(field_name, {})
            if isinstance(field_spec, dict):
                is_required = field_spec.get('required', False)
                is_mutable = field_spec.get('mutable', True)
                field_value = field_spec.get('value', field_spec.get('default', ''))
                if isinstance(field_value, list):
                    field_value = ', '.join(str(v) for v in field_value)
            else:
                is_required = False
                is_mutable = True
                field_value = ''

            display_label = _format_field_label(
                self.SAN_LABELS.get(field_name, field_name.replace('_', ' ').title()),
                required=is_required,
            )

            initial_value = field_value or ''

            self.fields[field_name] = forms.CharField(
                required=is_required,
                label=display_label,
                initial=initial_value,
                disabled=not is_mutable,
                widget=forms.TextInput(attrs={'class': 'form-control'}),
            )

    def _build_subject_fields_from_sample(self, subject: dict[str, Any]) -> None:
        """Build subject fields based on sample values."""
        profile_subject = self.profile.get('subject', {})

        for field_name, sample_value in subject.items():
            if field_name in CERT_PROFILE_KEYWORDS:
                continue

            field_spec = profile_subject.get(field_name, {})
            if isinstance(field_spec, dict):
                is_required = field_spec.get('required', False)
                is_mutable = field_spec.get('mutable', True)
                field_value = field_spec.get('value', field_spec.get('default', ''))
            else:
                is_required = field_name in profile_subject.get('required', [])
                is_mutable = field_name in profile_subject.get('mutable', []) or field_name not in profile_subject.get(
                    'value', {}
                )
                is_changeme = isinstance(sample_value, str) and sample_value.startswith('CHANGEME_')
                field_value = '' if is_changeme else sample_value

            display_label = _format_field_label(
                self.SUBJECT_LABELS.get(field_name, field_name.replace('_', ' ').title()),
                required=is_required,
            )

            initial_value = field_value or ''

            if field_name in ('c', 'country_name'):
                self.fields[field_name] = forms.CharField(
                    required=is_required,
                    label=display_label,
                    initial=initial_value,
                    disabled=not is_mutable,
                    widget=forms.TextInput(attrs={'class': 'form-control'}),
                    min_length=2,
                    max_length=2,
                )
            else:
                self.fields[field_name] = forms.CharField(
                    required=is_required,
                    label=display_label,
                    initial=initial_value,
                    disabled=not is_mutable,
                    widget=forms.TextInput(attrs={'class': 'form-control'}),
                )

    def _build_san_fields_from_sample(self, san: dict[str, Any]) -> None:
        """Build SAN fields based on sample values."""
        profile_extensions = self.profile.get('extensions', {})
        profile_san = profile_extensions.get('subject_alternative_name', profile_extensions.get('san', {}))

        for field_name, sample_value in san.items():
            if field_name in CERT_PROFILE_KEYWORDS or field_name == 'critical':
                continue

            field_spec = profile_san.get(field_name, {}) if isinstance(profile_san, dict) else {}
            if isinstance(field_spec, dict):
                is_required = field_spec.get('required', False)
                is_mutable = field_spec.get('mutable', True)
                field_value = field_spec.get('value', field_spec.get('default', ''))
                if isinstance(field_value, list):
                    field_value = ', '.join(str(v) for v in field_value)
            else:
                is_required = field_name in profile_san.get('required', []) if isinstance(profile_san, dict) else False
                is_mutable = (
                    (field_name in profile_san.get('mutable', []) or field_name not in profile_san.get('value', {}))
                    if isinstance(profile_san, dict)
                    else True
                )
                is_changeme = isinstance(sample_value, str) and sample_value.startswith('CHANGEME_')
                if is_changeme:
                    field_value = ''
                elif isinstance(sample_value, list):
                    field_value = ', '.join(str(v) for v in sample_value)
                else:
                    field_value = sample_value or ''

            display_label = _format_field_label(
                self.SAN_LABELS.get(field_name, field_name.replace('_', ' ').title()),
                required=is_required,
            )

            initial_value = field_value or ''

            self.fields[field_name] = forms.CharField(
                required=is_required,
                label=display_label,
                initial=initial_value,
                disabled=not is_mutable,
                widget=forms.TextInput(attrs={'class': 'form-control'}),
            )

    def _build_validity_fields_from_sample(self, validity: dict[str, Any]) -> None:
        """Build validity fields based on sample values."""
        profile_validity = self.profile.get('validity', {})
        profile_mutable = profile_validity.get('mutable', self.profile.get('mutable', False))

        for ts_field in ('not_before', 'not_after'):
            ts_value = validity.get(ts_field)
            if ts_value is not None:
                display_label = self.VALIDITY_LABELS.get(ts_field, ts_field.replace('_', ' ').title())
                formatted = str(ts_value)
                self.fields[ts_field] = forms.CharField(
                    required=False,
                    label=_format_field_label(display_label, required=False),
                    initial=formatted,
                    disabled=True,
                    widget=forms.TextInput(attrs={'class': 'form-control'}),
                )

        for field_name, sample_value in validity.items():
            if field_name in CERT_PROFILE_KEYWORDS or field_name in ('not_before', 'not_after', 'duration'):
                continue

            field_spec = profile_validity.get(field_name, {})
            is_mutable = profile_mutable
            if isinstance(field_spec, dict):
                is_required = field_spec.get('required', False)
                is_mutable = field_spec.get('mutable', is_mutable)
                field_value = field_spec.get('value', field_spec.get('default', 0))
            else:
                required_setting = profile_validity.get('required', [])
                mutable_setting = profile_mutable
                is_required = required_setting if isinstance(required_setting, bool) else field_name in required_setting
                field_is_mutable = (
                    mutable_setting if isinstance(mutable_setting, bool) else field_name in mutable_setting
                )
                is_mutable = field_is_mutable
                is_changeme = isinstance(sample_value, str) and sample_value.startswith('CHANGEME_')
                field_value = 0 if is_changeme else (sample_value if sample_value is not None else 0)

            display_label = _format_field_label(
                self.VALIDITY_LABELS.get(field_name, field_name.replace('_', ' ').title()),
                required=is_required,
            )

            initial_value = field_value if field_value is not None else 0

            self.fields[field_name] = forms.IntegerField(
                required=is_required,
                min_value=0,
                label=display_label,
                initial=initial_value,
                disabled=not is_mutable,
                widget=forms.NumberInput(attrs={'class': 'form-control'}),
            )


class CertificateIssuanceForm(LoggerMixin, forms.Form):
    """Form for certificate issuance based on a certificate profile.

    This form dynamically generates fields based on a certificate profile and
    leverages existing infrastructure for profile interpretation and certificate building:

    - Uses JSONProfileVerifier.get_sample_request() to understand what fields to show
    - Validates user input with JSONProfileVerifier.apply_profile_to_request()
    - Delegates certificate building to JSONCertRequestConverter.from_json()

    This eliminates code duplication and ensures consistent profile interpretation
    across the application (55% code reduction from original implementation).

    Attributes:
        profile: The certificate profile definition
        verifier: JSONProfileVerifier instance for validation
        fields: Dynamically generated Django form fields
    """

    def __init__(
        self,
        profile: dict[str, Any],
        *args: Any,
        device: DeviceModel | None = None,
        domain: DomainModel | None = None,
        **kwargs: Any,
    ) -> None:
        """Initialize the form with a profile.

        Args:
            profile: Certificate profile definition (JSON format)
            *args: Additional positional arguments passed to parent form
            device: Optional device model for resolving template variables
                in field initial values (e.g. ``{{ device.rfc_4122_uuid }}``).
            domain: Optional domain model for resolving template variables.
            **kwargs: Additional keyword arguments passed to parent form
        """
        super().__init__(*args, **kwargs)
        self.profile = profile
        self.verifier = JSONProfileVerifier(profile)
        self.profile = self.verifier.get_profile()  # Normalize profile to ensure consistent field generation
        field_builder = ProfileBasedFormFieldBuilder(self.profile)
        self.fields = field_builder.build_all_fields()

        template_vars = build_variable_map_from_models(device=device, domain=domain)
        if template_vars:
            for field in self.fields.values():
                if isinstance(field.initial, str):
                    field.initial = resolve_string(field.initial, template_vars)

        crl_field = self.fields.get('crl_distribution_point_uris')
        if crl_field is not None and isinstance(crl_field.initial, str) and crl_field.initial:
            initial_crl = {'uris': [url.strip() for url in crl_field.initial.split(',') if url.strip()]}
            initial_request = {'extensions': {'crl_distribution_points': initial_crl}}
            try:
                resolve_crl_urls(initial_request, ManualCredentialRequestContext(device=device, domain=domain))
            except ValueError as exc:
                # Keep the field usable so a missing TLS IP SAN can be replaced with a fixed URL.
                crl_field.help_text = f'{crl_field.help_text} {exc}'
            else:
                crl_field.initial = ', '.join(initial_crl['uris'])

    def get_certificate_builder(
        self,
        request_context: BaseRequestContext | None = None,
    ) -> CertificateBuilder:
        """Build a CertificateBuilder from the form data.

        This method converts the form data to JSON format and delegates
        to JSONCertRequestConverter.from_json() to create the CertificateBuilder.

        Returns:
            CertificateBuilder ready for signing
        """
        cert_request = self._form_data_to_json_request()

        if isinstance(request_context, ManualCredentialRequestContext):
            request_context.requested_validity = cert_request.get('validity')

        validated_request = self.verifier.apply_profile_to_request(cert_request)

        if request_context is not None:
            validated_request = resolve_template_variables(validated_request, request_context)

        return JSONCertRequestConverter.from_json(validated_request)

    def _form_data_to_json_request(self) -> dict[str, Any]:
        """Convert cleaned form data to JSON certificate request format.

        Returns:
            dict: JSON certificate request compatible with JSONCertRequestConverter
        """
        cleaned_data = self.cleaned_data
        request: dict[str, Any] = {'type': 'cert_request'}

        subject = self._build_subject_from_form_data(cleaned_data)
        if subject:
            request['subject'] = subject

        extensions = self._build_extensions_from_form_data(cleaned_data)
        if extensions:
            request['extensions'] = extensions

        validity = self._build_validity_from_form_data(cleaned_data)
        if validity:
            request['validity'] = validity

        return request

    def _build_subject_from_form_data(self, cleaned_data: dict[str, Any]) -> dict[str, str]:
        """Build subject DN from form data.

        This method handles both abbreviated and full field names.
        """
        return {
            field_name: value
            for field_name, value in cleaned_data.items()
            if field_name in ProfileBasedFormFieldBuilder.SUBJECT_LABELS and value
        }

    def _build_extensions_from_form_data(self, cleaned_data: dict[str, Any]) -> dict[str, Any]:
        """Build certificate extensions from form data."""
        extensions = {}

        san = self._build_san_from_form_data(cleaned_data)
        if san:
            extensions['subject_alternative_name'] = san

        crl_urls = cleaned_data.get('crl_distribution_point_uris')
        if crl_urls and not self.fields['crl_distribution_point_uris'].disabled:
            extensions['crl_distribution_points'] = {
                'uris': [url.strip() for url in crl_urls.split(',') if url.strip()]
            }

        return extensions

    def _build_san_from_form_data(self, cleaned_data: dict[str, Any]) -> dict[str, list[str]]:
        """Build SAN extension from form data."""
        san = {}
        for field_name in ProfileBasedFormFieldBuilder.SAN_LABELS:
            value = cleaned_data.get(field_name)
            if value:
                values = split_san_values(value)
                if values:
                    san[field_name] = values
        return san

    def _build_validity_from_form_data(self, cleaned_data: dict[str, Any]) -> dict[str, int]:
        """Build validity period from form data."""
        validity = {}
        for field_name in ('days', 'hours', 'minutes', 'seconds'):
            value = cleaned_data.get(field_name)
            if value:
                validity[field_name] = int(value)
        return validity

    def clean(self) -> dict[str, Any]:
        """Validate the requested certificate validity against the active security policy."""
        cleaned_data = cast('dict[str, Any]', super().clean())
        for field_name in SAN_FIELDS:
            field = self.fields.get(field_name)
            if field is None or field.disabled or field_name not in cleaned_data:
                continue
            try:
                normalized = normalize_san_values(field_name, cleaned_data[field_name])
                if field.required and not normalized:
                    self.add_error(field_name, field.error_messages['required'])
                else:
                    cleaned_data[field_name] = ', '.join(normalized)
            except SanValidationError as exc:
                self.add_error(field_name, _(str(exc)))
        for url in (cleaned_data.get('crl_distribution_point_uris') or '').split(','):
            if url.strip():
                try:
                    validate_crl_url(url.strip())
                except ValueError as exc:
                    self.add_error('crl_distribution_point_uris', str(exc))
        total_days = _validity_days_from_components(
            days=cleaned_data.get('days'),
            hours=cleaned_data.get('hours'),
            minutes=cleaned_data.get('minutes'),
            seconds=cleaned_data.get('seconds'),
        )
        if total_days <= 0 and any(
            cleaned_data.get(field) is not None
            for field in ('days', 'hours', 'minutes', 'seconds')
            if field in self.fields and not self.fields[field].disabled
        ):
            raise ValidationError(_('The requested certificate validity must be positive.'))
        check_validity_days_against_security_config(
            total_days,
            credential_type=self.profile.get('credential_type', 'application'),
        )
        return cleaned_data
