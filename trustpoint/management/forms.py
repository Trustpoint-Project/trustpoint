# Copyright (c) 2024 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Forms definition."""

from __future__ import annotations

import gzip
import logging
import zlib
from typing import TYPE_CHECKING, Any, ClassVar, NoReturn, cast, override

from crispy_bootstrap5.bootstrap5 import Field
from crispy_forms.helper import FormHelper
from crispy_forms.layout import HTML, Fieldset, Layout
from cryptography import x509
from cryptography.x509 import Certificate
from cryptography.x509.verification import VerificationError
from django import forms
from django.contrib.auth.models import Group
from django.core.exceptions import ValidationError
from django.core.validators import FileExtensionValidator, RegexValidator
from django.db.models import Model
from django.utils.translation import gettext_lazy as _
from trustpoint_core.serializer import (
    CertificateCollectionSerializer,
    CertificateSerializer,
    CredentialSerializer,
)

from crypto.models import BackendKind, CryptoProviderProfileModel
from management.models import (
    AccountSecurityConfig,
    BackupOptions,
    LoggingConfig,
    NotificationConfig,
    OidcAuthenticationConfig,
    PasswordPolicy,
    PrometheusConfig,
    SecurityConfig,
    SmtpEmailConfig,
)
from management.models.organization import OrganizationModel
from management.models.workflows2 import WorkflowExecutionConfig
from management.security import manager
from management.security.features import AutoGenPkiFeature, SecurityFeature
from onboarding.enums import NoOnboardingPkiProtocol, OnboardingProtocol
from pki.forms.cmp_request import CmpRequestFormMixin
from pki.forms.credentials import (
    encode_credential_password,
    parse_certificate_chain_upload,
    parse_certificate_upload,
    parse_private_key_data,
    read_pkcs12_upload,
    read_private_key_upload,
)
from pki.forms.est_request import EstRequestFormMixin
from pki.key_types import TLS_KEY_TYPE_CHOICES
from pki.models import CaModel, CertificateProfileModel, CredentialModel
from pki.models.truststore import TruststoreModel
from pki.opc_ua_security_policy import OPC_UA_SECURITY_POLICY_PREFERENCE
from pki.services import credential_upload as uploads
from pki.services.credential_upload import parse_pkcs12
from pki.services.external_csr import certificate_matches_credential, parse_single_certificate
from pki.services.key_generation import supported_key_type_choices
from pki.services.management_issuance import available_management_cas
from pki.util.x509 import CertificateVerifier
from trustpoint.logger import LoggerMixin
from users import oidc
from users.models import BuiltinRole, TrustpointUser

if TYPE_CHECKING:
    from typing import ClassVar

    from django.core.files.uploadedfile import UploadedFile

MAX_PKCS12_UPLOAD_BYTES = uploads.MAX_PKCS12_UPLOAD_BYTES
MAX_PASSWORD_LIST_BYTES = 10 * 1024 * 1024


class TlsExternalCsrKeyForm(forms.Form):
    """Select a supported management TLS key type."""

    key_type = forms.ChoiceField(label=_('Key Type'), initial='ECC-SECP256R1')

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        """Limit offerings to supported RSA and TLS elliptic curves."""
        super().__init__(*args, **kwargs)
        choices = supported_key_type_choices(TLS_KEY_TYPE_CHOICES)
        key_type_field = cast('forms.ChoiceField', self.fields['key_type'])
        key_type_field.choices = choices
        if choices and 'ECC-SECP256R1' not in dict(choices):
            key_type_field.initial = choices[0][0]


class TlsExternalCsrTruststoreForm(forms.Form):
    """Select the external PKI chain without adding a credential foreign key."""

    truststore = forms.ModelChoiceField(
        queryset=TruststoreModel.objects.filter(intended_usage=TruststoreModel.IntendedUsage.TLS),
        label=_('Trust Store'),
    )


class TlsExternalCsrCertificateForm(forms.Form):
    """Validate a single externally issued TLS leaf against its request and chain."""

    certificate = forms.FileField(label=_('Issued TLS Certificate (.pem, .der, .cer)'))

    def __init__(
        self,
        *args: Any,
        credential: CredentialModel,
        csr: x509.CertificateSigningRequest,
        truststore: TruststoreModel,
        **kwargs: Any,
    ) -> None:
        """Bind validation to the session's pending key and CSR."""
        super().__init__(*args, **kwargs)
        self.credential = credential
        self.csr = csr
        self.truststore = truststore
        self.chain: list[x509.Certificate] = []

    def clean_certificate(self) -> x509.Certificate:
        """Validate identity and perform full TLS path validation."""
        try:
            data = uploads.read_credential_upload(
                self.cleaned_data['certificate'],
                kind=uploads.CredentialFileKind.CERTIFICATE,
            )
        except uploads.CredentialUploadError as exc:
            if exc.code == uploads.CredentialUploadErrorCode.TOO_LARGE:
                raise forms.ValidationError(_('Certificate file is too large, max. 64 KiB.')) from exc
            raise forms.ValidationError(_('Failed to read the uploaded certificate.')) from exc
        certificate = parse_single_certificate(data)
        try:
            constraints = certificate.extensions.get_extension_for_class(x509.BasicConstraints).value
        except x509.ExtensionNotFound:
            constraints = None
        if constraints is not None and constraints.ca:
            raise forms.ValidationError(_('The issued TLS certificate must not be a CA certificate.'))
        if not certificate_matches_credential(certificate, self.credential):
            raise forms.ValidationError(_('The uploaded certificate does not match the generated CSR key.'))
        if certificate.subject != self.csr.subject:
            raise forms.ValidationError(_('The certificate subject does not match the generated CSR.'))
        expected_san = self.san_names(self.csr)
        actual_san = self.san_names(certificate)
        if sorted(map(repr, expected_san)) != sorted(map(repr, actual_san)):
            raise forms.ValidationError(_('The certificate SANs must exactly match the generated CSR.'))
        identity = next(
            (str(name.value) for name in expected_san if isinstance(name, (x509.DNSName, x509.IPAddress))),
            None,
        )
        if identity is None:
            raise forms.ValidationError(_('A DNS name or IP address SAN is required for management TLS.'))
        certificates = self.truststore.get_certificate_collection_serializer().as_crypto()
        roots = [cert for cert in certificates if cert.subject == cert.issuer]
        intermediates = [cert for cert in certificates if cert.subject != cert.issuer]
        try:
            self.chain = CertificateVerifier.verify_server_cert(certificate, identity, roots, intermediates)
        except (VerificationError, ValueError) as exception:
            raise forms.ValidationError(
                _('The certificate cannot be verified with the selected trust store: %(error)s'),
                params={'error': str(exception)},
            ) from exception
        return certificate

    @staticmethod
    def san_names(certificate: x509.Certificate | x509.CertificateSigningRequest) -> list[x509.GeneralName]:
        """Return the full requested identity, including non-TLS SAN types."""
        try:
            return list(certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName).value)
        except x509.ExtensionNotFound:
            return []


class TlsAddRequestEstForm(EstRequestFormMixin, forms.Form):
    """Generate a TLS key and request the TLS server certificate via an external EST PKI."""

    key_type_choices = TLS_KEY_TYPE_CHOICES
    key_type_initial = 'ECC-SECP256R1'
    remote_port_initial = 8443

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        """Limit offerings to supported RSA and TLS elliptic curves."""
        super().__init__(*args, **kwargs)
        self._apply_est_request_defaults()


class TlsAddRequestCmpForm(CmpRequestFormMixin, forms.Form):
    """Generate a TLS key and request the TLS server certificate via an external CMP PKI."""

    key_type_choices = TLS_KEY_TYPE_CHOICES
    key_type_initial = 'ECC-SECP256R1'
    remote_port_initial = 8443

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        """Limit offerings to supported RSA and TLS elliptic curves."""
        super().__init__(*args, **kwargs)
        self._apply_cmp_request_defaults()


class TlsLocalCaSelectForm(forms.Form):
    """Select the management CA used to issue or forward the TLS credential."""

    issuing_ca = forms.ModelChoiceField(
        queryset=CaModel.objects.none(),
        label=_('Management CA'),
    )

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        """Offer only management CAs that can issue locally or forward to an external RA."""
        super().__init__(*args, **kwargs)
        cast('forms.ModelChoiceField[CaModel]', self.fields['issuing_ca']).queryset = available_management_cas()


class AccountSecurityConfigForm(forms.ModelForm[AccountSecurityConfig]):
    """Form for the global account-security policy."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        """Apply the standard Bootstrap control classes."""
        super().__init__(*args, **kwargs)
        for field in self.fields.values():
            if isinstance(field.widget, forms.CheckboxInput):
                field.widget.attrs['class'] = 'form-check-input'
            else:
                field.widget.attrs['class'] = 'form-control'

    class Meta:
        """Configure the account-security form."""

        model = AccountSecurityConfig
        fields = (
            'api_credential_expiry_days',
            'idle_timeout_minutes',
            'failed_login_attempts',
        )
        widgets: ClassVar[dict[str, forms.Widget]] = {
            'api_credential_expiry_days': forms.NumberInput(attrs={'min': 1}),
            'idle_timeout_minutes': forms.NumberInput(attrs={'min': 15, 'max': 43200}),
            'failed_login_attempts': forms.NumberInput(attrs={'min': 1}),
        }
        labels: ClassVar[dict[str, Any]] = {
            'api_credential_expiry_days': _('Expire API credentials after this many days'),
            'idle_timeout_minutes': _('Idle session duration in minutes'),
            'failed_login_attempts': _('Block after this many failed login attempts'),
        }
        help_texts: ClassVar[dict[str, Any]] = {
            'api_credential_expiry_days': _('Leave empty to keep API credentials valid indefinitely.'),
            'idle_timeout_minutes': _(
                'Users are logged out after this period without activity. Allowed range: 15 minutes to 30 days.',
            ),
            'failed_login_attempts': _(
                'Leave empty to disable blocking. Successful login resets the consecutive failure count.',
            ),
        }

    def clean_api_credential_expiry_days(self) -> int | None:
        """Accept an empty value to represent no credential expiry."""
        value = self.cleaned_data['api_credential_expiry_days']
        return value or None

    def clean_failed_login_attempts(self) -> int | None:
        """Accept an empty value to represent no failed-login blocking."""
        value = self.cleaned_data['failed_login_attempts']
        return value or None


class SecurityConfigForm(forms.ModelForm[SecurityConfig]):
    """Security configuration model form."""

    FEATURE_TO_FIELDS: ClassVar[dict[type[SecurityFeature], list[str]]] = {
        AutoGenPkiFeature: ['auto_gen_pki'],
    }

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        """Initialize the SecurityConfigForm."""
        super().__init__(*args, **kwargs)

        # Determine the 'current_mode' from form data or instance
        if 'security_mode' in self.data:
            current_mode = self.data['security_mode']
        else:
            current_mode = (
                self.instance.security_mode if self.instance else SecurityConfig.SecurityModeChoices.BROWNFIELD
            )

        sec_manager = manager.SecurityManager()
        features_not_allowed = sec_manager.get_features_to_disable(current_mode)

        # Disable form fields that correspond to features not allowed
        for feature_cls in features_not_allowed:
            field_names = self.FEATURE_TO_FIELDS.get(cast('type[SecurityFeature]', feature_cls), [])
            for field_name in field_names:
                if field_name in self.fields:
                    self.fields[field_name].widget.attrs['disabled'] = 'disabled'

        self.helper = FormHelper()
        self.helper.layout = Layout(
            Fieldset(
                _('Security level presets'),
                'security_mode',
                css_class='border border-primary-subtle rounded-2 bg-body-tertiary p-3 mb-4',
            ),
            Fieldset(
                _('Advanced security settings'),
                'rsa_minimum_key_size',
                'max_cert_validity_days',
                'max_crl_validity_days',
                'credential_ttl_seconds',
                Field('allow_user_defined_device_secrets', wrapper_class='form-check form-switch'),
                Field('allow_ca_issuance', wrapper_class='form-check form-switch'),
                Field('allow_self_signed_ca', wrapper_class='form-check form-switch'),
                'permitted_cmp_hmac_algorithms',
                'permitted_opc_ua_security_policies',
                Field('auto_gen_pki', wrapper_class='form-check form-switch'),
                HTML(
                    '{% load i18n %}'
                    '{% if form.instance.auto_gen_pki %}'
                    '<p class="form-text mt-0 mb-3">'
                    '<a href="{% url \'pki:issuing_cas-add-role_select\' %}">'
                    "{% trans 'Add a CA' %}"
                    '</a></p>'
                    '{% endif %}'
                ),
                Field('allow_imported_private_keys', wrapper_class='form-check form-switch'),
                'permitted_no_onboarding_pki_protocols',
                'permitted_onboarding_protocols',
            ),
        )

    security_mode = forms.ChoiceField(
        choices=SecurityConfig.SecurityModeChoices,
        widget=forms.RadioSelect(),
        label='',
        help_text=_(
            'Select a preset to populate the security requirements and permitted features. '
            'Higher levels apply stricter restrictions.'
        ),
    )

    auto_gen_pki = forms.BooleanField(
        required=False,
        label=_('Allow local self-signed CA creation'),
        help_text=_('Allow creating self-signed management and issuing CAs.'),
        widget=forms.CheckboxInput(
            attrs={
                'class': 'form-check-input',
                'role': 'switch',
                'data-sl-defaults': '[true, true, false, false, false]',
                'data-hide-at-sl': '[false, false, true, true, true]',
                'data-more-secure': 'false',
            }
        ),
    )

    RSA_KEY_CHOICES: ClassVar[list[tuple[object, object]]] = [
        (0, _('Any keysize allowed')),
        (None, _('Not permitted')),
        (1024, '1024'),
        (2048, '2048'),
        (3072, '3072'),
        (4096, '4096'),
        (8192, '8192'),
    ]
    rsa_minimum_key_size = forms.ChoiceField(choices=RSA_KEY_CHOICES, required=False, widget=forms.Select())

    permitted_cmp_hmac_algorithms = forms.MultipleChoiceField(
        choices=SecurityConfig.CmpHmacAlgorithmChoices.choices,
        widget=forms.CheckboxSelectMultiple,
        required=False,
        label=_('Permitted CMP HMAC algorithms'),
        help_text=_(
            'Select accepted CMP shared-secret HMACs. An empty selection disables shared-secret authentication. '
            'OpenSSL defaults to HMAC-SHA1. Use Lab / Custom to select algorithms outside the other presets.',
        ),
    )

    permitted_opc_ua_security_policies = forms.MultipleChoiceField(
        choices=[
            (
                definition.name,
                f'{definition.name} (legacy)' if definition.legacy else definition.name,
            )
            for definition in OPC_UA_SECURITY_POLICY_PREFERENCE
        ],
        widget=forms.CheckboxSelectMultiple,
        required=False,
        label=_('Permitted OPC UA security policies'),
        help_text=_(
            'Policies the GDS Push client may negotiate. SignAndEncrypt is always required. '
            'Legacy Basic256/Basic128Rsa15 are disabled unless explicitly selected and are never '
            'used as a silent fallback.'
        ),
    )

    permitted_no_onboarding_pki_protocols = forms.MultipleChoiceField(
        choices=[(c.value, c.label) for c in NoOnboardingPkiProtocol],
        widget=forms.CheckboxSelectMultiple,
        required=False,
        help_text=_(
            'Choose protocols that may issue credentials without an onboarding PKI. '
            'Available choices depend on the selected security level.'
        ),
    )
    permitted_onboarding_protocols = forms.MultipleChoiceField(
        choices=[(c.value, c.label) for c in OnboardingProtocol if c is not OnboardingProtocol.BRSKI],
        widget=forms.CheckboxSelectMultiple,
        required=False,
        help_text=_(
            'Choose supported protocols that may onboard devices. '
            'Available choices depend on the selected security level.'
        ),
    )

    class Meta:
        """Meta configuration for SecurityConfigForm."""

        model = SecurityConfig
        fields: ClassVar[list[str]] = [
            'security_mode',
            'rsa_minimum_key_size',
            'max_cert_validity_days',
            'max_crl_validity_days',
            'credential_ttl_seconds',
            'allow_user_defined_device_secrets',
            'auto_gen_pki',
            'allow_ca_issuance',
            'allow_self_signed_ca',
            'allow_imported_private_keys',
            'permitted_cmp_hmac_algorithms',
            'permitted_opc_ua_security_policies',
            'permitted_no_onboarding_pki_protocols',
            'permitted_onboarding_protocols',
        ]

    @staticmethod
    def _clean_protocol_list(value: Any, field_label: str) -> list[int]:
        """Normalize protocol multi-select values to integer lists."""
        if value in (None, ''):
            return []

        if not isinstance(value, list):
            raise ValidationError(_('%(field)s must be a list of protocol values.') % {'field': field_label})

        normalized: list[int] = []
        for item in value:
            try:
                normalized.append(int(item))
            except (TypeError, ValueError) as err:
                raise ValidationError(
                    _('%(field)s contains an invalid protocol value.') % {'field': field_label}
                ) from err
        return normalized

    def clean_permitted_no_onboarding_pki_protocols(self) -> list[int]:
        """Return no-onboarding protocol values as integers."""
        value = self.cleaned_data.get('permitted_no_onboarding_pki_protocols')
        return self._clean_protocol_list(value, 'No-onboarding PKI protocols')

    def clean_permitted_onboarding_protocols(self) -> list[int]:
        """Return onboarding protocol values as integers."""
        value = self.cleaned_data.get('permitted_onboarding_protocols')
        return self._clean_protocol_list(value, 'Onboarding protocols')

    def clean_rsa_minimum_key_size(self) -> int | None:
        """Normalize RSA minimum key size.

        - '' -> None
        - for CRITICAL: always None (RSA banned)
        - otherwise: convert to int
        """
        raw = self.cleaned_data.get('rsa_minimum_key_size')
        mode = self.cleaned_data.get('security_mode')

        if mode == SecurityConfig.SecurityModeChoices.CRITICAL:
            return None

        if raw in (None, ''):
            return None

        try:
            return int(str(raw))
        except (TypeError, ValueError) as err:
            raise ValidationError(_('Invalid RSA key size.')) from err

    def _validate_mode_constraints(self, cleaned: dict[str, Any], mode: str) -> None:
        """Validate that submitted values comply with the given security mode defaults."""
        defaults = SecurityConfig._MODE_DEFAULTS[mode]  # noqa: SLF001

        for field in ['max_cert_validity_days', 'max_crl_validity_days', 'credential_ttl_seconds']:
            val = cleaned.get(field)
            default_val = defaults.get(field)
            if default_val is not None and (val is None or val > default_val):
                self.add_error(field, f'Maximum allowed for this level is {default_val}.')

        rsa_val = cleaned.get('rsa_minimum_key_size')
        default_rsa = defaults.get('rsa_minimum_key_size')
        if default_rsa is not None and (rsa_val is None or rsa_val < default_rsa):
            self.add_error(
                'rsa_minimum_key_size',
                f'Minimum key size for this level is {default_rsa}.',
            )

        for field in (
            'allow_ca_issuance',
            'allow_self_signed_ca_creation',
            'allow_self_signed_ca',
            'allow_imported_private_keys',
        ):
            if not defaults.get(field) and cleaned.get(field):
                self.add_error(field, 'This feature cannot be enabled at this security level.')

        permitted_hmacs = set(defaults['permitted_cmp_hmac_algorithms'])
        if set(cleaned.get('permitted_cmp_hmac_algorithms') or []) - permitted_hmacs:
            self.add_error(
                'permitted_cmp_hmac_algorithms',
                'One or more selected HMAC algorithms are not permitted at this security level.',
            )

        permitted_policies = set(defaults['permitted_opc_ua_security_policies'])
        if set(cleaned.get('permitted_opc_ua_security_policies') or []) - permitted_policies:
            self.add_error(
                'permitted_opc_ua_security_policies',
                'One or more selected OPC UA security policies are not permitted at this security level.',
            )

        protocol_fields: list[tuple[str, list[int]]] = [
            ('permitted_no_onboarding_pki_protocols', defaults['permitted_no_onboarding_pki_protocols']),
            ('permitted_onboarding_protocols', defaults['permitted_onboarding_protocols']),
        ]
        for field, allowed_list in protocol_fields:
            submitted = cleaned.get(field) or []
            allowed = {int(v) for v in allowed_list}
            disallowed = {int(v) for v in submitted} - allowed
            if disallowed:
                self.add_error(field, 'One or more selected protocols are not permitted at this security level.')

    def clean(self) -> dict[str, Any]:
        """Apply per-mode constraints on security settings."""
        cleaned: dict[str, Any] = super().clean() or {}
        mode = cleaned.get('security_mode')

        if mode != SecurityConfig.SecurityModeChoices.LAB:
            self._validate_mode_constraints(cleaned, str(mode))

        selected_mode = str(mode)
        mode_defaults = SecurityConfig._MODE_DEFAULTS.get(selected_mode)  # noqa: SLF001
        if self.instance and selected_mode == self.instance.security_mode:
            auto_gen_pki_allowed = self.instance.allow_self_signed_ca_creation
        else:
            auto_gen_pki_allowed = mode_defaults['allow_self_signed_ca_creation'] if mode_defaults else False

        if cleaned.get('auto_gen_pki') and not auto_gen_pki_allowed:
            self.add_error('auto_gen_pki', 'Cannot enable self-signed CA creation when it is not permitted.')

        return cleaned


class NotificationConfigForm(forms.ModelForm[NotificationConfig]):
    """Form for managing global notification configuration settings."""

    MAX_EXPIRY_WARNING_DAYS = 365
    MIN_EXPIRY_WARNING_DAYS = 1

    class Meta:
        """Meta configuration for NotificationConfigForm."""

        model = NotificationConfig
        fields: ClassVar[list[str]] = [
            'enabled',
            'cert_expiry_warning_days',
            'issuing_ca_expiry_warning_days',
            'crl_expiry_warning_days',
        ]
        widgets: ClassVar[dict[str, Any]] = {
            'enabled': forms.CheckboxInput(attrs={'class': 'form-check-input'}),
            'cert_expiry_warning_days': forms.NumberInput(attrs={'class': 'form-control', 'min': '1', 'max': '365'}),
            'issuing_ca_expiry_warning_days': forms.NumberInput(
                attrs={'class': 'form-control', 'min': '1', 'max': '365'}
            ),
            'crl_expiry_warning_days': forms.NumberInput(attrs={'class': 'form-control', 'min': '1', 'max': '365'}),
        }

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        """Initialize the NotificationConfigForm."""
        super().__init__(*args, **kwargs)

        self.helper = FormHelper()
        self.helper.form_tag = False
        self.helper.layout = Layout(
            Fieldset(
                _('Notification Settings'),
                'enabled',
            ),
            Fieldset(
                _('Expiry Warning Thresholds'),
                'cert_expiry_warning_days',
                'issuing_ca_expiry_warning_days',
                'crl_expiry_warning_days',
            ),
        )

    def clean_cert_expiry_warning_days(self) -> int | None:
        """Validate cert_expiry_warning_days field."""
        cert_expiry = self.cleaned_data.get('cert_expiry_warning_days')
        if cert_expiry is not None and (
            cert_expiry < self.MIN_EXPIRY_WARNING_DAYS or cert_expiry > self.MAX_EXPIRY_WARNING_DAYS
        ):
            raise ValidationError(
                _('Value must be between %(min)d and %(max)d days.')
                % {
                    'min': self.MIN_EXPIRY_WARNING_DAYS,
                    'max': self.MAX_EXPIRY_WARNING_DAYS,
                }
            )
        return cert_expiry

    def clean_issuing_ca_expiry_warning_days(self) -> int | None:
        """Validate issuing_ca_expiry_warning_days field."""
        ca_expiry = self.cleaned_data.get('issuing_ca_expiry_warning_days')
        if ca_expiry is not None and (
            ca_expiry < self.MIN_EXPIRY_WARNING_DAYS or ca_expiry > self.MAX_EXPIRY_WARNING_DAYS
        ):
            raise ValidationError(
                _('Value must be between %(min)d and %(max)d days.')
                % {
                    'min': self.MIN_EXPIRY_WARNING_DAYS,
                    'max': self.MAX_EXPIRY_WARNING_DAYS,
                }
            )
        return ca_expiry

    def clean_crl_expiry_warning_days(self) -> int | None:
        """Validate crl_expiry_warning_days field."""
        crl_expiry = self.cleaned_data.get('crl_expiry_warning_days')
        if crl_expiry is not None and (
            crl_expiry < self.MIN_EXPIRY_WARNING_DAYS or crl_expiry > self.MAX_EXPIRY_WARNING_DAYS
        ):
            raise ValidationError(
                _('Value must be between %(min)d and %(max)d days.')
                % {
                    'min': self.MIN_EXPIRY_WARNING_DAYS,
                    'max': self.MAX_EXPIRY_WARNING_DAYS,
                }
            )
        return crl_expiry


class PrometheusConfigForm(forms.ModelForm['PrometheusConfig']):
    """Form for managing the Prometheus metrics endpoint configuration."""

    class Meta:
        """ModelForm Meta configuration for PrometheusConfigForm."""

        model = PrometheusConfig
        fields: ClassVar[list[str]] = ['enabled']
        widgets: ClassVar[dict[str, Any]] = {
            'enabled': forms.CheckboxInput(attrs={'class': 'form-check-input', 'role': 'switch'}),
        }

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        """Initialize the PrometheusConfigForm."""
        super().__init__(*args, **kwargs)

        self.helper = FormHelper()
        self.helper.form_tag = False
        self.helper.layout = Layout(
            Fieldset(
                _('Prometheus Metrics Export'),
                Field('enabled'),
            ),
        )


class SecretTextarea(forms.Textarea):
    """Accept multiline replacement keys without rendering stored or submitted secrets."""

    def format_value(self, _value: Any) -> str | None:
        """Never include a private key in a rendered textarea."""
        return cast('str | None', super().format_value(None))


class ReplacementSecretModelForm[ModelType: Model](forms.ModelForm[ModelType]):
    """Keep blank secrets unchanged and offer explicit clearing without secret readback."""

    secret_fields: ClassVar[tuple[str, ...]] = ()

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        """Snapshot saved secrets before model-form validation can mutate the instance."""
        super().__init__(*args, **kwargs)
        self._stored_secrets = {name: getattr(self.instance, name, '') for name in self.secret_fields}
        for name in self.secret_fields:
            self.initial[name] = ''
            field = self.fields[name]
            if isinstance(field, forms.CharField):
                field.strip = False
            field.help_text = _('Leave blank to keep the stored value, or enter a replacement.')
            self.fields[f'clear_{name}'] = forms.BooleanField(
                required=False,
                label=_('Clear stored %(label)s') % {'label': str(field.label).lower()},
                widget=forms.CheckboxInput(attrs={'class': 'form-check-input'}),
            )

    def clean(self) -> dict[str, Any]:
        """Resolve replacement/keep/clear choices before subclass authentication checks."""
        cleaned: dict[str, Any] = super().clean() or {}
        for name in self.secret_fields:
            if name not in cleaned:
                continue
            replacement = cleaned[name]
            if cleaned.get(f'clear_{name}'):
                if replacement:
                    self.add_error(name, _('Enter a replacement or clear the stored value, not both.'))
                else:
                    cleaned[name] = ''
            elif not replacement:
                cleaned[name] = self._stored_secrets[name]
        return cleaned


class BackupOptionsForm(ReplacementSecretModelForm[BackupOptions]):
    """Form for editing BackupOptions settings."""

    secret_fields = ('password', 'private_key', 'key_passphrase')

    class Meta:
        """ModelForm Meta configuration for BackupOptions."""

        model = BackupOptions
        fields: ClassVar[list[str]] = [
            'enable_sftp_storage',
            'backup_schedule_enabled',
            'backup_interval_minutes',
            'host',
            'host_key',
            'port',
            'user',
            'auth_method',
            'password',
            'private_key',
            'key_passphrase',
            'remote_directory',
        ]
        widgets: ClassVar[dict[str, Any]] = {
            'enable_sftp_storage': forms.CheckboxInput(attrs={'class': 'form-check-input', 'role': 'switch'}),
            'backup_schedule_enabled': forms.CheckboxInput(attrs={'class': 'form-check-input', 'role': 'switch'}),
            'backup_interval_minutes': forms.NumberInput(attrs={'class': 'form-control', 'min': 1}),
            'host': forms.TextInput(attrs={'class': 'form-control'}),
            'host_key': forms.Textarea(attrs={'class': 'form-control font-monospace', 'rows': 3}),
            'port': forms.NumberInput(attrs={'class': 'form-control'}),
            'user': forms.TextInput(attrs={'class': 'form-control'}),
            'auth_method': forms.Select(attrs={'class': 'form-select'}),
            'password': forms.PasswordInput(attrs={'class': 'form-control', 'autocomplete': 'new-password'}),
            'private_key': SecretTextarea(attrs={'class': 'form-control', 'rows': 5, 'autocomplete': 'off'}),
            'key_passphrase': forms.PasswordInput(attrs={'class': 'form-control', 'autocomplete': 'new-password'}),
            'remote_directory': forms.TextInput(attrs={'class': 'form-control'}),
        }
        help_texts: ClassVar[dict[str, Any]] = {
            'auth_method': _('Changing authentication method removes stored credentials for the previous method.'),
        }

    def clean(self) -> dict[str, Any]:
        """Validate required fields based on selected authentication method."""
        cleaned: dict[str, Any] = super().clean() or {}
        auth = cleaned.get('auth_method')
        enable_sftp = cleaned.get('enable_sftp_storage')

        if auth and auth != self.instance.auth_method:
            unused = ('private_key', 'key_passphrase') if auth == BackupOptions.AuthMethod.PASSWORD else ('password',)
            for name in unused:
                if not self.data.get(name):
                    cleaned[name] = ''

        if enable_sftp:
            self._validate_sftp_fields(cleaned)
            self._validate_authentication_fields(cleaned, auth)
        if cleaned.get('backup_schedule_enabled') and not cleaned.get('backup_interval_minutes'):
            self.add_error('backup_interval_minutes', _('An interval is required when scheduled backups are enabled.'))

        return cleaned

    def _validate_sftp_fields(self, cleaned: dict[str, Any]) -> None:
        """Validate required fields for SFTP storage."""
        missing_fields = []
        host = cleaned.get('host', '').strip()
        user = cleaned.get('user', '').strip()
        remote_directory = cleaned.get('remote_directory', '').strip()

        if not host:
            missing_fields.append('Host')
        if not cleaned.get('host_key', '').strip():
            self.add_error('host_key', _('A verified server host public key is required for SFTP.'))
        if not user:
            missing_fields.append('Username')
        if not remote_directory:
            missing_fields.append('Remote Directory')

        if missing_fields:
            self.add_error(
                None, f'The following fields are required when SFTP storage is enabled: {", ".join(missing_fields)}.'
            )

    def _validate_authentication_fields(self, cleaned: dict[str, Any], auth: Any) -> None:
        """Validate fields based on the selected authentication method."""
        pwd = cleaned.get('password', '').strip()
        key = cleaned.get('private_key', '').strip()

        if auth == BackupOptions.AuthMethod.PASSWORD:
            self._validate_password_authentication(pwd, key, cleaned)
        elif auth == BackupOptions.AuthMethod.SSH_KEY:
            self._validate_ssh_key_authentication(pwd, key)

    def _validate_password_authentication(self, pwd: str, key: str, cleaned: dict[str, Any]) -> None:
        """Validate fields for password authentication."""
        if not pwd:
            self.add_error('password', 'Password is required when using password authentication.')
        if key or cleaned.get('key_passphrase', '').strip():
            self.add_error(
                'private_key', 'Private key and passphrase must be empty when using password authentication.'
            )
            self.add_error(
                'key_passphrase', 'Private key and passphrase must be empty when using password authentication.'
            )

    def _validate_ssh_key_authentication(self, pwd: str, key: str) -> None:
        """Validate fields for SSH key authentication."""
        if not key:
            self.add_error('private_key', 'Private key is required when using SSH Key authentication.')
        if pwd:
            self.add_error('password', 'Password must be empty when using SSH key authentication.')


class IPv4AddressForm(forms.Form):
    """A form for selecting and updating an IPv4 address.

    This form provides an interface for selecting an IPv4 address from
    a list of Subject Alternative Names (SANs).

    Attributes:
        ipv4_address: A choice field for selecting the IPv4 address.
    """

    ipv4_address = forms.ChoiceField(label='Update IPv4 Address')

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        """Initialize the IPv4AddressForm."""
        san_ips = kwargs.pop('san_ips', [])
        saved_ipv4_address = kwargs.get('initial', {}).get('ipv4_address')

        if saved_ipv4_address and saved_ipv4_address not in san_ips:
            san_ips.insert(0, saved_ipv4_address)

        super().__init__(*args, **kwargs)

        ipv4_field = cast('forms.ChoiceField', self.fields['ipv4_address'])
        ipv4_field.choices = [(ip, ip) for ip in san_ips]


class TlsAddFileImportPkcs12Form(LoggerMixin, forms.Form):
    """Form for importing an TLS-Server Credential using a PKCS#12 file.

    This form allows the user to upload a PKCS#12 file containing the private key
    and certificate chain, along with an optional password. It validates the
    uploaded file and its contents.

    Attributes:
        pkcs12_file (FileField): The PKCS#12 file containing the private key and certificates.
        pkcs12_password (CharField): An optional password for the PKCS#12 file.
    """

    pkcs12_file = forms.FileField(label=_('PKCS#12 File (.p12, .pfx)'), required=True)
    pkcs12_password = forms.CharField(
        # hack, force autocomplete off in chrome with: one-time-code  # noqa: FIX004
        widget=forms.PasswordInput(attrs={'autocomplete': 'one-time-code'}),
        label=_('[Optional] PKCS#12 password'),
        required=False,
    )
    domain_name = forms.CharField(
        label=_('Domain-Name'),
        initial='localhost',
        required=False,
        validators=[
            RegexValidator(
                regex=r'^localhost$|^(?!-)([A-Za-z0-9-]{1,63}\.)+[A-Za-z]{2,63}$',
                message='Enter a valid domain name (e.g. example.com).',
            )
        ],
    )

    def _raise_validation_error(self, message: str) -> NoReturn:
        """Raises a validation error with the given message."""
        raise ValidationError(message)

    def _read_pkcs12_file(self, cleaned_data: dict[str, Any]) -> tuple[bytes, Any, Any]:
        """Read bounded PKCS#12 data and retain the TLS form's remaining fields."""
        raw = read_pkcs12_upload(
            cleaned_data.get('pkcs12_file'),
            missing_message='No PKCS#12 file was uploaded.',
        )
        return raw, cleaned_data.get('pkcs12_password'), cleaned_data.get('domain_name')

    def _encode_password(self, pkcs12_password: Any) -> bytes | None:
        """Encode a PKCS#12 password using shared input validation."""
        return encode_credential_password(pkcs12_password, pkcs12=True)

    def _parse_and_save_credential(self, pkcs12_raw: bytes, pkcs12_password: bytes | None, domain_name: Any) -> None:
        """Parse PKCS#12 data and save credential."""
        try:
            tls_credential_serializer = parse_pkcs12(pkcs12_raw, pkcs12_password)
        except Exception as exception:
            err_msg = _('Failed to parse and load the uploaded file. Either wrong password or corrupted file.')
            raise ValidationError(err_msg) from exception

        try:
            certificate = tls_credential_serializer.certificate
            if certificate is None:
                self._raise_validation_error('The provided PKCS#12 file does not contain a valid certificate.')
            if not isinstance(certificate, Certificate):
                self._raise_validation_error('Invalid credential: certificate is not a valid x509.Certificate.')
            private_key = tls_credential_serializer.private_key
            if private_key is None or private_key.public_key() != certificate.public_key():
                self._raise_validation_error('The provided private key does not match the TLS server certificate.')

            # At this point, both isinstance and None checks guarantee certificate is Certificate
            # For self-signed certificates, treat the certificate itself as a trusted root
            trusted_roots = [certificate] if certificate.issuer == certificate.subject else []
            untrusted_intermediates = tls_credential_serializer.additional_certificates or []

            CertificateVerifier.verify_server_cert(
                certificate, domain_name, trusted_roots=trusted_roots, untrusted_intermediates=untrusted_intermediates
            )
            self.saved_credential = CredentialModel.save_credential_serializer(
                credential_serializer=tls_credential_serializer,
                credential_type=CredentialModel.CredentialTypeChoice.TRUSTPOINT_TLS_SERVER,
            )
        except ValidationError:
            raise
        except Exception as exception:
            error_msg = str(exception)
            raise ValidationError(error_msg) from exception

    def clean(self) -> None:
        """Cleans and validates the entire form.

        This method performs additional validation on the cleaned data to ensure
        all required fields are valid and consistent. It checks the uploaded PKCS#12
        file and its password (if provided). Any issues during validation
        raise appropriate errors.

        Raises:
            ValidationError: If the data is invalid, such as when the unique name
            is already taken or the PKCS#12 file cannot be read or parsed.
        """
        cleaned_data = super().clean()
        if not cleaned_data:
            exc_msg = 'No data was provided.'
            raise ValidationError(exc_msg)

        pkcs12_raw, pkcs12_password, domain_name = self._read_pkcs12_file(cleaned_data)
        pkcs12_password_bytes = self._encode_password(pkcs12_password)
        self._parse_and_save_credential(pkcs12_raw, pkcs12_password_bytes, domain_name)

    def get_saved_credential(self) -> CredentialModel:
        """Return the saved credential."""
        return self.saved_credential


class TlsAddFileImportSeparateFilesForm(LoggerMixin, forms.Form):
    """Form for importing a TLS-Server Credential using separate files.

    This form allows the user to upload a private key file, its password (optional),
    an TLS certificate file, and an optional certificate chain. The form
    validates the uploaded files, ensuring they are correctly formatted, within
    size limits, and not already associated with an existing Issuing CA.

    Attributes:
        private_key_file (FileField): The private key file (.key, .pem).
        private_key_file_password (CharField): An optional password for the private key.
        tls_certificate (FileField): The Issuing CA certificate file (.cer, .der, .pem, .p7b, .p7c).
        tls_certificate_chain (FileField): An optional certificate chain file.
    """

    tls_certificate = forms.FileField(label=_('TLS Certificate (.cer, .der, .pem, .p7b, .p7c)'), required=True)
    tls_certificate_chain = forms.FileField(label=_('[Optional] Certificate Chain (.pem, .p7b, .p7c).'), required=False)
    private_key_file = forms.FileField(label=_('Private Key File (.key, .pem)'), required=True)
    private_key_file_password = forms.CharField(
        # hack, force autocomplete off in chrome with: one-time-code  # noqa: FIX004
        widget=forms.PasswordInput(attrs={'autocomplete': 'one-time-code'}),
        label=_('[Optional] Private Key File Password'),
        required=False,
    )
    domain_name = forms.CharField(
        label=_('Domain-Name'),
        initial='localhost',
        required=False,
        validators=[
            RegexValidator(
                regex=r'^localhost$|^(?!-)([A-Za-z0-9-]{1,63}\.)+[A-Za-z]{2,63}$',
                message='Enter a valid domain name (e.g. example.com).',
            )
        ],
    )

    def clean_private_key_file(self) -> bytes:
        """Read a bounded private key; clean() parses it once the password is available."""
        return read_private_key_upload(self.cleaned_data.get('private_key_file'))

    def clean_tls_certificate(self) -> CertificateSerializer:
        """Parse the TLS leaf while retaining its existing field error messages."""
        return parse_certificate_upload(
            self.cleaned_data.get('tls_certificate'),
            missing_message='No TLS certificate file was uploaded.',
            too_large_message='TLS certificate file is too large, max. 64 kiB.',
            parse_message='Failed to parse the TLS certificate. Seems to be corrupted.',
        )

    def clean_tls_certificate_chain(self) -> CertificateCollectionSerializer | None:
        """Parse an optional certificate chain using shared upload limits."""
        return parse_certificate_chain_upload(
            self.cleaned_data.get('tls_certificate_chain'),
            parse_message=_('Failed to parse the TLS certificate chain. Seems to be corrupted.'),
        )

    def _raise_validation_error(self, message: str) -> NoReturn:
        """Raises a validation error with the given message."""
        raise forms.ValidationError(message)

    def _encode_private_key_password(self, private_key_password: Any) -> bytes | None:
        """Encode a private-key password using shared input validation."""
        return encode_credential_password(private_key_password)

    def _parse_private_key(self, private_key_bytes: bytes, private_key_password_bytes: bytes | None) -> Any:
        """Parse the private key with the shared credential parser."""
        return parse_private_key_data(private_key_bytes, private_key_password_bytes)

    def _create_and_save_credential(
        self,
        private_key_serializer: Any,
        tls_certificate_serializer: Any,
        tls_certificate_chain_serializer: Any,
        domain_name: str,
    ) -> None:
        """Create credential from serializers, verify, and save."""
        credential_serializer = CredentialSerializer.from_serializers(
            private_key_serializer=private_key_serializer,
            certificate_serializer=tls_certificate_serializer,
            certificate_collection_serializer=tls_certificate_chain_serializer,
        )

        certificate = credential_serializer.certificate
        if certificate is None:
            self._raise_validation_error('Invalid credential: certificate is not a valid x509.Certificate.')
        if not isinstance(certificate, Certificate):
            self._raise_validation_error('Invalid credential: certificate is not a valid x509.Certificate.')
        private_key = credential_serializer.private_key
        if private_key is None or private_key.public_key() != certificate.public_key():
            self._raise_validation_error('The provided private key does not match the TLS server certificate.')

        # At this point, both isinstance and None checks guarantee certificate is Certificate
        # For self-signed certificates, treat the certificate itself as a trusted root
        trusted_roots = [certificate] if certificate.issuer == certificate.subject else []
        untrusted_intermediates = credential_serializer.additional_certificates or []

        CertificateVerifier.verify_server_cert(
            certificate, domain_name, trusted_roots=trusted_roots, untrusted_intermediates=untrusted_intermediates
        )

        self.saved_credential = CredentialModel.save_credential_serializer(
            credential_serializer=credential_serializer,
            credential_type=CredentialModel.CredentialTypeChoice.TRUSTPOINT_TLS_SERVER,
        )

    def clean(self) -> dict[str, Any] | None:
        """Cleans and validates the form data.

        This method performs additional validation on the provided data,
        such as ensuring the private key file, and certificates
        are valid. It also activates and saves the TLS certificate
        if all checks pass.

        Raises:
            ValidationError: If the form data is invalid or there is an error during processing.
        """
        try:
            cleaned_data = super().clean()
            if not cleaned_data:
                return cleaned_data

            private_key_bytes = cleaned_data.get('private_key_file')
            private_key_password = cleaned_data.get('private_key_file_password')
            tls_certificate_serializer = cleaned_data.get('tls_certificate')
            tls_certificate_chain_serializer = cleaned_data.get('tls_certificate_chain') or None
            domain_name = cleaned_data.get('domain_name')

            try:
                domain_name = str(domain_name)
            except Exception as original_exception:
                err_msg = _('The provided domain name is invalid.')
                raise ValidationError(err_msg) from original_exception

            if not private_key_bytes or not tls_certificate_serializer:
                return cleaned_data

            private_key_password_bytes = self._encode_private_key_password(private_key_password)
            private_key_serializer = self._parse_private_key(private_key_bytes, private_key_password_bytes)
            self._create_and_save_credential(
                private_key_serializer, tls_certificate_serializer, tls_certificate_chain_serializer, domain_name
            )
        except ValidationError:
            raise
        except Exception as exception:
            error_msg = str(exception)
            raise ValidationError(error_msg) from exception
        else:
            return None

    def get_saved_credential(self) -> CredentialModel:
        """Return the saved credential."""
        return self.saved_credential


class PKCS11ConfigForm(forms.Form):
    """Read-only summary form for the configured PKCS#11 managed-crypto backend."""

    token_label = forms.CharField(
        label=_('Token Label'),
        required=False,
        disabled=True,
    )
    slot_id = forms.IntegerField(
        label=_('Slot Number'),
        required=False,
        disabled=True,
    )
    module_path = forms.CharField(
        label=_('Module Path'),
        required=False,
        disabled=True,
    )
    provider_config_env_var = forms.CharField(
        label=_('Provider Config Environment Variable'),
        required=False,
        disabled=True,
    )
    provider_config_path = forms.CharField(
        label=_('Provider Config Path'),
        required=False,
        disabled=True,
    )
    auth_source_ref = forms.CharField(
        label=_('Authentication Source'),
        required=False,
        disabled=True,
    )

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        """Initialize the read-only PKCS#11 summary from the active backend profile."""
        super().__init__(*args, **kwargs)
        profile = CryptoProviderProfileModel.objects.filter(active=True, backend_kind=BackendKind.PKCS11).first()
        config = getattr(profile, 'pkcs11_config', None) if profile is not None else None
        if config is None:
            return
        self.fields['token_label'].initial = config.token_label
        self.fields['slot_id'].initial = config.slot_id
        self.fields['module_path'].initial = config.module_path
        self.fields['provider_config_env_var'].initial = config.provider_config_env_var
        self.fields['provider_config_path'].initial = config.provider_config_path
        self.fields['auth_source_ref'].initial = config.auth_source_ref

    def save_token_config(self) -> NoReturn:
        """Reject legacy PKCS#11 token mutation through the management UI."""
        msg = _('PKCS#11 backend configuration is managed by the setup wizard and cannot be changed here.')
        raise ValidationError(msg)


class WorkflowExecutionConfigForm(forms.ModelForm[WorkflowExecutionConfig]):
    """Form for managing Workflow 2 execution settings."""

    class Meta:
        """Metadata for the workflow execution settings form."""

        model = WorkflowExecutionConfig
        fields: ClassVar[tuple[str, ...]] = ('mode', 'worker_stale_after_seconds')
        widgets: ClassVar[dict[str, forms.Widget]] = {
            'mode': forms.Select(attrs={'class': 'form-select'}),
            'worker_stale_after_seconds': forms.NumberInput(attrs={'class': 'form-control', 'min': 1}),
        }


class SmtpEmailConfigForm(ReplacementSecretModelForm[SmtpEmailConfig]):
    """Form for managing SMTP email backend settings."""

    PORT_MIN: ClassVar[int] = 1
    PORT_MAX: ClassVar[int] = 65535
    secret_fields = ('password',)

    class Meta:
        """Metadata for the SMTP email settings form."""

        model = SmtpEmailConfig
        fields: ClassVar[tuple[str, ...]] = (
            'enabled',
            'host',
            'port',
            'use_tls',
            'use_ssl',
            'username',
            'password',
            'timeout_seconds',
            'default_from_email',
        )
        widgets: ClassVar[dict[str, forms.Widget]] = {
            'enabled': forms.CheckboxInput(attrs={'class': 'form-check-input', 'role': 'switch'}),
            'host': forms.TextInput(attrs={'class': 'form-control', 'placeholder': 'smtp.example.com'}),
            'port': forms.NumberInput(attrs={'class': 'form-control', 'min': 1, 'max': 65535}),
            'use_tls': forms.CheckboxInput(
                attrs={'class': 'form-check-input', 'role': 'switch', 'data-smtp-security': 'starttls'}
            ),
            'use_ssl': forms.CheckboxInput(
                attrs={'class': 'form-check-input', 'role': 'switch', 'data-smtp-security': 'ssl'}
            ),
            'username': forms.TextInput(
                attrs={'class': 'form-control', 'autocomplete': 'off', 'data-smtp-auth': 'username'}
            ),
            'password': forms.PasswordInput(
                attrs={'class': 'form-control', 'autocomplete': 'new-password', 'data-smtp-auth': 'password'},
            ),
            'timeout_seconds': forms.NumberInput(attrs={'class': 'form-control', 'min': 1}),
            'default_from_email': forms.EmailInput(attrs={'class': 'form-control'}),
        }
        labels: ClassVar[dict[str, Any]] = {
            'enabled': _('Use SMTP server for outgoing email'),
            'host': _('SMTP host'),
            'port': _('SMTP port'),
            'use_tls': _('Use STARTTLS'),
            'use_ssl': _('Use SSL/TLS'),
            'username': _('Username'),
            'password': _('Password'),
            'timeout_seconds': _('Timeout'),
            'default_from_email': _('Default sender address'),
        }
        help_texts: ClassVar[dict[str, Any]] = {
            'enabled': _(
                'When enabled, Trustpoint sends workflow and system email through this SMTP server. '
                "When disabled, email is written to Django's console backend."
            ),
            'host': _('Hostname or IP address of the SMTP server.'),
            'port': _('Common ports are 587 for STARTTLS, 465 for SSL/TLS, and 25 for plain SMTP.'),
            'use_tls': _('Connect first, then upgrade the connection with STARTTLS. Usually used with port 587.'),
            'use_ssl': _('Start with an encrypted TLS connection immediately. Usually used with port 465.'),
            'username': _('Leave empty when the SMTP server does not require authentication or does not support AUTH.'),
            'password': _('Leave empty when the SMTP server does not require authentication or does not support AUTH.'),
            'timeout_seconds': _('Connection timeout in seconds.'),
            'default_from_email': _('Sender address used when a workflow or notification does not specify one.'),
        }

    def clean_port(self) -> int:
        """Validate the SMTP port range."""
        port = self.cleaned_data['port']
        if port < self.PORT_MIN or port > self.PORT_MAX:
            raise ValidationError(_('Port must be between 1 and 65535.'))
        return int(port)

    def clean(self) -> dict[str, Any]:
        """Validate SMTP settings that depend on each other."""
        cleaned: dict[str, Any] = super().clean() or {}
        enabled = bool(cleaned.get('enabled'))
        host = str(cleaned.get('host') or '').strip()
        username = str(cleaned.get('username') or '').strip()
        password = str(cleaned.get('password') or '')

        cleaned['host'] = host
        cleaned['username'] = username
        cleaned['password'] = password

        if enabled and not host:
            self.add_error('host', _('SMTP host is required when SMTP delivery is enabled.'))

        if cleaned.get('use_tls') and cleaned.get('use_ssl'):
            self.add_error('use_ssl', _('STARTTLS and SSL/TLS cannot both be enabled.'))

        return cleaned


class SmtpEmailTestForm(forms.Form):
    """Form for sending a test email through the saved SMTP settings."""

    recipient = forms.EmailField(
        label=_('Test recipient'),
        widget=forms.EmailInput(attrs={'class': 'form-control', 'placeholder': 'admin@example.com'}),
    )


class LoggingConfigForm(forms.Form):
    """Form for managing logging configuration."""

    LOG_LEVELS: ClassVar[list[tuple[str, str]]] = [
        ('DEBUG', 'DEBUG'),
        ('INFO', 'INFO'),
        ('WARNING', 'WARNING'),
        ('ERROR', 'ERROR'),
        ('CRITICAL', 'CRITICAL'),
    ]

    loglevel = forms.ChoiceField(
        label=_('Log Level'),
        choices=LOG_LEVELS,
        widget=forms.Select(attrs={'class': 'form-select'}),
    )
    crypto_backend_audit_enabled = forms.BooleanField(
        label=_('Audit crypto backend operations'),
        required=False,
        help_text=_(
            'Write sanitized crypto backend requests to the audit log. '
            'Secrets, PINs, private keys, payload bytes, and signatures are never logged.'
        ),
        widget=forms.CheckboxInput(attrs={'class': 'form-check-input', 'role': 'switch'}),
    )

    def save(self) -> None:
        """Save the logging configuration."""
        level = self.cleaned_data['loglevel']
        crypto_backend_audit_enabled = bool(self.cleaned_data.get('crypto_backend_audit_enabled'))
        logger = logging.getLogger()
        logger.setLevel(getattr(logging, level))
        LoggingConfig.objects.update_or_create(
            id=1,
            defaults={
                'log_level': level,
                'crypto_backend_audit_enabled': crypto_backend_audit_enabled,
            },
        )


class CertificateAuthenticationEnabledForm(forms.Form):
    """Save the certificate authentication switch for the displayed management CA."""

    enabled = forms.BooleanField(required=False, label=_('Enable certificate authentication'))
    issuing_ca_id = forms.IntegerField(min_value=1, widget=forms.HiddenInput)


class OidcAuthenticationConfigForm(ReplacementSecretModelForm[OidcAuthenticationConfig]):
    """Configure the external OpenID Connect identity provider."""

    secret_fields = ('client_secret',)

    class Meta:
        """Metaclass limiting the form to the provider settings."""

        model = OidcAuthenticationConfig
        fields: ClassVar[list[str]] = [
            'enabled',
            'issuer',
            'client_id',
            'client_secret',
            'scopes',
            'groups_claim',
            'role_mapping',
            'sync_mapped_role',
            'require_sso_for_admins',
            'local_emergency_account',
        ]
        widgets: ClassVar[dict[str, Any]] = {
            'client_secret': forms.PasswordInput(attrs={'autocomplete': 'new-password'}),
        }

    def clean_role_mapping(self) -> dict[str, str]:
        """Keep only explicit group-to-role entries that name an existing Trustpoint role."""
        mapping = self.cleaned_data['role_mapping']
        if mapping is None and self['role_mapping'].data in (None, ''):
            return {}
        if not oidc.is_role_mapping(mapping):
            raise forms.ValidationError(_('Map every identity provider group to one Trustpoint role name.'))
        names = set(mapping.values())
        if BuiltinRole.SERVICE in names:
            raise forms.ValidationError(_('The Service Account role cannot be used for web sign-in.'))
        unknown = names - set(Group.objects.filter(name__in=names).values_list('name', flat=True))
        if unknown:
            raise forms.ValidationError(
                _('Unknown Trustpoint roles: %(roles)s.'), params={'roles': ', '.join(sorted(unknown))}
            )
        return mapping

    def clean_issuer(self) -> str:
        """Require an HTTPS issuer identifier and keep its exact value."""
        issuer = str(self.cleaned_data.get('issuer') or '').strip()
        if issuer and not issuer.startswith('https://'):
            raise forms.ValidationError(_('The issuer must be an HTTPS URL.'))
        return issuer

    def validate_emergency_account(self) -> bool:
        """Check the effective fallback under the lock shared with account updates."""
        if not oidc.sso_required_for_administrators(self.instance):
            return True
        if TrustpointUser.objects.filter(
            username=oidc.local_emergency_account(self.instance),
            is_active=True,
            is_superuser=True,
            account_type=TrustpointUser.AccountType.HUMAN,
        ).exists():
            return True
        self.add_error('local_emergency_account', _('The local emergency account must be an active human superuser.'))
        return False

    def clean(self) -> dict[str, Any]:
        """Require complete settings and verify the provider configuration before enabling."""
        cleaned = super().clean() or {}
        if (
            (self.initial.get('issuer') or self.initial.get('client_id'))
            and {'issuer', 'client_id'}.intersection(self.changed_data)
            and not {'client_secret', 'clear_client_secret'}.intersection(self.changed_data)
        ):
            self.add_error(
                'client_secret', _('Replace or clear the stored secret when changing the issuer or client ID.')
            )
        if cleaned.get('sync_mapped_role') and not cleaned.get('role_mapping'):
            self.add_error(
                'sync_mapped_role',
                _('Configure at least one group-to-role mapping before syncing the stored role.'),
            )
        if not cleaned.get('enabled'):
            if cleaned.get('require_sso_for_admins'):
                self.add_error('enabled', _('Enable single sign-on before requiring it for administrators.'))
            return cleaned
        missing = False
        for name in ('issuer', 'client_id', 'client_secret'):
            if not cleaned.get(name):
                self.add_error(name, _('This field is required when single sign-on is enabled.'))
                missing = True
        if 'openid' not in str(cleaned.get('scopes') or '').split():
            self.add_error('scopes', _('The openid scope is required.'))
            missing = True
        issuer = str(cleaned.get('issuer') or '')
        if issuer and not missing:
            try:
                oidc.discover(issuer)
            except oidc.OidcError as exc:
                self.add_error('issuer', str(exc))
        return cleaned


class ManagementCASelectionForm(forms.Form):
    """Validate the management CA selected for certificate authentication."""

    selected_ca_id = forms.IntegerField(min_value=1)
    certificate_profile = forms.ModelChoiceField(
        queryset=CertificateProfileModel.objects.filter(
            credential_type=CertificateProfileModel.ProfileCredentialType.APPLICATION,
        ).order_by('display_name', 'unique_name'),
        required=False,
        empty_label=_('Default (User Client Certificate)'),
        label=_('Default user certificate profile'),
        widget=forms.Select(attrs={'class': 'form-select'}),
        help_text=_(
            'Controls subject defaults, extensions, and validity. UID, serialNumber, and unstructuredName '
            'are always set from the user and certificate identifier. '
            'The key algorithm and size or curve match the issuing management CA.'
        ),
    )

    def clean_certificate_profile(self) -> CertificateProfileModel | None:
        """Persist the installed default when no explicit profile is selected."""
        return (
            self.cleaned_data['certificate_profile']
            or CertificateProfileModel.objects.filter(
                unique_name='user_client',
            ).first()
        )


class PasswordPolicyForm(forms.ModelForm[PasswordPolicy]):
    """Edit the policy used for password creation and changes."""

    common_password_list = forms.FileField(
        required=False,
        max_length=255,
        label=_('Upload a custom common-password list'),
        validators=[FileExtensionValidator(allowed_extensions=['txt', 'gz'])],
        widget=forms.FileInput(attrs={'accept': '.txt,.gz'}),
        help_text=_(
            'UTF-8 text or gzip, with one lowercase password per line. '
            'Maximum 10 MiB, including after decompression. '
            'Leave empty to keep the currently selected list.'
        ),
    )
    restore_default_list = forms.BooleanField(
        required=False,
        label=_('Restore Django default list'),
        help_text=_('Use the bundled Django list after saving. Other policy settings are preserved.'),
    )

    class Meta:
        """Editable policy fields; defaults and current values come from the model instance."""

        model = PasswordPolicy
        fields: ClassVar[tuple[str, ...]] = (
            'minimum_length',
            'prevent_password_reuse',
            'password_expiry_days',
            'user_similarity_enabled',
            'max_similarity',
            'reject_common_passwords',
            'common_password_list',
            'reject_numeric_passwords',
            'require_otp',
        )
        labels: ClassVar[dict[str, Any]] = {
            'minimum_length': _('Minimum password length'),
            'prevent_password_reuse': _('Prevent reuse of the previous password'),
            'password_expiry_days': _('Expire passwords after this many days'),
            'user_similarity_enabled': _('Reject passwords similar to user information'),
            'max_similarity': _('Maximum similarity'),
            'reject_common_passwords': _('Reject common passwords'),
            'reject_numeric_passwords': _('Reject entirely numeric passwords'),
        }
        widgets: ClassVar[dict[str, forms.Widget]] = {
            'minimum_length': forms.NumberInput(attrs={'min': 1}),
            'password_expiry_days': forms.NumberInput(attrs={'min': 1}),
            'max_similarity': forms.NumberInput(attrs={'min': '0.1', 'max': '1.0', 'step': '0.01'}),
            'require_otp': forms.CheckboxInput(attrs={'id': 'require-otp'}),
        }

    def clean_password_expiry_days(self) -> int | None:
        """Accept an empty value to represent no password expiry."""
        value = self.cleaned_data['password_expiry_days']
        return value or None

    def clean_common_password_list(self) -> UploadedFile[Any] | None:
        """Validate new uploads and rewind them for storage without modifying their contents."""
        upload = self.cleaned_data.get('common_password_list')
        if upload is None:
            return None

        if upload.size is not None and upload.size > MAX_PASSWORD_LIST_BYTES:
            raise ValidationError(_('The password list must not exceed 10 MiB.'), code='file_too_large')

        try:
            compressed = upload.read(2) == b'\x1f\x8b'
            upload.seek(0)
            if compressed:
                with gzip.GzipFile(fileobj=upload) as password_file:
                    content = password_file.read(MAX_PASSWORD_LIST_BYTES + 1)
            else:
                content = upload.read(MAX_PASSWORD_LIST_BYTES + 1)
        except (OSError, EOFError, zlib.error) as exc:
            raise ValidationError(_('The gzip password list could not be read.'), code='invalid_gzip') from exc
        finally:
            upload.seek(0)

        if len(content) > MAX_PASSWORD_LIST_BYTES:
            raise ValidationError(
                _('The password list must not exceed 10 MiB after decompression.'),
                code='file_too_large',
            )
        try:
            text = content.decode('utf-8')
        except UnicodeDecodeError as exc:
            raise ValidationError(
                _('The password list must contain UTF-8 text.'),
                code='invalid_encoding',
            ) from exc

        passwords = [line.strip() for line in text.split('\n') if line.strip()]
        if not passwords:
            raise ValidationError(_('The password list must contain at least one password.'), code='empty_list')
        if any(password != password.lower() or not password.isprintable() for password in passwords):
            raise ValidationError(
                _('Use one lowercase password per line, without control characters.'),
                code='invalid_password_list',
            )
        return cast('UploadedFile[Any]', upload)

    def clean(self) -> dict[str, Any]:
        """Reject selecting both a replacement upload and the default list."""
        cleaned = super().clean() or {}
        if cleaned.get('restore_default_list') and cleaned.get('common_password_list'):
            self.add_error(
                'common_password_list',
                _('Choose either an upload or restoring the Django default list.'),
            )
        return cleaned

    @override
    def save(self, commit: bool = True) -> PasswordPolicy:
        """Store validated uploads in the database, or clear them to restore Django's default."""
        policy = super().save(commit=False)
        upload = self.cleaned_data.get('common_password_list')
        if self.cleaned_data.get('restore_default_list'):
            policy.common_password_list_data = b''
            policy.common_password_list_name = ''
        elif upload is not None:
            upload.seek(0)
            policy.common_password_list_data = upload.read()
            policy.common_password_list_name = upload.name
            upload.seek(0)
        if commit:
            policy.save()
            self.save_m2m()
        return policy


class OrganizationForm(forms.ModelForm[OrganizationModel]):
    """Form for creating and updating organizations."""

    name = forms.CharField(max_length=100, required=False)
    organization = forms.CharField(max_length=255, label='Organization (O)')
    organization_unit = forms.CharField(max_length=255, label='Organization Unit (OU)', required=False)
    country = forms.CharField(max_length=2, label='Country (C)', required=False)
    state = forms.CharField(max_length=255, label='State/Province (ST)', required=False)
    locality = forms.CharField(max_length=255, label='Locality/City (L)', required=False)

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        """Initializes the OrganizationForm."""
        super().__init__(*args, **kwargs)

        self.helper = FormHelper()
        self.helper.form_tag = False

        self.helper.layout = Layout(
            HTML('<h2>General</h2><hr>'),
            Field('name'),
            HTML('<h2 class="mt-5">Certificate Attribute</h2><hr>'),
            Field('organization'),
            Field('organization_unit'),
            Field('country'),
            Field('state'),
            Field('locality'),
        )

    class Meta:
        """Metadata for the organization form."""

        model = OrganizationModel
        fields: ClassVar[tuple[str, ...]] = (
            'name',
            'organization',
            'organization_unit',
            'country',
            'state',
            'locality',
        )

    def clean(self) -> dict[str, Any]:
        """Normalize data before saving."""
        cleaned: dict[str, Any] = super().clean() or {}
        name = str(cleaned.get('name') or '').strip()
        organization = str(cleaned.get('organization') or '').strip()
        cleaned['name'] = name or organization
        cleaned['organization'] = organization
        return cleaned
