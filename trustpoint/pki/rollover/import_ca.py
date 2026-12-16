# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Import CA rollover strategy — provisions the new CA by file upload."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from django import forms
from django.utils.translation import gettext_lazy as _

from crypto.application.service import TrustpointCryptoBackend
from crypto.domain.errors import ProviderConfigurationError
from pki.forms.credentials import encode_credential_password, read_pkcs12_upload
from pki.forms.issuing_cas import (
    IssuingCaAddFileImportSeparateFilesForm,
    IssuingCaImportMixin,
)
from pki.models.ca_rollover import CaRolloverStrategyType
from pki.rollover.base import RolloverStrategy
from pki.rollover.registry import rollover_registry
from pki.services.credential_upload import parse_pkcs12
from trustpoint.logger import LoggerMixin

if TYPE_CHECKING:
    from collections.abc import Mapping

    from django.core.files.uploadedfile import UploadedFile
    from django.utils.datastructures import MultiValueDict

    from pki.models import CaModel


class ImportCaRolloverForm(IssuingCaImportMixin, LoggerMixin, forms.Form):
    """Form for importing a new Issuing CA from a PKCS#12 file during rollover."""

    unique_name = forms.CharField(
        max_length=256,
        label=_('[Optional] Unique Name for new CA'),
        widget=forms.TextInput(attrs={'autocomplete': 'nope', 'class': 'form-control'}),
        required=False,
    )

    pkcs12_file = forms.FileField(
        label=_('PKCS#12 File (.p12, .pfx)'),
        required=True,
        widget=forms.ClearableFileInput(attrs={'class': 'form-control'}),
    )

    pkcs12_password = forms.CharField(
        widget=forms.PasswordInput(attrs={'autocomplete': 'one-time-code', 'class': 'form-control'}),
        label=_('[Optional] PKCS#12 password'),
        required=False,
    )

    transition_scheduled_at = forms.DateTimeField(
        required=False,
        label=_('Scheduled Transition Time'),
        help_text=_('Optional. When the rollover should automatically move from Preparation to Transition phase.'),
        widget=forms.DateTimeInput(attrs={'type': 'datetime-local', 'class': 'form-control'}),
    )

    notes = forms.CharField(
        required=False,
        label=_('Notes'),
        help_text=_('Optional notes for audit purposes.'),
        widget=forms.Textarea(attrs={'class': 'form-control', 'rows': 3}),
    )

    def clean(self) -> dict[str, Any] | None:
        """Validate the replacement CA without importing its private key."""
        cleaned_data = super().clean()
        if self.errors or not cleaned_data:
            return cleaned_data

        pkcs12_file = cleaned_data.get('pkcs12_file')
        pkcs12_password = cleaned_data.get('pkcs12_password')

        pkcs12_raw = read_pkcs12_upload(
            pkcs12_file,
            missing_message=_('PKCS#12 file is required.'),
            read_message=_('Failed to read the uploaded file.'),
            read_error_code=None,
        )
        password_bytes = encode_credential_password(pkcs12_password, pkcs12=True)
        try:
            credential_serializer = parse_pkcs12(pkcs12_raw, password_bytes)
        except ValueError as exc:
            msg = _('Failed to parse the PKCS#12 file. Wrong password or corrupted file.')
            raise forms.ValidationError(msg) from exc

        cert_crypto = credential_serializer.certificate
        if cert_crypto is None:
            self._raise_validation_error('Certificate is missing from the PKCS#12 file.')

        pk = credential_serializer.private_key
        if pk is None:
            self._raise_validation_error('Private key is missing from the PKCS#12 file.')

        if pk.public_key() != cert_crypto.public_key():
            self._raise_validation_error('The private key does not match the certificate.')

        self._validate_ca_certificate(cert_crypto)
        self._check_duplicate_issuing_ca(cert_crypto)

        chain = list(credential_serializer.additional_certificates or [])
        self._verify_ca_cert_with_chain(cert_crypto, chain)

        cleaned_data.update(credential_serializer=credential_serializer)
        return cleaned_data

    def save(self) -> CaModel:
        """Import the validated key and certificate after the rollover lock is held."""
        serializer = self.cleaned_data['credential_serializer']
        try:
            self._new_issuing_ca = self._create_protected_import_issuing_ca(
                unique_name=self.cleaned_data.get('unique_name') or None,
                cert=serializer.certificate,
                credential_serializer=serializer,
                chain=list(serializer.additional_certificates or []),
                backend_class=TrustpointCryptoBackend,
            )
        except ProviderConfigurationError as exc:
            self._raise_validation_error(str(exc))
        return self._new_issuing_ca

    @property
    def new_issuing_ca(self) -> CaModel:
        """Return the newly created CaModel after successful validation."""
        return self._new_issuing_ca


class SeparateFilesCaRolloverForm(IssuingCaAddFileImportSeparateFilesForm):
    """Reuse the normal separate-file import validation for rollover."""

    transition_scheduled_at = forms.DateTimeField(
        required=False,
        label=_('Scheduled Transition Time'),
        widget=forms.DateTimeInput(attrs={'type': 'datetime-local', 'class': 'form-control'}),
    )
    notes = forms.CharField(required=False, label=_('Notes'), widget=forms.Textarea(attrs={'rows': 3}))

    def _finalize_issuing_ca_creation(self, *args: Any, **kwargs: Any) -> CaModel:
        issuing_ca = super()._finalize_issuing_ca_creation(*args, **kwargs)
        self._new_issuing_ca = issuing_ca
        return issuing_ca

    @property
    def new_issuing_ca(self) -> CaModel:
        """Return the CA created by the shared import implementation."""
        return self._new_issuing_ca


class ImportCaRolloverStrategy(RolloverStrategy):
    """Rollover strategy: import a new Issuing CA from a PKCS#12 file."""

    @property
    def strategy_type(self) -> CaRolloverStrategyType:
        """Return the strategy type identifier."""
        return CaRolloverStrategyType.IMPORT_CA

    @property
    def display_name(self) -> str:
        """Return a human-readable strategy name."""
        return str(_('Import new Issuing CA from file'))

    def get_plan_form(
        self,
        old_ca: CaModel,  # noqa: ARG002
        data: Mapping[str, object] | None = None,
        files: MultiValueDict[str, UploadedFile[Any]] | None = None,
    ) -> ImportCaRolloverForm:
        """Return the PKCS#12 import form."""
        return ImportCaRolloverForm(data=data, files=files)

    def create_new_ca(self, form: forms.Form, old_ca: CaModel) -> CaModel | None:
        """Import the replacement CA inside the locked rollover transaction."""
        _ = old_ca
        if not isinstance(form, (ImportCaRolloverForm, SeparateFilesCaRolloverForm)):
            msg = 'Expected ImportCaRolloverForm or SeparateFilesCaRolloverForm instance.'
            raise TypeError(msg)
        return form.save()

    def get_template_name(self) -> str:
        """Return the template for import-specific form fields."""
        return 'pki/issuing_cas/includes/rollover_import_ca_fields.html'


rollover_registry.register(ImportCaRolloverStrategy())
