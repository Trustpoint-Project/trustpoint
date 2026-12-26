# Copyright (c) 2024 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""CRL views for the PKI application."""

import binascii
from typing import Any, cast

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from django import forms
from django.contrib import messages
from django.core.exceptions import ValidationError
from django.core.paginator import Paginator
from django.db.models import ProtectedError, QuerySet
from django.forms import Form
from django.http import Http404, HttpRequest, HttpResponse, HttpResponseRedirect
from django.urls import reverse_lazy
from django.utils.decorators import method_decorator
from django.utils.translation import gettext as _
from django.views.decorators.vary import vary_on_headers
from django.views.generic import ListView
from django.views.generic.detail import DetailView
from django.views.generic.edit import FormView

from pki.filters import CrlFilter
from pki.models import CaModel, CertificateModel, CrlModel
from pki.services.credential_upload import (
    CredentialFileKind,
    CredentialUploadError,
    CredentialUploadErrorCode,
    read_credential_upload,
)
from pki.util.crl import crl_to_pkcs7_der, crl_to_pkcs7_pem
from shared.exports import ExportConfig, ExportMixin
from trustpoint.settings import UIConfig
from trustpoint.views.base import BulkDeleteView, ContextDataMixin, UserPermissionRequiredMixin
from users.permissions import AppPermissions

CRL_SERIAL_LOOKUP_BATCH_SIZE = 5000


class CrlContextMixin(ContextDataMixin):
    """Mixin which adds context_data for the PKI -> CRLs pages."""

    context_page_category = 'pki'
    context_page_name = 'crls'


class CrlTableView(UserPermissionRequiredMixin, ExportMixin, CrlContextMixin, ListView[CrlModel]):
    """Table view for all CRLs."""

    permission_required = AppPermissions.MANAGE_CAS
    model = CrlModel
    template_name = 'pki/crls/crls.html'
    context_object_name = 'crls'
    paginate_by = UIConfig.paginate_by
    filterset_class = CrlFilter

    def get_export_config(self) -> ExportConfig:
        """Return the CSV export configuration for the CRLs table."""
        return ExportConfig.from_model(
            CrlModel,
            include=['crl_number', 'ca', 'this_update', 'next_update', 'is_active'],
            labels={
                'this_update': _('This Update'),
                'next_update': _('Next Update'),
                'is_active': _('Active'),
            },
            filename='crls',
        )

    def apply_filters(self, qs: QuerySet[CrlModel]) -> QuerySet[CrlModel]:
        """Apply the CrlFilter to the given queryset."""
        self.filterset = CrlFilter(self.request.GET, queryset=qs)
        return cast('QuerySet[CrlModel]', self.filterset.qs)

    def get_queryset(self) -> QuerySet[CrlModel]:
        """Return CRL models with related CA information, respecting active filters."""
        base_qs = super().get_queryset().select_related('ca').order_by('-this_update')
        return self.apply_filters(base_qs)

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        """Add filter state to the context."""
        context = super().get_context_data(**kwargs)
        context['filter'] = getattr(self, 'filterset', None)
        context['filters_active'] = any(
            self.request.GET.get(k) for k in ('ca', 'is_active', 'this_update_from', 'this_update_to')
        )
        return context


class CrlBulkDeleteConfirmView(UserPermissionRequiredMixin, BulkDeleteView):
    """View to confirm the deletion of multiple CRLs."""

    permission_required = AppPermissions.MANAGE_CAS
    model = CrlModel
    success_url = reverse_lazy('pki:crls')
    ignore_url = reverse_lazy('pki:crls')
    template_name = 'pki/crls/confirm_delete.html'
    context_object_name = 'crls'

    def get(self, request: HttpRequest, *args: Any, **kwargs: Any) -> HttpResponse:
        """Handle GET requests."""
        queryset = self.get_queryset()
        if not queryset.exists():
            messages.error(request, _('No CRLs selected for deletion.'))
            return HttpResponseRedirect(self.success_url)
        return super().get(request, *args, **kwargs)

    def form_valid(self, form: Form) -> HttpResponse:
        """Delete the selected CRLs on valid form."""
        queryset = self.get_queryset()
        deleted_count = queryset.count() if queryset else 0

        try:
            response = super().form_valid(form)
        except ProtectedError:
            messages.error(
                self.request,
                _('Cannot delete the selected CRL(s) because they are referenced by other objects.'),
            )
            return HttpResponseRedirect(self.success_url)
        except ValidationError as exc:
            messages.error(self.request, exc.message)
            return HttpResponseRedirect(self.success_url)

        messages.success(self.request, _('Successfully deleted {count} CRL(s).').format(count=deleted_count))

        return response


class CrlObjectMixin(DetailView[CrlModel]):
    """Resolve a CRL primary key, falling back to a CA's active CRL."""

    def get_queryset(self) -> QuerySet[CrlModel]:
        """Return all CRL models with related CA information."""
        return super().get_queryset().select_related('ca')

    def get_object(self, queryset: QuerySet[CrlModel] | None = None) -> CrlModel:
        """Get the CRL object, handling both CRL primary keys and CA primary keys."""
        if queryset is None:
            queryset = self.get_queryset()

        pk = self.kwargs.get('pk')
        if pk is None:
            raise Http404

        try:
            return queryset.get(pk=pk)
        except CrlModel.DoesNotExist:
            pass

        try:
            ca = CaModel.objects.get(pk=pk)
            active_crl = ca.get_active_crl()
            if active_crl:
                return active_crl
        except (CaModel.DoesNotExist, AttributeError):
            pass

        raise Http404


class CrlDownloadView(UserPermissionRequiredMixin, CrlContextMixin, CrlObjectMixin):
    """View for downloading a single CRL."""

    permission_required = AppPermissions.MANAGE_CAS
    model = CrlModel
    success_url = reverse_lazy('pki:crls')
    ignore_url = reverse_lazy('pki:crls')
    template_name = 'pki/crls/download.html'
    context_object_name = 'crl'

    def get(
        self,
        request: HttpRequest,
        pk: str | None = None,
        file_format: str | None = None,
        *args: tuple[Any],
        **kwargs: dict[str, Any],
    ) -> HttpResponse:
        """HTTP GET Method.

        If only the CRL primary key are passed in the url, the download summary will be displayed.
        If value for file_format is also provided, a file download will be performed.

        Args:
            request: The HttpRequest object.
            pk: A string containing the CRL primary key.
            file_format: The format of the CRL to download.
            *args: Positional arguments.
            **kwargs: Keyword arguments.

        Returns:
            HttpResponse: The HTTP response with either the download summary or a file download.

        Raises:
            Http404
        """
        if not pk:
            raise Http404

        if file_format is None:
            return super().get(request, *args, **kwargs)

        crl_model = self.get_object()

        if file_format == 'pem':
            file_bytes = crl_model.crl_pem.encode()
            mime_type = 'application/x-pem-file'
            file_extension = '.crl'
        elif file_format == 'der':
            pem_lines = [
                line.strip() for line in crl_model.crl_pem.splitlines() if line and not line.startswith('-----')
            ]
            b64data = ''.join(pem_lines)
            try:
                file_bytes = binascii.a2b_base64(b64data)
                mime_type = 'application/pkix-crl'
                file_extension = '.crl.der'
            except (binascii.Error, ValueError) as exc:
                messages.error(
                    request,
                    _('Failed to convert CRL to DER: %s') % str(exc),
                )
                return HttpResponseRedirect(self.success_url)
        elif file_format in ['pkcs7_pem', 'pkcs7_der']:
            crypto_crl = crl_model.get_crl_as_crypto()
            if file_format == 'pkcs7_pem':
                file_bytes = crl_to_pkcs7_pem(crypto_crl)
                mime_type = 'application/x-pem-file'
                file_extension = '.p7c'
            else:
                file_bytes = crl_to_pkcs7_der(crypto_crl)
                mime_type = 'application/pkcs7-mime'
                file_extension = '.p7c.der'
        else:
            raise Http404

        ca_name = crl_model.ca.unique_name if crl_model.ca else 'no_ca'
        ca_name_safe = ''.join(c if c.isalnum() or c in '._-' else '_' for c in ca_name)
        if crl_model.crl_number:
            file_name = f'{ca_name_safe}_crl_{crl_model.crl_number}{file_extension}'
        else:
            file_name = f'{ca_name_safe}_crl{file_extension}'

        response = HttpResponse(file_bytes, content_type=mime_type)
        response['Content-Disposition'] = f'attachment; filename="{file_name}"'

        return response


@method_decorator(vary_on_headers('X-Topology-Check', 'X-Topology-Read'), name='dispatch')
class CrlDetailView(UserPermissionRequiredMixin, CrlContextMixin, CrlObjectMixin):
    """Detail view for a single CRL."""

    permission_required = AppPermissions.MANAGE_CAS
    model = CrlModel
    success_url = reverse_lazy('pki:crls')
    ignore_url = reverse_lazy('pki:crls')
    template_name = 'pki/crls/details.html'
    context_object_name = 'crl'

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        """Add additional context data for the CRL detail view."""
        context = super().get_context_data(**kwargs)
        crl = context['crl']

        crypto_crl = crl.get_crl_as_crypto()

        # Extract issuer information for display
        issuer_rdns = crypto_crl.issuer
        issuer_parts = []
        for rdn in issuer_rdns:
            oid_name = getattr(rdn.oid, '_name', str(rdn.oid))
            issuer_parts.append(f'{oid_name}={rdn.value}')
        context['crl_issuer'] = ', '.join(issuer_parts)

        revoked_entries = list(crypto_crl)
        paginator = Paginator(revoked_entries, UIConfig.paginate_by)
        page_obj = paginator.get_page(self.request.GET.get('page'))
        page_entries = list(page_obj.object_list)
        serial_numbers = [f'{revoked_cert.serial_number:x}'.upper() for revoked_cert in page_entries]

        certificates_by_serial = {}
        if serial_numbers:
            # Only look up certificates for the entries on the current page.
            issuer_kwargs: dict[str, Any] = {}
            ca_certificate = crl.ca.ca_certificate_model if crl.ca is not None else None
            if ca_certificate is not None:
                issuer_kwargs['issuer_id'] = ca_certificate
            for start in range(0, len(serial_numbers), CRL_SERIAL_LOOKUP_BATCH_SIZE):
                batch = serial_numbers[start : start + CRL_SERIAL_LOOKUP_BATCH_SIZE]
                certificates = CertificateModel.objects.filter(serial_number__in=batch, **issuer_kwargs)
                certificates_by_serial.update({cert.serial_number: cert.id for cert in certificates})

        revoked_certs = []
        for revoked_cert in page_entries:
            serial_hex = f'{revoked_cert.serial_number:x}'.upper()
            revoked_certs.append(
                {
                    'serial_number': revoked_cert.serial_number,
                    'serial_number_hex': serial_hex,
                    'revocation_date': revoked_cert.revocation_date_utc,
                    'reason': getattr(revoked_cert, 'reason', None),
                    'certificate_id': certificates_by_serial.get(serial_hex),
                }
            )
        context['revoked_certificates'] = revoked_certs
        context['revoked_certificates_total'] = paginator.count
        context['page_obj'] = page_obj
        context['is_paginated'] = page_obj.has_other_pages()

        extensions = [
            {
                'oid': ext.oid.dotted_string,
                'name': getattr(ext.oid, '_name', str(ext.oid)),
                'critical': ext.critical,
                'value': ext.value,
            }
            for ext in crypto_crl.extensions
        ]
        context['extensions'] = extensions

        return context


class CrlImportForm(forms.Form):
    """Form for importing CRLs."""

    crl_file = forms.FileField(
        label=_('CRL File'),
        help_text=_('Select the CRL file to import (PEM or DER format)'),
        required=True,
    )

    ca: forms.ModelChoiceField[CaModel] = forms.ModelChoiceField(
        label=_('Certificate Authority'),
        queryset=None,  # Will be set in __init__
        help_text=_('Select the CA that issued this CRL (optional)'),
        required=False,
    )

    set_active = forms.BooleanField(
        label=_('Set as Active CRL'),
        initial=True,
        required=False,
        help_text=_('Make this the active CRL for the selected CA (only applies when a CA is selected)'),
    )

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        """Initialize the form."""
        super().__init__(*args, **kwargs)
        ca_field = self.fields['ca']
        if isinstance(ca_field, forms.ModelChoiceField):
            ca_field.queryset = CaModel.objects.all().order_by('unique_name')
            ca_field.label_from_instance = lambda obj: obj.common_name  # type: ignore[method-assign]


class CrlImportView(UserPermissionRequiredMixin, CrlContextMixin, FormView[CrlImportForm]):
    """View for importing CRLs."""

    permission_required = AppPermissions.MANAGE_CAS
    form_class = CrlImportForm
    template_name = 'pki/crls/import.html'
    success_url = reverse_lazy('pki:crls')

    def form_valid(self, form: CrlImportForm) -> HttpResponse:
        """Handle valid form submission."""
        crl_file = form.cleaned_data['crl_file']
        ca: CaModel | None = form.cleaned_data['ca']
        set_active = form.cleaned_data['set_active']

        try:
            try:
                file_content = read_credential_upload(crl_file, kind=CredentialFileKind.CRL)
            except CredentialUploadError as exc:
                if exc.code == CredentialUploadErrorCode.TOO_LARGE:
                    raise ValidationError(_('The CRL file is too large.')) from exc
                raise ValidationError(_('Unable to read the CRL file.')) from exc

            crl_pem = self._convert_to_pem(file_content)

            CrlModel.create_from_pem(
                ca=ca,
                crl_pem=crl_pem,
                set_active=set_active and ca is not None,
            )

            if ca is not None:
                messages.success(self.request, _('Successfully imported CRL for CA %(ca)s.') % {'ca': ca.unique_name})
            else:
                messages.success(self.request, _('Successfully imported CRL with no associated CA.'))

        except ValidationError as exc:
            messages.error(self.request, str(exc))
            return self.form_invalid(form)
        except (ValueError, UnicodeDecodeError) as exc:
            messages.error(self.request, _('Failed to import CRL: %(error)s') % {'error': str(exc)})
            return self.form_invalid(form)

        return super().form_valid(form)

    def _convert_to_pem(self, file_content: bytes) -> str:
        """Convert file content to PEM format by automatically detecting the format.

        Args:
            file_content: The raw file content as bytes

        Returns:
            str: The CRL in PEM format

        Raises:
            ValidationError: If the conversion fails for all supported formats
        """
        # List of conversion functions to try in order
        converters = [
            self._try_pem,
            self._try_der,
        ]

        for converter in converters:
            try:
                return converter(file_content)
            except (ValueError, UnicodeDecodeError):
                continue

        raise ValidationError(_('Unable to parse CRL. The file may be corrupted or in an unsupported format.'))

    def _try_pem(self, file_content: bytes) -> str:
        """Try to load as PEM format."""
        pem_str = file_content.decode('utf-8')
        x509.load_pem_x509_crl(pem_str.encode())
        return pem_str

    def _try_der(self, file_content: bytes) -> str:
        """Try to load as DER format."""
        crl = x509.load_der_x509_crl(file_content)
        return crl.public_bytes(serialization.Encoding.PEM).decode('utf-8')
