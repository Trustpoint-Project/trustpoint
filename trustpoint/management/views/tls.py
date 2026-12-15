# Copyright (c) 2025 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""TLS setting specific views."""

from __future__ import annotations

from copy import copy
from typing import TYPE_CHECKING, Any, ClassVar, cast

from django.contrib import messages
from django.core.exceptions import ObjectDoesNotExist, PermissionDenied, ValidationError
from django.db import transaction
from django.db.models import ProtectedError
from django.http import HttpResponseRedirect
from django.shortcuts import redirect
from django.urls import reverse, reverse_lazy
from django.utils.decorators import method_decorator
from django.utils.translation import gettext as _
from django.views.generic import FormView, TemplateView, View
from django_filters.rest_framework import DjangoFilterBackend
from drf_spectacular.utils import extend_schema, extend_schema_view
from rest_framework import filters, viewsets
from rest_framework.exceptions import ValidationError as ApiValidationError
from rest_framework.permissions import BasePermission

from management.forms import IPv4AddressForm, TlsAddFileImportPkcs12Form, TlsAddFileImportSeparateFilesForm
from management.management.commands.update_tls import Command as UpdateTlsCommand
from management.models import TlsSettings
from management.models.audit_log import AuditLog
from management.serializer.credential import CredentialSerializer
from management.views.tls_external_csr import TLS_CSR_SCOPE
from pki.models import CertificateModel, CredentialModel, GeneralNameIpAddress
from pki.models.truststore import ActiveTrustpointTlsServerCredentialModel
from setup_wizard.forms import StartupWizardTlsCertificateForm
from setup_wizard.tls_credential import TlsServerCredentialGenerator
from trustpoint.logger import LoggerMixin
from trustpoint.views.base import BulkDeleteView, UserPermissionRequiredMixin
from users.permissions import AppPermissions

if TYPE_CHECKING:
    from django.forms import Form
    from django.http import HttpRequest, HttpResponse
    from rest_framework.request import Request


class TlsSettingsContextMixin(UserPermissionRequiredMixin):
    """Mixin which adds data to the context for the TLS settings application."""

    permission_required = AppPermissions.MANAGE_TLS_WEBSERVER_CONFIGURATION
    page_category: str = 'management'
    page_name: str = 'tls'

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        """Add page_category and page_name to context."""
        context = cast('dict[str, Any]', super().get_context_data(**kwargs))  # type: ignore[misc]
        context['page_category'] = self.page_category
        context['page_name'] = self.page_name
        return context


class TlsView(LoggerMixin, TlsSettingsContextMixin, FormView[IPv4AddressForm]):
    """View to display certificate details, including Subject Alternative Name (SAN) and associated IP addresses."""

    template_name = 'management/tls.html'
    form_class = IPv4AddressForm
    success_url = reverse_lazy('management:tls')

    def get_form_kwargs(self) -> dict[str, Any]:
        """Pass additional arguments (e.g., SAN IPs) to the form."""
        kwargs = super().get_form_kwargs()

        try:
            network_settings = TlsSettings.objects.get(id=1)
            saved_ipv4_address = network_settings.ipv4_address
        except TlsSettings.DoesNotExist:
            saved_ipv4_address = None

        san_ips = self.get_san_ips()

        kwargs['data'] = self.request.POST or None
        kwargs['initial'] = {'ipv4_address': saved_ipv4_address or (san_ips[0] if san_ips else '')}
        kwargs['san_ips'] = san_ips
        return kwargs

    def get_context_data(self, **kwargs: dict[str, Any]) -> dict[str, Any]:
        """Add certificate information, including SAN data and issuer details, to the context for display."""
        context = super().get_context_data(**kwargs)

        try:
            active_credential = ActiveTrustpointTlsServerCredentialModel.objects.select_related('credential').get(id=1)
        except ActiveTrustpointTlsServerCredentialModel.DoesNotExist:
            active_credential = None

        certificate = None
        if active_credential and active_credential.credential:
            certificate = active_credential.credential.certificate

        san_ips = []
        san_dns_names = []
        issuer_details: dict[str, str | None] = {
            'country': None,
            'organization': None,
            'common_name': None,
        }

        if certificate and certificate.subject_alternative_name_extension:
            san_model = certificate.subject_alternative_name_extension.subject_alt_name

            if san_model:
                san_ips = [str(ip_entry.value) for ip_entry in san_model.ip_addresses.all()]
                san_dns_names = [dns_entry.value for dns_entry in san_model.dns_names.all()]

        if certificate and certificate.issuer.exists():
            issuer_mapping = {
                '2.5.4.6': 'country',
                '2.5.4.10': 'organization',
                '2.5.4.3': 'common_name',
            }

            for attribute in certificate.issuer.all():
                if attribute.oid in issuer_mapping:
                    field = issuer_mapping[attribute.oid]
                    issuer_details[field] = attribute.value

        tls_certificates = CertificateModel.objects.filter(
            credential__credential_type=CredentialModel.CredentialTypeChoice.TRUSTPOINT_TLS_SERVER
        )

        context.update(
            {
                'certificate': certificate,
                'san_ips': san_ips,
                'san_dns_names': san_dns_names,
                'issuer_details': issuer_details,
                'tls_certificates': tls_certificates,
                'pending_external_requests': CredentialModel.objects.filter(
                    credential_type=CredentialModel.CredentialTypeChoice.TRUSTPOINT_TLS_SERVER,
                    certificate__isnull=True,
                    managed_private_key__alias__startswith=f'{TLS_CSR_SCOPE}/',
                ).order_by('pk'),
                'tls_form': StartupWizardTlsCertificateForm(),
            }
        )

        return context

    def form_valid(self, form: IPv4AddressForm) -> HttpResponse:
        """Handle valid form submissions."""
        if not self.request.user.has_perm(AppPermissions.MANAGE_TLS_WEBSERVER_CONFIGURATION):
            raise PermissionDenied
        ipv4_address = form.cleaned_data.get('ipv4_address')
        TlsSettings.objects.update_or_create(
            id=1,
            defaults={'ipv4_address': ipv4_address},
        )
        messages.success(self.request, 'IPv4 address saved successfully.')
        return super().form_valid(form)

    def form_invalid(self, form: IPv4AddressForm) -> HttpResponse:
        """Handle invalid form submissions."""
        messages.error(self.request, 'Invalid IPv4 address selected.')
        return super().form_invalid(form)

    def get_san_ips(self) -> list[str]:
        """Fetches IPv4 addresses from the Subject Alternative Name (SAN) extension of the active TLS certificate.

        Returns:
            A list of IPv4 addresses (as strings) or an empty list if none are found.
        """
        try:
            try:
                active_credential = ActiveTrustpointTlsServerCredentialModel.objects.select_related('credential').get(
                    id=1
                )
            except ActiveTrustpointTlsServerCredentialModel.DoesNotExist:
                active_credential = None

            certificate = None
            if active_credential and active_credential.credential:
                certificate = active_credential.credential.certificate

            if not certificate or not certificate.subject_alternative_name_extension:
                return []

            san_model = certificate.subject_alternative_name_extension.subject_alt_name
            if not san_model:
                return []

            ipv4_addresses = GeneralNameIpAddress.objects.filter(
                general_names_set=san_model, ip_type=GeneralNameIpAddress.IpType.IPV4_ADDRESS
            ).values_list('value', flat=True)

            return list(ipv4_addresses)

        except ObjectDoesNotExist:
            return []


class TlsAddMethodSelectView(TlsSettingsContextMixin, TemplateView):
    """View to select the method to add a TLS Certificate."""

    template_name = 'management/tls/method_select.html'
    success_url = reverse_lazy('management:tls-add-method-select')


class GenerateTlsCertificateView(TlsSettingsContextMixin, LoggerMixin, FormView[StartupWizardTlsCertificateForm]):
    """View for generating TLS Server Credentials in the setup wizard.

    This view handles the generation of TLS Server Credentials. It provides a form for the
    user to input necessary information such as IP addresses and domain names, and
    processes the data to generate the required TLS certificates.

    Attributes:
        http_method_names (ClassVar[list[str]]): HTTP methods allowed for this view.
        template_name (str): Path to the template used for rendering the form.
        form_class (Form): The form class used to validate user input.
        success_url (str): The URL to redirect to upon successful credential generation.
    """

    http_method_names = ('get', 'post')
    template_name = 'management/tls/generate_tls.html'
    form_class = StartupWizardTlsCertificateForm
    success_url = reverse_lazy('management:tls')

    @transaction.atomic
    def form_valid(self, form: StartupWizardTlsCertificateForm) -> HttpResponse:
        """Handle a valid form submission for TLS Server Credential generation.

        Args:
            form: The validated form containing user input
                  for generating the TLS Server Credential.

        Returns:
            HttpResponseRedirect: Redirect to the success URL upon successful
                                  credential generation, or an error page if
                                  an exception occurs.

        Raises:
            TrustpointTlsServerCredentialError: If no TLS server credential is found.
            subprocess.CalledProcessError: If the associated shell script fails.
        """
        try:
            # Generate the TLS Server Credential
            cleaned_data = form.cleaned_data
            generator = TlsServerCredentialGenerator(
                ipv4_addresses=cleaned_data['ipv4_addresses'],
                ipv6_addresses=cleaned_data['ipv6_addresses'],
                domain_names=cleaned_data['domain_names'],
            )
            tls_server_credential = generator.generate_tls_server_credential()

            trustpoint_tls_server_credential = CredentialModel.save_credential_serializer(
                credential_serializer=tls_server_credential,
                credential_type=CredentialModel.CredentialTypeChoice.TRUSTPOINT_TLS_SERVER,
            )

            messages.success(self.request, _('TLS server credential generated. Activate it to install it.'))

            actor = self.request.user if self.request.user.is_authenticated else None
            AuditLog.create_entry(
                operation_type=AuditLog.OperationType.TLS_CERTIFICATE_CHANGED,
                target=trustpoint_tls_server_credential,
                target_display=f'TLS Credential: {trustpoint_tls_server_credential.pk} (generated)',
                actor=actor,
            )

            return super().form_valid(form)
        except Exception:
            err_msg = 'Error generating TLS Server Credential.'
            messages.add_message(self.request, messages.ERROR, err_msg)
            self.logger.exception(err_msg)
            return redirect('management:tls', permanent=False)


@method_decorator(transaction.atomic, name='dispatch')
class TlsAddFileImportPkcs12View(TlsSettingsContextMixin, FormView[TlsAddFileImportPkcs12Form], LoggerMixin):
    """View to import an TLS-Server Credential from a PKCS12 file."""

    template_name = 'management/tls/file_import.html'
    form_class = TlsAddFileImportPkcs12Form
    success_url = reverse_lazy('management:tls')

    def form_valid(self, form: TlsAddFileImportPkcs12Form) -> HttpResponse:
        """Handle the case where the form is valid."""
        self.logger.info('Successfully imported TLS-Server Credential from PKCS12 file')
        messages.success(
            self.request,
            _('Successfully added TLS-Server Credential.'),
        )
        credential = form.get_saved_credential()
        actor = self.request.user if self.request.user.is_authenticated else None
        AuditLog.create_entry(
            operation_type=AuditLog.OperationType.TLS_CERTIFICATE_CHANGED,
            target=credential,
            target_display=f'TLS Credential: {credential.pk} (PKCS12 import)',
            actor=actor,
        )
        return super().form_valid(form)


@method_decorator(transaction.atomic, name='dispatch')
class TlsAddFileImportSeparateFilesView(
    TlsSettingsContextMixin, FormView[TlsAddFileImportSeparateFilesForm], LoggerMixin
):
    """View to import an Issuing CA from separate PEM files."""

    template_name = 'management/tls/file_import.html'
    form_class = TlsAddFileImportSeparateFilesForm
    success_url = reverse_lazy('management:tls')

    def form_valid(self, form: TlsAddFileImportSeparateFilesForm) -> HttpResponse:
        """Handle the case where the form is valid."""
        self.logger.info('Successfully imported TLS-Server Credential from separate PEM files')
        messages.success(
            self.request,
            _('Successfully added TLS-Server Credential.'),
        )
        credential = form.get_saved_credential()
        actor = self.request.user if self.request.user.is_authenticated else None
        AuditLog.create_entry(
            operation_type=AuditLog.OperationType.TLS_CERTIFICATE_CHANGED,
            target=credential,
            target_display=f'TLS Credential: {credential.pk} (PEM import)',
            actor=actor,
        )
        return super().form_valid(form)


class TlsBulkDeleteConfirmView(TlsSettingsContextMixin, BulkDeleteView):
    """View to confirm the deletion of multiple TLS certificates."""

    model = CertificateModel
    success_url = reverse_lazy('management:tls')
    ignore_url = reverse_lazy('management:tls')
    template_name = 'management/tls/confirm_delete.html'
    context_object_name = 'certificates'

    def get(self, request: HttpRequest, *args: Any, **kwargs: Any) -> HttpResponse:
        """Handle GET requests."""
        queryset = self.get_queryset()
        if not queryset.exists():
            messages.error(request, _('No TLs certificates selected for deletion.'))
            return HttpResponseRedirect(self.success_url)
        return super().get(request, *args, **kwargs)

    def get_queryset(self) -> Any:
        """Limit selected certificate IDs to webserver TLS credentials."""
        return (
            super()
            .get_queryset()
            .filter(
                credential_set__credential_type=CredentialModel.CredentialTypeChoice.TRUSTPOINT_TLS_SERVER,
            )
            .distinct()
        )

    @transaction.atomic
    def form_valid(self, _form: Form) -> HttpResponse:
        """Attempt to delete tls certificates if the form is valid."""
        if not self.request.user.has_perm(AppPermissions.MANAGE_TLS_WEBSERVER_CONFIGURATION):
            raise PermissionDenied
        queryset = self.get_queryset()
        try:
            active_credential = ActiveTrustpointTlsServerCredentialModel.objects.select_for_update().get(id=1)
        except ActiveTrustpointTlsServerCredentialModel.DoesNotExist:
            active_credential = None
        if active_credential and active_credential.credential and (cert := active_credential.credential.certificate):
            cert_ids = list(queryset.values_list('id', flat=True))
            active_id = cert.id
            if active_id in cert_ids:
                cert_ids.remove(active_id)
                queryset = queryset.exclude(id=active_id)
                messages.warning(self.request, _('Cannot delete the active TLS certificate.'))
                if len(cert_ids) == 0:
                    return redirect(self.get_success_url())
        try:
            certs_to_delete = list(queryset)
            queryset = CertificateModel.objects.filter(pk__in=[cert.pk for cert in certs_to_delete])
            with transaction.atomic():
                # Delete all related credentials first
                CredentialModel.objects.filter(
                    certificate__in=queryset,
                    credential_type=CredentialModel.CredentialTypeChoice.TRUSTPOINT_TLS_SERVER,
                ).delete()
                # Delete certificates
                delete_count = queryset.count()
                queryset.delete()
        except ProtectedError:
            messages.error(
                self.request, _('Cannot delete the TLS certificate(s) because they are referenced by other objects.')
            )
            return HttpResponseRedirect(self.success_url)
        except ValidationError as exc:
            messages.error(self.request, exc.message)
            return HttpResponseRedirect(self.success_url)

        actor = self.request.user if self.request.user.is_authenticated else None
        for cert in certs_to_delete:
            AuditLog.create_entry(
                operation_type=AuditLog.OperationType.TLS_CERTIFICATE_DELETED,
                target=cert,
                target_display=f'TLS Certificate: {cert.common_name or cert.pk}',
                actor=actor,
            )

        messages.success(self.request, _('Successfully deleted {count} TLS certificate(s).').format(count=delete_count))

        return redirect(self.get_success_url())


class ActivateTlsServerView(View, LoggerMixin):
    """Activate a TLS server certificate."""

    def post(self, request: HttpRequest, *args: Any, **kwargs: dict[str, Any]) -> HttpResponse:
        """Handle a valid form submission for TLS Server Credential activation."""
        del args
        if not request.user.has_perm(AppPermissions.MANAGE_TLS_WEBSERVER_CONFIGURATION):
            raise PermissionDenied
        cert_id: int = kwargs['pk']  # type: ignore[assignment]
        self.logger.info('Activating TLS certificate with ID: %s', cert_id)
        try:
            tls_certificate = CredentialModel.objects.get(
                certificate__id=cert_id,
                credential_type=CredentialModel.CredentialTypeChoice.TRUSTPOINT_TLS_SERVER,
            )
            if tls_certificate.certificate_or_error.certificate_status != CertificateModel.CertificateStatus.OK:
                messages.error(request, _('Select a TLS certificate that is currently valid.'))
                return redirect(reverse('management:tls'))
            self.logger.info('Found TLS credential: %s', tls_certificate.id)

            with transaction.atomic():
                active_tls, _created = (
                    ActiveTrustpointTlsServerCredentialModel.objects.select_for_update().get_or_create(id=1)
                )
                active_tls.credential = tls_certificate
                active_tls.save()
                UpdateTlsCommand().handle()
            if tls_certificate.certificate is None:
                self.logger.error('TLS certificate has no certificate model')
                messages.error(request, 'TLS certificate has no certificate model')
                return redirect(reverse('management:tls'))
            self.logger.info(
                'Activated TLS credential: %s, certificate: %s', tls_certificate.id, tls_certificate.certificate.id
            )
            messages.success(request, 'TLS Server certificate activated successfully')
        except (CredentialModel.DoesNotExist, ValidationError):
            self.logger.exception('Failed to activate TLS certificate')
            messages.error(request, 'Failed to activate TLS certificate')
        except Exception:
            self.logger.exception('Unexpected error activating TLS certificate')
            messages.error(request, 'An unexpected error occurred while activating TLS certificate')
        return redirect(reverse('management:tls'))


class CanManageTls(BasePermission):
    """Allow only users permitted to manage TLS certificates."""

    def has_permission(self, request: Request, _view: Any) -> bool:
        """Check if the user has permission to manage TLS certificates."""
        return bool(
            request.user
            and request.user.is_authenticated
            and request.user.has_perm(AppPermissions.MANAGE_TLS_WEBSERVER_CONFIGURATION)
        )


@extend_schema(tags=['Tls'])
@extend_schema_view(
    list=extend_schema(description='Retrieve a list of all TLS Certificates.'),
    retrieve=extend_schema(description='Retrieve a single TLS Certificate by id.'),
    create=extend_schema(description='Create a TLS Certificate.'),
    update=extend_schema(description='Update an existing TLS Certificate.'),
    partial_update=extend_schema(description='Partially update an existing TLS Certificate.'),
    destroy=extend_schema(description='Delete a TLS Certificate.'),
)
class TlsViewSet(viewsets.ModelViewSet[Any]):
    """ViewSet for managing Backup instances.

    Supports standard CRUD operations such as list, retrieve,
    create, update, and delete.
    """

    queryset = CredentialModel.objects.filter(
        credential_type=CredentialModel.CredentialTypeChoice.TRUSTPOINT_TLS_SERVER,
    ).order_by('-created_at')
    serializer_class = CredentialSerializer
    permission_classes = (CanManageTls,)
    filter_backends = (DjangoFilterBackend, filters.SearchFilter, filters.OrderingFilter)
    filterset_fields: ClassVar = ['credential_type']
    search_fields: ClassVar = ['certificate__common_name']
    ordering_fields: ClassVar = ['created_at']

    @transaction.atomic
    def perform_create(self, serializer: Any) -> None:
        """Keep API-created credentials scoped to webserver TLS and audited."""
        credential = serializer.save(credential_type=CredentialModel.CredentialTypeChoice.TRUSTPOINT_TLS_SERVER)
        actor = self.request.user if self.request.user.is_authenticated else None
        AuditLog.create_entry(
            operation_type=AuditLog.OperationType.TLS_CERTIFICATE_CHANGED,
            target=credential,
            target_display=f'TLS Credential: {credential.pk} (API create)',
            actor=actor,
        )

    @transaction.atomic
    def perform_destroy(self, instance: CredentialModel) -> None:
        """Keep the active webserver credential, including during concurrent activation."""
        active = ActiveTrustpointTlsServerCredentialModel.objects.select_for_update().filter(id=1).first()
        if active is not None and active.credential_id == instance.pk:
            message = 'Cannot delete the active TLS credential.'
            raise ApiValidationError(message)
        target = copy(instance)
        certificate = instance.certificate
        display = f'TLS Credential: {instance.pk} (API delete)'
        actor = self.request.user if self.request.user.is_authenticated else None
        instance.delete()
        if certificate is not None and not certificate.credential_set.exists():
            try:
                certificate.delete()
            except ProtectedError as exc:
                message = 'Cannot delete the TLS certificate because it is referenced by other objects.'
                raise ApiValidationError(message) from exc
        AuditLog.create_entry(
            operation_type=AuditLog.OperationType.TLS_CERTIFICATE_DELETED,
            target=target,
            target_display=display,
            actor=actor,
        )
