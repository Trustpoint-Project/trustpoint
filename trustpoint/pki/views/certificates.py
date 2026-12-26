# Copyright (c) 2024 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""This module contains all views concerning the PKI -> Certificates section."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, cast
from urllib.parse import urlencode

from django.core.exceptions import FieldError
from django.db import transaction
from django.db.models import Case, IntegerField, Model, QuerySet, Value, When
from django.http import Http404, HttpRequest, HttpResponse, HttpResponseRedirect
from django.shortcuts import get_object_or_404
from django.urls import reverse_lazy
from django.utils import timezone
from django.utils.decorators import method_decorator
from django.utils.http import content_disposition_header
from django.views.decorators.vary import vary_on_headers
from django.views.generic.base import RedirectView
from django.views.generic.detail import DetailView
from django.views.generic.list import ListView
from django_filters.rest_framework import DjangoFilterBackend
from drf_spectacular.types import OpenApiTypes
from drf_spectacular.utils import extend_schema, extend_schema_view
from rest_framework import filters, mixins, status, viewsets
from rest_framework.decorators import action
from rest_framework.exceptions import NotFound, PermissionDenied, ValidationError
from rest_framework.pagination import PageNumberPagination
from rest_framework.permissions import BasePermission
from rest_framework.response import Response
from trustpoint_core.archiver import ArchiveFormat, Archiver
from trustpoint_core.oid import NameOid
from trustpoint_core.serializer import CertificateCollectionSerializer, CertificateFormat

from management.models import AuditLog
from pki.filters import CertificateApiFilter, CertificateFilter
from pki.models import CertificateModel
from pki.models.truststore import ActiveTrustpointTlsServerCredentialModel
from pki.serializer.certificate import (
    CertificateArchiveSerializer,
    CertificateDetailSerializer,
    CertificateDownloadSerializer,
    CertificateSerializer,
    CertificateSummarySerializer,
)
from pki.services.certificate_download import certificate_chain, certificate_filename
from pki.services.certificate_health import certificate_health_conditions
from shared.exports import ExportColumn, ExportConfig, ExportMixin
from trustpoint.page_context import (
    PKI_PAGE_CATEGORY,
    PKI_PAGE_CERTIFICATES_SUBCATEGORY,
    PageContextMixin,
)
from trustpoint.settings import UIConfig
from trustpoint.views.base import (
    PrimaryKeyListFromPrimaryKeyString,
    SortableTableMixin,
    UserPermissionRequiredMixin,
    safe_sort_param,
)
from users.permissions import AppPermissions

if TYPE_CHECKING:
    from typing import ClassVar

    from rest_framework.request import Request


class CanViewCertificates(BasePermission):
    """Allow certificate inventory access only to principals with a PKI/device permission."""

    VIEW_PERMISSIONS = (
        AppPermissions.ISSUE_CERTIFICATES,
        AppPermissions.REVOKE_CERTIFICATES,
        AppPermissions.MANAGE_CAS,
        AppPermissions.MANAGE_DEVICES,
        AppPermissions.VIEW_AUDIT_LOG,
    )

    def has_permission(self, request: Any, _view: Any) -> bool:
        """Check one of the inventory permissions without granting service-account-only tokens."""
        user = getattr(request, 'user', None)
        if not user or not user.is_authenticated:
            return False
        return any(user.has_perm(permission) for permission in self.VIEW_PERMISSIONS)


class CertificateViewPermissionMixin(UserPermissionRequiredMixin):
    """Apply the certificate inventory permission gate to browser views."""

    def has_permission(self) -> bool:
        """Allow the same PKI/device/auditor permissions as the REST viewset."""
        user = getattr(self.request, 'user', None)
        return bool(
            user
            and user.is_authenticated
            and any(user.has_perm(permission) for permission in CanViewCertificates.VIEW_PERMISSIONS)
        )


class CertificatesRedirectView(RedirectView):
    """View that redirects to the index of the PKI Issuing CA application: Issuing CAs."""

    permanent = False
    pattern_name = 'pki:certificates'


class CertificatesContextMixin(PageContextMixin):
    """Mixin which adds data to the context for the PKI -> Certificates application."""

    page_category = PKI_PAGE_CATEGORY
    page_name = PKI_PAGE_CERTIFICATES_SUBCATEGORY


class CertificateTableView(
    CertificateViewPermissionMixin,
    ExportMixin,
    CertificatesContextMixin,
    SortableTableMixin[CertificateModel],
    ListView[CertificateModel],
):
    """Certificate Table View."""

    model = CertificateModel
    template_name = 'pki/certificates/certificates.html'  # Template file
    context_object_name = 'certificates'
    paginate_by = UIConfig.paginate_by
    default_sort_param = 'common_name'
    filterset_class = CertificateFilter

    def get_export_config(self) -> ExportConfig:
        """Return the CSV export configuration for the certificates table."""
        return ExportConfig.from_model(
            CertificateModel,
            include=[
                'common_name',
                'serial_number',
                'not_valid_before',
                'not_valid_after',
                'spki_algorithm',
                'sha256_fingerprint',
            ],
            labels={
                'not_valid_before': 'Not Valid Before',
                'not_valid_after': 'Not Valid After',
            },
            extra=[
                ExportColumn(
                    key='status',
                    label='Status',
                    accessor=self._get_table_status,
                ),
            ],
            filename='certificates',
        )

    def apply_filters(self, qs: QuerySet[CertificateModel]) -> QuerySet[CertificateModel]:
        """Apply the certificate filterset to the base queryset."""
        self.filterset = CertificateFilter(self.request.GET, queryset=qs)
        return cast('QuerySet[CertificateModel]', self.filterset.qs)

    def get(self, request: HttpRequest, *args: Any, **kwargs: Any) -> HttpResponse:
        """Normalize sorting to a single parameter and continue with the list view."""
        sort_params = request.GET.getlist('sort', [self.default_sort_param])

        if len(sort_params) > 1:
            first_sort_parameter = sort_params[0]
            safe_base_url = request.path if 'record' in kwargs else str(reverse_lazy('pki:certificates'))
            new_url = f'{safe_base_url}?{urlencode({"sort": first_sort_parameter})}'
            return HttpResponseRedirect(new_url)

        self.ordering = sort_params[0]

        return super().get(request, *args, **kwargs)

    def get_base_queryset(self) -> QuerySet[CertificateModel]:
        """Return the annotated base queryset used by the certificates table."""
        now = timezone.now()
        conditions = certificate_health_conditions(as_of=now, expiry_days=0)
        return CertificateModel.objects.select_related('revoked_certificate').annotate(
            certificate_status_sort=Case(
                When(conditions['revoked'], then=Value(3)),
                When(conditions['not_yet_valid'], then=Value(4)),
                When(conditions['expired'], then=Value(2)),
                default=Value(0),
                output_field=IntegerField(),
            ),
        )

    def get_queryset(self) -> QuerySet[CertificateModel]:
        """Filter and sort the certificates queryset used by the list page."""
        base_qs = self.get_base_queryset()
        if 'record' in self.kwargs:
            base_qs = base_qs.filter(pk=self.kwargs['record'])
        filtered_qs = self.apply_filters(base_qs)
        sort_param = safe_sort_param(
            self.model,
            getattr(self, 'ordering', None) or self.default_sort_param,
            default=self.default_sort_param,
            allowed_fields=frozenset({'certificate_status_sort'}),
        )
        try:
            return filtered_qs.order_by(sort_param)
        except FieldError:
            return filtered_qs.order_by(self.default_sort_param)

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        """Add filter state metadata required by the certificates table UI."""
        context = super().get_context_data(**kwargs)
        context['filter'] = getattr(self, 'filterset', None)
        context['filters_active'] = any(
            self.request.GET.get(key)
            for key in ('common_name', 'status', 'expiry_window', 'is_self_signed', 'created_at_from', 'created_at_to')
        )
        return context

    @staticmethod
    def _get_table_status(certificate: CertificateModel) -> str:
        """Return the status label displayed in the certificates table."""
        return certificate.table_status


OID_MAP = {oid.dotted_string: oid.verbose_name for oid in NameOid}


@method_decorator(vary_on_headers('X-Topology-Check', 'X-Topology-Read'), name='dispatch')
class CertificateDetailView(CertificateViewPermissionMixin, CertificatesContextMixin, DetailView[CertificateModel]):
    """The certificate detail view."""

    model = CertificateModel
    success_url = reverse_lazy('pki:certificates')
    ignore_url = reverse_lazy('pki:certificates')
    template_name = 'pki/certificates/details.html'
    context_object_name = 'cert'

    def get_queryset(self) -> QuerySet[CertificateModel]:
        """Return the queryset with relations eagerly loaded for the detail template."""
        return CertificateModel.objects.select_related(
            'subject_alternative_name_extension__subject_alt_name',
        ).prefetch_related(
            'subject',
            'issuer',
            'subject_alternative_name_extension__subject_alt_name__ip_addresses',
        )

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        """Adding map of attribute and its oid with its values.

        Args:
                   **kwargs: Keyword arguments passed to super().get_context_data().

        Returns:
               dict: The context data.
        """
        context = super().get_context_data(**kwargs)
        cert = context['cert']

        subject_entries = []
        for entry in cert.subject.all():
            name = OID_MAP.get(entry.oid)
            subject_entries.append(
                {
                    'oid': entry.oid,
                    'name': name,
                    'value': entry.value,
                }
            )
        context['subject_entries'] = subject_entries
        issuer_entries = []
        for entry in cert.issuer.all():
            name = OID_MAP.get(entry.oid)
            issuer_entries.append(
                {
                    'oid': entry.oid,
                    'name': name,
                    'value': entry.value,
                }
            )
        context['issuer_entries'] = issuer_entries
        ip_addresses = []
        san_ext = getattr(cert, 'subject_alternative_name_extension', None)
        if san_ext and getattr(san_ext, 'subject_alt_name', None):
            ip_addresses = [
                str(entry).split(':', 1)[-1].strip() for entry in san_ext.subject_alt_name.ip_addresses.all()
            ]
        context['ip_addresses'] = ip_addresses

        return context


class IssuingCaCertificateDownloadView(
    CertificateViewPermissionMixin, CertificatesContextMixin, DetailView[CertificateModel]
):
    """View for downloading a single certificate."""

    model = CertificateModel
    context_object_name = 'certificate'

    def get(self, request: HttpRequest, *args: Any, **kwargs: Any) -> HttpResponse:
        """HTTP GET Method.

        If only the certificate primary key are passed in the url, the download summary will be displayed.
        If value for file_format is also provided, a file download will be performed.

        Compare the re_path regex in the pki.urls package.

        Args:
            request: The HttpRequest object.
            pk: A string containing the certificate primary key.
            *args: Positional arguments.
            **kwargs: Keyword arguments.

        Returns:
            HttpResponse: The HTTP response with either the download summary or a file download.

        Raises:
            Http404
        """
        del args, request
        pk = kwargs.get('pk')
        if not pk:
            raise Http404

        certificate_serializer = get_object_or_404(CertificateModel, pk=pk).get_certificate_serializer()
        file_bytes = certificate_serializer.as_pem()

        response = HttpResponse(file_bytes, content_type=CertificateFormat.PEM.mime_type)
        response['Content-Disposition'] = 'attachment; filename="issuing_ca_cert.pem"'

        return response


class CertificateDownloadView(CertificateViewPermissionMixin, CertificatesContextMixin, DetailView[CertificateModel]):
    """View for downloading a single certificate."""

    model = CertificateModel
    success_url = reverse_lazy('pki:certificates')
    ignore_url = reverse_lazy('pki:certificates')
    template_name = 'pki/certificates/download.html'
    context_object_name = 'certificate'

    def get(
        self,
        request: HttpRequest,
        pk: str | None = None,
        file_format: str | None = None,
        *args: tuple[Any],
        **kwargs: dict[str, Any],
    ) -> HttpResponse:
        """HTTP GET Method.

        If only the certificate primary key are passed in the url, the download summary will be displayed.
        If value for file_format is also provided, a file download will be performed.

        Compare the re_path regex in the pki.urls package.

        Args:
            request: The HttpRequest object.
            pk: A string containing the certificate primary key.
            file_format: The format of the certificate to download.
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

        try:
            file_format_enum = CertificateFormat(value=self.kwargs.get('file_format'))
        except Exception as exception:
            raise Http404 from exception

        certificate_model = get_object_or_404(CertificateModel, pk=pk)
        file_name = self.kwargs.get('file_name', None)
        if not file_name:
            if certificate_model.common_name:
                common_name_safe = ''.join(c if c.isalnum() else '_' for c in certificate_model.common_name)
                file_name = f'{common_name_safe}{file_format_enum.file_extension}'
            else:
                file_name = f'certificate{file_format_enum.file_extension}'

        certificate_serializer = certificate_model.get_certificate_serializer()
        file_bytes = certificate_serializer.as_format(file_format_enum)

        response = HttpResponse(file_bytes, content_type=file_format_enum.mime_type)
        response['Content-Disposition'] = content_disposition_header(as_attachment=True, filename=str(file_name))

        return response


class CertificateMultipleDownloadView(
    CertificateViewPermissionMixin,
    CertificatesContextMixin,
    PrimaryKeyListFromPrimaryKeyString,
    ListView[CertificateModel],
):
    """View for downloading multiple certificates at once as archived files."""

    model = CertificateModel
    success_url = reverse_lazy('pki:certificates')
    ignore_url = reverse_lazy('pki:certificates')
    template_name = 'pki/certificates/download_multiple.html'
    context_object_name = 'certificates'

    def get_context_data(self, *args: Any, **kwargs: Any) -> dict[str, Any]:
        """Adding the part of the url to the context, that contains the certificate primary keys.

        This is used for the {% url }% tags in the template to download files.

        Args:
            *args: Positional arguments passed to super().get_context_data().
            **kwargs: Keyword arguments passed to super().get_context_data().

        Returns:
            dict: The context data.
        """
        context = super().get_context_data(*args, **kwargs)
        context['pks_path'] = self.kwargs.get('pks')
        return context

    def get(
        self,
        request: HttpRequest,
        pks: str | None = None,
        file_format: str | None = None,
        archive_format: str | None = None,
        *args: tuple[Any],
        **kwargs: dict[str, Any],
    ) -> HttpResponse:
        """HTTP GET Method.

        If only certificate primary keys are passed in the url, the download summary will be displayed.
        If value for file_format and archive_format are also provided, a file download will be performed.

        Compare the re_path regex in the pki.urls package.

        Args:
            request: The HttpRequest object.
            pks: A string containing the certificate primary keys, e.g. 1/2/3/4/5
            file_format: The format of the archived certificate files.
            archive_format: The archive format that will be provided as download.
            *args: Positional arguments.
            **kwargs: Keyword arguments.

        Returns:
            HttpResponse: The HTTP response with either the download summary or a file download.

        Raises:
            Http404
        """
        if not pks:
            raise Http404

        pks_list = self.get_pks_as_list(pks=pks)
        self.queryset = self.model.objects.filter(pk__in=pks_list)

        if len(pks_list) != len(self.queryset):
            raise Http404

        if not file_format and not archive_format:
            return super().get(request, *args, **kwargs)

        try:
            file_format_enum = CertificateFormat(value=file_format)
        except Exception as exception:
            raise Http404 from exception

        try:
            archive_format_enum = ArchiveFormat(archive_format)
        except Exception as exception:
            raise Http404 from exception

        data_to_archive = {}
        for certificate_model in self.queryset:
            # The pk suffix keeps certificates with the same common name from overwriting each other.
            file_key = certificate_filename(certificate_model, file_format_enum.file_extension)
            data_to_archive[file_key] = certificate_model.get_certificate_serializer().as_format(file_format_enum)

        file_bytes = Archiver.archive(data_to_archive, archive_format_enum)

        response = HttpResponse(file_bytes, content_type=archive_format_enum.mime_type)
        response['Content-Disposition'] = f'attachment; filename="certificates{archive_format_enum.file_extension}"'

        return response


class TlsServerCertificateDownloadView(
    CertificateViewPermissionMixin, CertificatesContextMixin, DetailView[CertificateModel]
):
    """View for downloading the TLS server certificate of trustpoint."""

    model = CertificateModel
    context_object_name = 'certificate'

    def get(self, request: HttpRequest, *args: Any, **kwargs: Any) -> HttpResponse:
        """Download the active Trustpoint TLS server certificate."""
        del args, kwargs, request
        tls_cert = ActiveTrustpointTlsServerCredentialModel.objects.first()
        if not tls_cert or not tls_cert.credential:
            msg = 'No TLS server certificate available. Are you on the development server?'
            raise Http404(msg)

        tls_server_certificate = tls_cert.credential.certificate_or_error.get_certificate_serializer()

        file_bytes = tls_server_certificate.as_pem()

        response = HttpResponse(file_bytes, content_type=CertificateFormat.PEM.mime_type)
        response['Content-Disposition'] = 'attachment; filename="server_cert.pem"'

        return response


@extend_schema(tags=['Certificate'])
@extend_schema_view(
    retrieve=extend_schema(description='Retrieve a single certificate by id.'),
    destroy=extend_schema(description='Delete a certificate.'),
)
class CertificateViewSet(
    mixins.ListModelMixin,
    mixins.RetrieveModelMixin,
    mixins.DestroyModelMixin,
    viewsets.GenericViewSet[CertificateModel],
):
    """List, inspect, download, and delete stored certificates."""

    queryset = CertificateModel.objects.select_related(
        'revoked_certificate', 'basic_constraints_extension', 'issuer_id'
    ).order_by('-created_at')
    serializer_class = CertificateSerializer
    permission_classes = (CanViewCertificates,)
    pagination_class = PageNumberPagination
    filter_backends = (DjangoFilterBackend, filters.SearchFilter, filters.OrderingFilter)
    filterset_class = CertificateApiFilter
    search_fields: ClassVar = ['common_name', 'sha256_fingerprint']
    ordering_fields: ClassVar = ['common_name', 'created_at']

    def get_serializer_class(self) -> type[CertificateSerializer]:
        """Select the public certificate representation for each action."""
        if self.action == 'retrieve':
            return CertificateDetailSerializer
        if self.action == 'list':
            return CertificateSummarySerializer
        return CertificateSerializer

    @transaction.atomic
    def perform_destroy(self, instance: CertificateModel) -> None:
        """Reject deletion while truststores reference the certificate and audit removal."""
        if not self.request.user.has_perm(AppPermissions.MANAGE_CAS):
            raise PermissionDenied
        instance = get_object_or_404(CertificateModel.objects.select_for_update(), pk=instance.pk)
        if instance.trust_store_components.exists():
            if not self.request.user.has_perm(AppPermissions.MANAGE_TRUSTSTORES):
                raise PermissionDenied
            msg = 'Remove the certificate from its truststores before deleting it.'
            raise ValidationError(msg)
        if instance.certificate_status == CertificateModel.CertificateStatus.REVOKED:
            msg = 'Revoked certificates cannot be deleted; the CRL entry would be lost.'
            raise ValidationError(msg)
        if (
            instance.certificate_status == CertificateModel.CertificateStatus.OK
            and instance.credential_set.filter(issued_credential__isnull=False).exists()
        ):
            msg = 'Issued certificates cannot be deleted. Revoke them first.'
            raise ValidationError(msg)
        AuditLog.create_entry(
            operation_type=AuditLog.OperationType.MODEL_DELETED,
            target=instance,
            target_display=f'Certificate: {instance.sha256_fingerprint}',
            actor=self.request.user if isinstance(self.request.user, Model) else None,
        )
        super().perform_destroy(instance)

    def _download_certificates(
        self, request: Request, certificate: CertificateModel, *, include_chain: bool
    ) -> list[CertificateModel]:
        """Check permissions for every certificate included in an export."""
        try:
            certificates = [certificate, *certificate_chain(certificate)] if include_chain else [certificate]
        except ValueError as exc:
            msg = 'Unable to build the certificate issuer chain.'
            raise ValidationError(msg) from exc
        for item in certificates:
            self.check_object_permissions(request, item)
        return certificates

    @extend_schema(
        parameters=[CertificateDownloadSerializer],
        responses={(200, 'application/octet-stream'): OpenApiTypes.BINARY},
    )
    @action(detail=True, methods=['get'], url_path='download')
    def download(self, request: Request, pk: str | None = None) -> HttpResponse:
        """Download a certificate as PEM, DER, PKCS#7 PEM, or PKCS#7 DER."""
        del pk
        certificate = self.get_object()
        options = CertificateDownloadSerializer(data=request.query_params)
        options.is_valid(raise_exception=True)
        file_format = CertificateFormat(options.validated_data['file_format'])
        certificates = self._download_certificates(
            request, certificate, include_chain=options.validated_data['include_chain']
        )
        if len(certificates) > 1:
            if file_format == CertificateFormat.DER:
                msg = 'DER contains one certificate. Use PEM or PKCS#7 for a chain, or download an archive.'
                raise ValidationError({'file_format': msg})
            data = CertificateCollectionSerializer(
                [item.get_certificate_serializer().as_crypto() for item in certificates]
            ).as_format(file_format)
        else:
            data = certificate.get_certificate_serializer().as_format(file_format)
        response = HttpResponse(data, content_type=file_format.mime_type)
        filename = certificate_filename(certificate, file_format.file_extension)
        response['Content-Disposition'] = content_disposition_header(as_attachment=True, filename=filename)
        return response

    @extend_schema(
        request=CertificateArchiveSerializer,
        responses={(200, 'application/octet-stream'): OpenApiTypes.BINARY},
    )
    @action(detail=False, methods=['post'], url_path='download')
    def download_multiple(self, request: Request) -> HttpResponse:
        """Download selected certificates as individual files in a ZIP or TAR.GZ archive."""
        options = CertificateArchiveSerializer(data=request.data)
        options.is_valid(raise_exception=True)
        values = options.validated_data
        ids = list(dict.fromkeys(values['certificate_ids']))
        certificates = {certificate.pk: certificate for certificate in self.get_queryset().filter(pk__in=ids)}
        if len(certificates) != len(ids):
            msg = 'One or more selected certificates do not exist.'
            raise NotFound(msg)
        selected: dict[int, CertificateModel] = {}
        for pk in ids:
            for certificate in self._download_certificates(
                request, certificates[pk], include_chain=values['include_chain']
            ):
                selected.setdefault(certificate.pk, certificate)
        file_format = CertificateFormat(values['file_format'])
        archive_format = ArchiveFormat(values['archive_format'])
        contents = {
            certificate_filename(item, file_format.file_extension): item.get_certificate_serializer().as_format(
                file_format
            )
            for item in selected.values()
        }
        response = HttpResponse(Archiver.archive(contents, archive_format), content_type=archive_format.mime_type)
        response['Content-Disposition'] = f'attachment; filename="certificates{archive_format.file_extension}"'
        return response

    @extend_schema(
        summary='List certificates',
        description='Retrieve certificates from the database.',
        tags=['Certificate'],
    )
    def list(self, request: HttpRequest, *args: Any, **_kwargs: Any) -> Response:
        """API endpoint to get all certificates."""
        del request, args, _kwargs
        queryset = self.get_queryset()

        for backend in self.filter_backends:
            if hasattr(backend, 'filter_queryset'):
                queryset = backend().filter_queryset(self.request, queryset, self)

        page = self.paginate_queryset(queryset)
        if page is not None:
            serializer = self.get_serializer(page, many=True)
            return self.get_paginated_response(serializer.data)

        serializer = self.get_serializer(queryset, many=True)
        return Response(serializer.data, status=status.HTTP_200_OK)
