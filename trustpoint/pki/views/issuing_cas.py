# Copyright (c) 2024 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Views for Issuing CA management."""

from __future__ import annotations

import binascii
from base64 import b64decode
from typing import TYPE_CHECKING, Any, ClassVar, cast

from cryptography import x509
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import serialization
from django.contrib import messages
from django.core.exceptions import FieldError, PermissionDenied, ValidationError
from django.db import transaction
from django.http import HttpRequest, HttpResponse, HttpResponseRedirect
from django.shortcuts import get_object_or_404, redirect
from django.urls import reverse, reverse_lazy
from django.utils.http import content_disposition_header, url_has_allowed_host_and_scheme
from django.utils.translation import gettext as _
from django.utils.translation import gettext_lazy
from django.views.generic.detail import DetailView
from django.views.generic.edit import FormView
from django.views.generic.list import ListView
from django_filters.rest_framework import DjangoFilterBackend
from drf_spectacular.types import OpenApiTypes
from drf_spectacular.utils import (
    OpenApiExample,
    OpenApiParameter,
    extend_schema,
    extend_schema_view,
    inline_serializer,
)
from rest_framework import filters, status, viewsets
from rest_framework.decorators import action
from rest_framework.permissions import BasePermission, IsAuthenticated
from rest_framework.response import Response

from management.models.security import SecurityConfig
from management.security_change_audit import audit_security_change, security_change
from pki.forms import (
    CaAddRoleSelectForm,
    CertificateIssuanceForm,
    IssuingCaAddFileImportPkcs12Form,
    IssuingCaAddFileImportSeparateFilesForm,
    IssuingCaAddMethodSelectForm,
    IssuingCaAddRequestCmpForm,
    IssuingCaAddRequestEstForm,
    IssuingCaAddRequestExternalCsrForm,
    IssuingCaCrlCycleForm,
    IssuingCaExternalCsrCertificateForm,
    IssuingCaRequestCmpForm,
    IssuingCaRequestEstForm,
    IssuingCaTruststoreAssociationForm,
    SelfSignedCaForm,
    TruststoreAddForm,
)
from pki.forms.issuing_cas import IssuingCaAddRequestMixin, IssuingCaImportMixin
from pki.models import CaModel, CertificateModel, CredentialModel
from pki.models.ca_rollover import CaRolloverModel, CaRolloverState
from pki.models.cert_profile import CertificateProfileModel
from pki.models.credential import PrimaryCredentialCertificate
from pki.models.truststore import TruststoreModel
from pki.rollover.import_ca import ImportCaRolloverForm
from pki.serializer.issuing_ca import IssuingCaImportSerializer, IssuingCaSerializer
from pki.services.ca_enrollment import finalize_cmp_issuing_ca, finalize_est_issuing_ca
from pki.services.ca_rollover import CaRolloverService
from pki.services.management_ca import create_self_signed_ca
from pki.util.cert_profile import ProfileValidationError
from pki.util.certificate_request import build_ca_request_data
from pki.views.cmp_request import CmpRequestCertView, CmpRequestView
from pki.views.est_request import (
    CertificateDefineCertContentView,
    CertificateTruststoreAssociationView,
    EstRequestCertView,
    EstRequestView,
)
from pki.views.mixins import CertificateProfileSelectionMixin
from request.operation_processor.csr_build import ProfileAwareCsrBuilder
from request.request_context import CmpCertificateRequestContext
from shared.views import AuditedBulkDeleteView, FormErrorMessageMixin
from trustpoint.logger import LoggerMixin
from trustpoint.settings import UIConfig
from trustpoint.views.base import (
    ContextDataMixin,
    SortableTableMixin,
    UserPermissionRequiredMixin,
    safe_sort_param,
)
from users.permissions import AppPermissions

if TYPE_CHECKING:
    from django.db.models import QuerySet
    from django.forms import ChoiceField
    from django.http import HttpRequest
    from rest_framework.request import Request


class IssuingCaContextMixin(ContextDataMixin):
    """Mixin which adds context_data for the PKI -> Issuing CAs pages."""

    context_page_category = 'pki'
    context_page_name = 'cas'


class KeylessCaContextMixin(ContextDataMixin):
    """Mixin which adds context_data for the PKI -> Keyless CAs pages."""

    context_page_category = 'pki'
    context_page_name = 'cas'


CA_ROLE_SESSION_KEY = 'ca_add_role'


def selected_ca_role(request: HttpRequest) -> int:
    """Return the role chosen before the add wizard, defaulting to issuing for old links."""
    try:
        return int(request.session.get(CA_ROLE_SESSION_KEY, CaModel.CaRole.ISSUING))
    except (TypeError, ValueError):
        return CaModel.CaRole.ISSUING


class CaAddRoleSelectView(IssuingCaContextMixin, FormView[CaAddRoleSelectForm]):
    """Choose the role of the CA before selecting how it will be created."""

    template_name = 'pki/issuing_cas/add/role_select.html'
    form_class = CaAddRoleSelectForm

    def dispatch(self, request: HttpRequest, *args: Any, **kwargs: Any) -> HttpResponse:
        """Only CA managers may start the add wizard."""
        if not request.user.has_perm(AppPermissions.MANAGE_CAS):
            raise PermissionDenied
        if request.method == 'GET' and request.GET.get('role') in {'issuing', 'management'}:
            request.session[CA_ROLE_SESSION_KEY] = (
                CaModel.CaRole.MANAGEMENT if request.GET['role'] == 'management' else CaModel.CaRole.ISSUING
            )
            return redirect('pki:issuing_cas-add-method_select')
        return cast('HttpResponse', super().dispatch(request, *args, **kwargs))

    def form_valid(self, form: CaAddRoleSelectForm) -> HttpResponse:
        """Persist the role for the following wizard steps."""
        self.request.session[CA_ROLE_SESSION_KEY] = form.cleaned_data['ca_role']
        return redirect('pki:issuing_cas-add-method_select')


class SelfSignedManagementCaAddView(IssuingCaContextMixin, LoggerMixin, FormView[SelfSignedCaForm]):
    """Create a self-signed management CA using the default issuing CA profile."""

    template_name = 'pki/issuing_cas/add/self_signed_management_ca.html'
    form_class = SelfSignedCaForm
    ca_role = CaModel.CaRole.MANAGEMENT

    @transaction.atomic
    def dispatch(self, request: HttpRequest, *args: Any, **kwargs: Any) -> HttpResponse:
        """Keep permission checks, self-signed creation, and its audit together."""
        if not request.user.has_perm(AppPermissions.MANAGE_CAS):
            raise PermissionDenied
        return cast('HttpResponse', super().dispatch(request, *args, **kwargs))

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        """Use the same creation form for both CA roles."""
        return super().get_context_data(**kwargs) | {'management_ca': self.ca_role == CaModel.CaRole.MANAGEMENT}

    def form_valid(self, form: SelfSignedCaForm) -> HttpResponse:
        """Generate and persist the self-signed CA with the endpoint's role."""
        try:
            ca = create_self_signed_ca(
                ca_role=self.ca_role,
                unique_name=form.cleaned_data['unique_name'],
                key_type=form.cleaned_data['key_type'],
            )
        except ValidationError as exc:
            form.add_error(None, exc)
        except Exception:
            self.logger.exception('Failed to create self-signed CA.')
            form.add_error(None, _('The self-signed CA could not be created.'))
        else:
            audit_security_change(target=ca, actor=self.request.user, before=None, action='created')
            messages.success(
                self.request,
                _('Successfully created self-signed CA {name}.').format(name=ca.unique_name),
            )
            return redirect('pki:issuing_cas-config', pk=ca.pk)
        return self.form_invalid(form)


class IssuingCaTableView(
    UserPermissionRequiredMixin, IssuingCaContextMixin, SortableTableMixin[CaModel], ListView[CaModel]
):
    """Issuing CA Table View."""

    permission_required = AppPermissions.MANAGE_CAS
    model = CaModel
    template_name = 'pki/issuing_cas/issuing_cas.html'  # Template file
    context_object_name = 'issuing_ca'
    paginate_by = UIConfig.paginate_by  # Number of items per page
    default_sort_param = 'created_at'

    def get_queryset(self) -> QuerySet[CaModel, CaModel]:
        """Return only issuing CAs."""
        queryset = self.model.objects.all().exclude(
            ca_type__in=[CaModel.CaTypeChoice.KEYLESS, CaModel.CaTypeChoice.AUTOGEN_ROOT]
        )

        sort_param = self.request.GET.get('sort', self.default_sort_param)
        if sort_param == 'common_name':
            sort_param = 'credential__certificate__common_name'
        elif sort_param == '-common_name':
            sort_param = '-credential__certificate__common_name'
        sort_param = safe_sort_param(
            self.model,
            sort_param,
            default=self.default_sort_param,
            allowed_relations=frozenset({'credential__certificate__common_name', 'certificate__not_valid_after'}),
        )

        try:
            if hasattr(self.model, 'is_active'):
                return queryset.order_by('-is_active', sort_param)
            return queryset.order_by(sort_param)
        except FieldError:
            return queryset.order_by(self.default_sort_param)


class IssuingCaAddMethodSelectView(
    UserPermissionRequiredMixin, IssuingCaContextMixin, FormView[IssuingCaAddMethodSelectForm]
):
    """View to select the method to add an Issuing CA."""

    permission_required = AppPermissions.MANAGE_CAS
    template_name = 'pki/issuing_cas/add/method_select.html'
    form_class = IssuingCaAddMethodSelectForm

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        """Expose self-signed creation availability and the selected role."""
        context = super().get_context_data(**kwargs)
        try:
            security_config = SecurityConfig.get_single()
        except (SecurityConfig.DoesNotExist, SecurityConfig.MultipleObjectsReturned):
            security_config = None
        allowed = bool(security_config and security_config.auto_gen_pki)
        ca_role = selected_ca_role(self.request)
        if ca_role == CaModel.CaRole.MANAGEMENT:
            allowed = allowed and bool(security_config and security_config.allow_self_signed_ca_creation)
        return context | {
            'auto_gen_pki_allowed': allowed,
            'can_generate_auto_gen_pki': allowed and self.request.user.has_perm(AppPermissions.MANAGE_CAS),
            'ca_role': ca_role,
            'management_ca': ca_role == CaModel.CaRole.MANAGEMENT,
        }

    def form_valid(self, form: IssuingCaAddMethodSelectForm) -> HttpResponseRedirect:
        """Redirect to the next step based on the selected method."""
        method_select = form.cleaned_data.get('method_select')
        if not method_select:
            return HttpResponseRedirect(reverse_lazy('pki:issuing_cas-add-method_select'))

        if method_select == 'local_file_import':
            return HttpResponseRedirect(reverse_lazy('pki:issuing_cas-add-file_import-file_type_select'))
        if method_select == 'remote_est':
            return HttpResponseRedirect(reverse_lazy('pki:issuing_cas-add-request-est'))
        if method_select == 'remote_csr':
            return HttpResponseRedirect(reverse_lazy('pki:issuing_cas-add-request-external-csr'))
        if method_select == 'remote_cmp':
            return HttpResponseRedirect(reverse_lazy('pki:issuing_cas-add-request-cmp'))

        return HttpResponseRedirect(reverse_lazy('pki:issuing_cas-add-method_select'))


class IssuingCaAddAutoGenView(SelfSignedManagementCaAddView):
    """Create a named self-signed issuing CA without a hierarchy or domain."""

    ca_role = CaModel.CaRole.ISSUING


class IssuingCaFileImportView(
    UserPermissionRequiredMixin,
    IssuingCaContextMixin,
    FormView[IssuingCaAddFileImportPkcs12Form | IssuingCaAddFileImportSeparateFilesForm],
):
    """Audit imported CAs and return to the issuing-CA list."""

    permission_required = AppPermissions.MANAGE_CAS
    template_name = 'pki/issuing_cas/add/file_import.html'
    success_url = reverse_lazy('pki:issuing_cas')

    def get_form_kwargs(self) -> dict[str, Any]:
        """Apply the role selected before the add wizard started."""
        return super().get_form_kwargs() | {'ca_role': selected_ca_role(self.request)}

    @transaction.atomic
    def dispatch(self, request: HttpRequest, *args: Any, **kwargs: Any) -> HttpResponse:
        """Keep form persistence and the creation audit in one transaction."""
        return cast('HttpResponse', super().dispatch(request, *args, **kwargs))

    def form_valid(
        self, form: IssuingCaAddFileImportPkcs12Form | IssuingCaAddFileImportSeparateFilesForm
    ) -> HttpResponse:
        """Handle the case where the form is valid."""
        if not self.request.user.has_perm(AppPermissions.MANAGE_CAS):
            raise PermissionDenied
        try:
            ca = form.save()
        except (ValidationError, ValueError) as exc:
            form.add_error(None, str(exc))
            return self.form_invalid(form)
        audit_security_change(target=ca, actor=self.request.user, before=None, action='created')
        messages.success(self.request, _('Successfully added Issuing CA {name}.').format(name=ca.unique_name))
        return super().form_valid(form)


class IssuingCaAddFileImportPkcs12View(IssuingCaFileImportView):
    """Import an Issuing CA from a PKCS#12 file."""

    form_class = IssuingCaAddFileImportPkcs12Form


class IssuingCaAddFileImportSeparateFilesView(IssuingCaFileImportView):
    """Import an Issuing CA from separate certificate and key files."""

    form_class = IssuingCaAddFileImportSeparateFilesForm


class IssuingCaRequestCreationView(IssuingCaContextMixin, FormView[IssuingCaAddRequestMixin]):
    """Create a pending remote CA and redirect to its truststore association."""

    def get_form_kwargs(self) -> dict[str, Any]:
        """Apply the role selected before the add wizard started."""
        return super().get_form_kwargs() | {'ca_role': selected_ca_role(self.request)}

    @transaction.atomic
    def dispatch(self, request: HttpRequest, *args: Any, **kwargs: Any) -> HttpResponse:
        """Keep form persistence and the creation audit in one transaction."""
        return cast('HttpResponse', super().dispatch(request, *args, **kwargs))

    def form_valid(self, form: IssuingCaAddRequestMixin) -> HttpResponse:
        """Handle successful form submission."""
        if not self.request.user.has_perm(AppPermissions.MANAGE_CAS):
            raise PermissionDenied
        ca = form.save()
        messages.success(
            self.request,
            _('Successfully created Issuing CA {name}. Please associate a trust store.').format(name=ca.unique_name),
        )
        actor = self.request.user if self.request.user.is_authenticated else None
        audit_security_change(target=ca, actor=actor, before=None, action='created')
        return redirect('pki:issuing_cas-truststore-association', pk=ca.pk)


class IssuingCaAddRequestEstView(UserPermissionRequiredMixin, IssuingCaContextMixin, EstRequestView):
    """Request an Issuing CA certificate using EST (abstract EST request wizard)."""

    permission_required = AppPermissions.MANAGE_CAS
    form_class = IssuingCaRequestEstForm
    template_name = 'pki/issuing_cas/add/request_est.html'
    credential_type = CredentialModel.CredentialTypeChoice.ISSUING_CA
    session_scope = 'issuing-ca-est'
    truststore_url_name = 'pki:issuing_cas-est-truststore-association'

    def get_initial(self) -> dict[str, Any]:
        """Carry the role selected before the add wizard into the request form."""
        return super().get_initial() | {'ca_role': selected_ca_role(self.request)}


class IssuingCaEstTruststoreAssociationView(
    UserPermissionRequiredMixin, IssuingCaContextMixin, CertificateTruststoreAssociationView
):
    """Associate the trust store for the EST Issuing CA request."""

    permission_required = AppPermissions.MANAGE_CAS
    template_name = 'pki/issuing_cas/truststore_association.html'
    credential_type = CredentialModel.CredentialTypeChoice.ISSUING_CA
    session_scope = 'issuing-ca-est'
    content_url_name = 'pki:issuing_cas-define-cert-content-est'


class IssuingCaTruststoreAssociationView(IssuingCaContextMixin, FormView[IssuingCaTruststoreAssociationForm]):
    """View for associating a truststore with an Issuing CA."""

    form_class = IssuingCaTruststoreAssociationForm
    template_name = 'pki/issuing_cas/truststore_association.html'

    def get_ca(self) -> CaModel:
        """Get the CA from the URL parameters."""
        pk = self.kwargs.get('pk')
        return get_object_or_404(
            CaModel.objects.exclude(ca_type__in=[CaModel.CaTypeChoice.KEYLESS, CaModel.CaTypeChoice.AUTOGEN_ROOT]),
            pk=pk,
        )

    def get_form_kwargs(self) -> dict[str, Any]:
        """Add the CA instance to the form kwargs."""
        kwargs = super().get_form_kwargs()
        kwargs['instance'] = self.get_ca()
        truststore_id = self.request.GET.get('truststore_id')
        if truststore_id:
            try:
                truststore = TruststoreModel.objects.get(pk=truststore_id)
                kwargs['initial'] = kwargs.get('initial', {})
                kwargs['initial']['trust_store'] = truststore
            except TruststoreModel.DoesNotExist:
                messages.warning(
                    self.request,
                    'Truststore with id %s does not exist. Ignoring truststore_id parameter.',
                    truststore_id,
                )
        return kwargs

    def post(self, request: HttpRequest, *args: Any, **kwargs: Any) -> HttpResponse:
        """Handle both association and import form submissions."""
        if not self.request.user.has_perm(AppPermissions.MANAGE_CAS):
            raise PermissionDenied
        if 'trust_store_file' in request.FILES:
            return self._handle_import(request)
        return super().post(request, *args, **kwargs)

    def _handle_import(self, request: HttpRequest) -> HttpResponse:
        """Handle truststore import from modal."""
        if not request.user.has_perm(AppPermissions.MANAGE_TRUSTSTORES):
            raise PermissionDenied
        import_form = TruststoreAddForm(request.POST, request.FILES)
        ca = self.get_ca()

        if import_form.is_valid():
            allowed_usages = self._get_allowed_truststore_usages(ca)
            if import_form.cleaned_data['intended_usage'] not in allowed_usages:
                usage_names = ', '.join(str(TruststoreModel.IntendedUsage(usage).label) for usage in allowed_usages)
                import_form.add_error(
                    'intended_usage',
                    _('For this CA configuration, only these truststore usages are allowed: {usages}.').format(
                        usages=usage_names
                    ),
                )
                context = self.get_context_data()
                context['import_form'] = import_form
                return self.render_to_response(context)

            truststore = import_form.save(actor=request.user)
            messages.success(
                request,
                _('Successfully imported truststore {name}.').format(name=truststore.unique_name),
            )
            return HttpResponseRedirect(
                reverse('pki:issuing_cas-truststore-association', kwargs={'pk': ca.pk})
                + f'?truststore_id={truststore.id}'
            )

        context = self.get_context_data()
        context['import_form'] = import_form
        return self.render_to_response(context)

    def _get_allowed_truststore_usages(self, ca: CaModel) -> list[TruststoreModel.IntendedUsage]:
        """Get the truststore usages this CA accepts, independent of association order."""
        if ca.ca_type == CaModel.CaTypeChoice.REMOTE_EST_RA:
            return [TruststoreModel.IntendedUsage.ISSUING_CA_CHAIN, TruststoreModel.IntendedUsage.TLS]

        if ca.ca_type in [
            CaModel.CaTypeChoice.REMOTE_ISSUING_CMP,
            CaModel.CaTypeChoice.REMOTE_ISSUING_CSR,
            CaModel.CaTypeChoice.REMOTE_CMP_RA,
        ]:
            return [TruststoreModel.IntendedUsage.ISSUING_CA_CHAIN]

        return [TruststoreModel.IntendedUsage.TLS]

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        """Add the CA and import form to the context."""
        context = super().get_context_data(**kwargs)
        ca = self.get_ca()
        context['ca'] = ca
        import_form = TruststoreAddForm()
        intended_usage_field = cast('ChoiceField', import_form.fields['intended_usage'])

        allowed_usages = set(self._get_allowed_truststore_usages(ca))
        intended_usage_field.choices = [
            choice
            for choice in intended_usage_field.choices  # type: ignore[union-attr]
            if isinstance(choice, tuple) and choice[0] in allowed_usages
        ]

        context['import_form'] = import_form
        # Add flags to differentiate truststore guidance by protocol.
        context['is_csr'] = ca.ca_type == CaModel.CaTypeChoice.REMOTE_ISSUING_CSR
        context['is_cmp'] = ca.ca_type in [CaModel.CaTypeChoice.REMOTE_ISSUING_CMP, CaModel.CaTypeChoice.REMOTE_CMP_RA]
        context['is_est_ra'] = ca.ca_type == CaModel.CaTypeChoice.REMOTE_EST_RA
        context['est_ra_has_chain'] = bool(ca.chain_truststore)
        context['est_ra_has_tls'] = bool(
            ca.no_onboarding_config
            and ca.no_onboarding_config.trust_store
            and ca.no_onboarding_config.trust_store.intended_usage == TruststoreModel.IntendedUsage.TLS
        )
        # Defaults for the shared protocol-aware info alert (else/EST branch).
        context['truststore_info_label'] = 'EST:'
        context['truststore_info_text'] = (
            'Select or import the TLS server certificate of the remote PKI. '
            'It is used to secure and validate the HTTPS connection.'
        )
        return context

    def form_valid(self, form: IssuingCaTruststoreAssociationForm) -> HttpResponse:
        """Handle successful form submission."""
        if not self.request.user.has_perm(AppPermissions.MANAGE_CAS):
            raise PermissionDenied
        ca = self.get_ca()
        try:
            with security_change(target=ca, actor=self.request.user):
                form.save()
        except ValidationError as exc:
            form.add_error(None, exc)
            return self.form_invalid(form)

        if ca.ca_type == CaModel.CaTypeChoice.REMOTE_EST_RA:
            return self._handle_est_ra_association(ca, form.cleaned_data['trust_store'])

        messages.success(
            self.request,
            _('Successfully associated truststore with Issuing CA {name}.').format(name=ca.unique_name),
        )
        if ca.ca_type == CaModel.CaTypeChoice.REMOTE_ISSUING_EST:
            return redirect('pki:issuing_cas-define-cert-content-est', pk=ca.pk)
        if ca.ca_type == CaModel.CaTypeChoice.REMOTE_ISSUING_CSR:
            return redirect('pki:issuing_cas-define-cert-content-csr', pk=ca.pk)
        if ca.ca_type == CaModel.CaTypeChoice.REMOTE_CMP_RA:
            return redirect('pki:issuing_cas-config', pk=ca.pk)
        return redirect('pki:issuing_cas-define-cert-content-cmp', pk=ca.pk)

    def _handle_est_ra_association(self, ca: CaModel, store: TruststoreModel) -> HttpResponse:
        """Report what is still missing and keep the user on the association page when needed."""
        if store.intended_usage == TruststoreModel.IntendedUsage.ISSUING_CA_CHAIN:
            messages.success(
                self.request,
                _('Successfully associated the CA chain. You can now optionally associate a TLS trust store.'),
            )
            config = ca.no_onboarding_config
            has_tls = bool(
                config and config.trust_store and config.trust_store.intended_usage == TruststoreModel.IntendedUsage.TLS
            )
            if not has_tls:
                return redirect('pki:issuing_cas-truststore-association', pk=ca.pk)
        else:
            messages.success(self.request, _('Successfully associated the TLS trust store.'))
            if not ca.chain_truststore:
                messages.info(
                    self.request,
                    _('Associate an Issuing CA Chain trust store to establish the RA certificate.'),
                )
                return redirect('pki:issuing_cas-truststore-association', pk=ca.pk)
        return redirect('pki:issuing_cas-config', pk=ca.pk)


class IssuingCaDefineCertContentMixin(
    FormErrorMessageMixin, CertificateProfileSelectionMixin, LoggerMixin, IssuingCaContextMixin
):
    """Mixin for defining certificate content using a certificate profile."""

    default_profile_name = 'issuing_ca'

    request: HttpRequest
    ca_type_filter: CaModel.CaTypeChoice
    redirect_url_name: str
    available_profiles: list[CertificateProfileModel]

    def dispatch(self, request: HttpRequest, *args: Any, **kwargs: Any) -> HttpResponse:
        """Dispatch the request, ensuring the CA and profile exist."""
        if not request.user.has_perm(AppPermissions.MANAGE_CAS):
            raise PermissionDenied
        self.ca = get_object_or_404(CaModel.objects.filter(ca_type=self.ca_type_filter), pk=kwargs['pk'])
        resolved_profile = self._resolve_cert_profile(request)
        if resolved_profile is None:
            messages.error(
                request,
                _('No certificate profiles found. Please create one first.'),
            )
            return redirect('pki:issuing_cas')
        self.cert_profile = resolved_profile
        return cast('HttpResponse', super().dispatch(request, *args, **kwargs))  # type: ignore[misc]

    def get_form_kwargs(self) -> dict[str, Any]:
        """Get form kwargs, including the profile."""
        kwargs = super().get_form_kwargs()  # type: ignore[misc]
        raw_profile = self.cert_profile.profile
        kwargs['profile'] = raw_profile
        return kwargs  # type: ignore[no-any-return]

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        """Add additional context data."""
        context = super().get_context_data(**kwargs)
        context['issuing_ca'] = self.ca
        context['cert_profile'] = self.cert_profile
        context['available_profiles'] = self.available_profiles
        context['profile_dict'] = self.get_form_kwargs()['profile']
        return context

    def form_valid(self, form: CertificateIssuanceForm) -> HttpResponse:
        """Handle the case where the form is valid."""
        if not self.request.user.has_perm(AppPermissions.MANAGE_CAS):
            raise PermissionDenied
        self.logger.info('Form cleaned_data: %s', form.cleaned_data)
        self.request.session[f'cert_content_data_{self.ca.pk}'] = form.cleaned_data
        self.request.session[f'cert_profile_pk_{self.ca.pk}'] = self.cert_profile.pk
        self.request.session.modified = True
        messages.success(self.request, self.get_success_message())
        return redirect(self.redirect_url_name, pk=self.ca.pk)

    def get_success_message(self) -> str:
        """Get the success message for the form submission."""
        msg = 'Subclasses must implement get_success_message()'
        raise NotImplementedError(msg)


class IssuingCaDefineCertContentEstView(
    UserPermissionRequiredMixin, IssuingCaContextMixin, CertificateDefineCertContentView
):
    """Define certificate content for the EST Issuing CA request."""

    permission_required = AppPermissions.MANAGE_CAS
    credential_type = CredentialModel.CredentialTypeChoice.ISSUING_CA
    session_scope = 'issuing-ca-est'
    default_profile_name = 'issuing_ca'
    profile_credential_type = None
    request_cert_url_name = 'pki:issuing_cas-request-cert-est'
    cancel_url_name = 'pki:issuing_cas'


class IssuingCaDefineCertContentCsrView(IssuingCaDefineCertContentMixin, FormView[CertificateIssuanceForm]):
    """Define certificate content for an externally issued CSR."""

    form_class = CertificateIssuanceForm
    template_name = 'pki/issuing_cas/define_cert_content.html'
    ca_type_filter = CaModel.CaTypeChoice.REMOTE_ISSUING_CSR
    redirect_url_name = 'pki:issuing_cas-external-csr'

    def get_success_message(self) -> str:
        """Get the success message for the form submission."""
        return _('Certificate content defined. Please download the CSR and upload the issued certificate.')


class IssuingCaExternalCsrView(LoggerMixin, IssuingCaContextMixin, FormView[IssuingCaExternalCsrCertificateForm]):
    """Generate and download a CSR, then accept its externally issued certificate."""

    form_class = IssuingCaExternalCsrCertificateForm
    template_name = 'pki/issuing_cas/external_csr.html'

    def dispatch(self, request: HttpRequest, *args: Any, **kwargs: Any) -> HttpResponse:
        """Only CA managers may complete an external-CSR provisioning."""
        if not request.user.has_perm(AppPermissions.MANAGE_CAS):
            raise PermissionDenied
        return cast('HttpResponse', super().dispatch(request, *args, **kwargs))

    def get_ca(self) -> CaModel:
        """Get the pending external-CSR issuing CA."""
        return get_object_or_404(
            CaModel.objects.filter(ca_type=CaModel.CaTypeChoice.REMOTE_ISSUING_CSR),
            pk=self.kwargs['pk'],
        )

    def get_form_kwargs(self) -> dict[str, Any]:
        """Add the pending CA to the upload form."""
        kwargs = super().get_form_kwargs()
        kwargs['instance'] = self.get_ca()
        return kwargs

    def _build_csr(self, ca: CaModel) -> x509.CertificateSigningRequest:
        """Build the CSR from the selected certificate profile and saved content."""
        cert_profile_pk = self.request.session.get(f'cert_profile_pk_{ca.pk}')
        cert_content_data = self.request.session.get(f'cert_content_data_{ca.pk}')
        if not cert_content_data:
            msg = 'Certificate content is missing. Please define it first.'
            raise ValueError(msg)
        if not cert_profile_pk:
            msg = 'Certificate profile is missing. Please define the certificate content again.'
            raise ValueError(msg)
        if ca.credential is None:
            msg = 'Issuing CA credential is missing. The CSR cannot be generated.'
            raise ValueError(msg)

        cert_profile = CertificateProfileModel.objects.get(pk=cert_profile_pk)
        request_data = self._build_request_data_from_form(cert_content_data)
        context = CmpCertificateRequestContext(
            operation='certification',
            protocol='cmp',
            domain=None,
            cert_profile_str=cert_profile.unique_name,
            certificate_profile_model=cert_profile,
            allow_ca_certificate_request=True,
        )
        context.request_data = request_data
        context.owner_credential = ca.credential
        csr_builder = ProfileAwareCsrBuilder()
        csr_builder.process_operation(context)
        return csr_builder.get_csr()

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        """Add the generated CSR and pending CA to the page context."""
        context = super().get_context_data(**kwargs)
        ca = self.get_ca()
        cert_content_data = self.request.session.get(f'cert_content_data_{ca.pk}')
        context['has_cert_content'] = bool(cert_content_data)
        if cert_content_data:
            context['cert_content_summary'] = self._build_cert_content_summary(cert_content_data)
        try:
            csr = self._build_csr(ca)
            context['csr_pem'] = csr.public_bytes(serialization.Encoding.PEM).decode('ascii')
        except (CertificateProfileModel.DoesNotExist, ValueError, ProfileValidationError) as exception:
            context['csr_error'] = str(exception)
        context['issuing_ca'] = ca
        return context

    def _build_cert_content_summary(self, cert_content_data: dict[str, Any]) -> dict[str, Any]:
        """Build the certificate-content summary shown on the CSR page."""
        subject_labels = {
            'common_name': 'Common Name (CN)',
            'organization_name': 'Organization (O)',
            'organizational_unit_name': 'Organizational Unit (OU)',
            'country_name': 'Country (C)',
            'state_or_province_name': 'State/Province (ST)',
            'locality_name': 'Locality (L)',
            'email_address': 'Email Address',
        }
        san_labels = {
            'dns_names': 'DNS Names',
            'ip_addresses': 'IP Addresses',
            'rfc822_names': 'Email Addresses',
            'uris': 'URIs',
        }
        subject = {
            label: cert_content_data[field_name]
            for field_name, label in subject_labels.items()
            if cert_content_data.get(field_name)
        }
        san = {
            label: cert_content_data[field_name]
            for field_name, label in san_labels.items()
            if cert_content_data.get(field_name)
        }
        validity_parts = [
            f'{cert_content_data[field_name]} {label}'
            for field_name, label in (
                ('days', 'days'),
                ('hours', 'hours'),
                ('minutes', 'minutes'),
                ('seconds', 'seconds'),
            )
            if cert_content_data.get(field_name)
        ]
        return {
            'subject': subject,
            'san': san,
            'validity': ', '.join(validity_parts) if validity_parts else 'Not specified',
        }

    _build_request_data_from_form = staticmethod(build_ca_request_data)

    def get(self, request: HttpRequest, *args: Any, **kwargs: Any) -> HttpResponse:
        """Render the exchange page or download the generated CSR."""
        if request.GET.get('download') == '1':
            try:
                csr = self._build_csr(self.get_ca())
            except (CertificateProfileModel.DoesNotExist, ValueError, ProfileValidationError) as exception:
                messages.error(request, _('Unable to generate CSR: {error}').format(error=str(exception)))
                return redirect('pki:issuing_cas-external-csr', pk=self.kwargs['pk'])

            response = HttpResponse(csr.public_bytes(serialization.Encoding.PEM), content_type='application/pkcs10')
            response['Content-Disposition'] = content_disposition_header(
                as_attachment=True, filename=f'{self.get_ca().unique_name}.csr'
            )
            return response
        return super().get(request, *args, **kwargs)

    def form_valid(self, form: IssuingCaExternalCsrCertificateForm) -> HttpResponse:
        """Attach the externally issued certificate to the managed credential."""
        ca = self.get_ca()
        if ca.credential is None:
            raise ValidationError(_('The Issuing CA credential is missing.'))
        if ca.credential.certificate is not None:
            form.add_error(None, _('The Issuing CA already has a certificate. Use a CA rollover to replace it.'))
            return self.form_invalid(form)

        with transaction.atomic():
            certificate_serializer = form.cleaned_data['certificate']
            certificate_model = CertificateModel.save_certificate(certificate_serializer.as_crypto())
            ca.credential.certificate = certificate_model
            ca.credential.save()
            PrimaryCredentialCertificate.objects.update_or_create(
                credential=ca.credential,
                defaults={'certificate': certificate_model, 'is_primary': True},
            )
        messages.success(self.request, _('Successfully uploaded the externally issued Issuing CA certificate.'))
        return redirect('pki:issuing_cas-config', pk=ca.pk)


class RemoteRaAddRequestCmpMixin(IssuingCaContextMixin):
    """Mixin for CMP RA configuration views."""

    request: HttpRequest

    def get_form_kwargs(self) -> dict[str, Any]:
        """Apply the role selected before the add wizard started."""
        return cast('dict[str, Any]', super().get_form_kwargs()) | {  # type: ignore[misc]
            'ca_role': selected_ca_role(self.request)
        }

    @transaction.atomic
    def form_valid(self, form: IssuingCaAddRequestCmpForm) -> HttpResponse:
        """Handle successful CMP RA configuration submission."""
        if not self.request.user.has_perm(AppPermissions.MANAGE_RAS):
            raise PermissionDenied
        ca = form.save(is_ra_mode=True)
        messages.success(
            self.request,
            _('Successfully configured CMP RA {name}. Please associate a trust store.').format(name=ca.unique_name),
        )
        actor = self.request.user if self.request.user.is_authenticated else None
        audit_security_change(target=ca, actor=actor, before=None, action='created')
        return redirect('pki:issuing_cas-truststore-association', pk=ca.pk)


class IssuingCaAddRequestExternalCsrView(IssuingCaRequestCreationView):
    """View to prepare an external PKI CSR-based Issuing CA configuration."""

    form_class = IssuingCaAddRequestExternalCsrForm
    template_name = 'pki/issuing_cas/add/request_external_csr.html'


class IssuingCaAddRequestCmpView(UserPermissionRequiredMixin, IssuingCaContextMixin, CmpRequestView):
    """Request an Issuing CA certificate using CMP (abstract CMP request wizard)."""

    permission_required = AppPermissions.MANAGE_CAS
    form_class = IssuingCaRequestCmpForm
    template_name = 'pki/issuing_cas/add/request_cmp.html'
    credential_type = CredentialModel.CredentialTypeChoice.ISSUING_CA
    session_scope = 'issuing-ca-cmp'
    truststore_url_name = 'pki:issuing_cas-cmp-truststore-association'

    def get_initial(self) -> dict[str, Any]:
        """Carry the role selected before the add wizard into the request form."""
        return super().get_initial() | {'ca_role': selected_ca_role(self.request)}


class IssuingCaCmpTruststoreAssociationView(
    UserPermissionRequiredMixin, IssuingCaContextMixin, CertificateTruststoreAssociationView
):
    """Associate the trust store for the CMP Issuing CA request."""

    permission_required = AppPermissions.MANAGE_CAS
    template_name = 'pki/issuing_cas/truststore_association.html'
    credential_type = CredentialModel.CredentialTypeChoice.ISSUING_CA
    session_scope = 'issuing-ca-cmp'
    content_url_name = 'pki:issuing_cas-define-cert-content-cmp'
    truststore_intended_usage = TruststoreModel.IntendedUsage.ISSUING_CA_CHAIN
    truststore_info_label = 'CMP:'
    truststore_info_text = (
        'Select or import the Issuing CA certificate of the remote PKI. '
        'It is used to identify the recipient CA and verify CMP responses.'
    )


class RemoteRaAddRequestCmpView(RemoteRaAddRequestCmpMixin, FormView[IssuingCaAddRequestCmpForm]):
    """View to configure a remote CMP RA (Registration Authority)."""

    form_class = IssuingCaAddRequestCmpForm
    template_name = 'pki/issuing_cas/add/cmp_ra.html'


class RemoteRaAddRequestEstMixin(IssuingCaContextMixin):
    """Mixin for EST RA configuration views."""

    request: HttpRequest

    def get_form_kwargs(self) -> dict[str, Any]:
        """Apply the role selected before the add wizard started."""
        return cast('dict[str, Any]', super().get_form_kwargs()) | {  # type: ignore[misc]
            'ca_role': selected_ca_role(self.request)
        }

    @transaction.atomic
    def form_valid(self, form: IssuingCaAddRequestEstForm) -> HttpResponse:
        """Handle successful EST RA configuration submission."""
        if not self.request.user.has_perm(AppPermissions.MANAGE_RAS):
            raise PermissionDenied
        ca = form.save(is_ra_mode=True)
        messages.success(
            self.request,
            _(
                'Successfully configured EST RA {name}. Associate the CA chain trust store to establish '
                'the RA certificate, then optionally a TLS trust store.'
            ).format(name=ca.unique_name),
        )
        actor = self.request.user if self.request.user.is_authenticated else None
        audit_security_change(target=ca, actor=actor, before=None, action='created')
        return redirect('pki:issuing_cas-truststore-association', pk=ca.pk)


class RemoteRaAddRequestEstView(RemoteRaAddRequestEstMixin, FormView[IssuingCaAddRequestEstForm]):
    """View to configure a remote EST RA (Registration Authority)."""

    form_class = IssuingCaAddRequestEstForm
    template_name = 'pki/issuing_cas/add/est_ra.html'


class IssuingCaDefineCertContentCmpView(
    UserPermissionRequiredMixin, IssuingCaContextMixin, CertificateDefineCertContentView
):
    """Define certificate content for the CMP Issuing CA request."""

    permission_required = AppPermissions.MANAGE_CAS
    credential_type = CredentialModel.CredentialTypeChoice.ISSUING_CA
    session_scope = 'issuing-ca-cmp'
    default_profile_name = 'issuing_ca'
    profile_credential_type = None
    request_cert_url_name = 'pki:issuing_cas-request-cert-cmp'
    cancel_url_name = 'pki:issuing_cas'


class IssuingCaConfigView(UserPermissionRequiredMixin, LoggerMixin, IssuingCaContextMixin, DetailView[CaModel]):
    """View to display the details of an Issuing CA."""

    permission_required = AppPermissions.MANAGE_CAS
    model = CaModel
    success_url = reverse_lazy('pki:issuing_cas')
    ignore_url = reverse_lazy('pki:issuing_cas')
    template_name = 'pki/issuing_cas/config.html'
    context_object_name = 'issuing_ca'

    def get_queryset(self) -> QuerySet[CaModel, CaModel]:
        """Return only issuing CAs."""
        return (
            super()
            .get_queryset()
            .exclude(ca_type__in=[CaModel.CaTypeChoice.KEYLESS, CaModel.CaTypeChoice.AUTOGEN_ROOT])
        )

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        """Adds the issued certificates to the context.

        Args:
            **kwargs: Keyword arguments passed to super().get_context_data()

        Returns:
            The context to render the page.
        """
        context = super().get_context_data(**kwargs)
        issuing_ca = self.get_object()

        ca_cert = issuing_ca.ca_certificate_model
        if ca_cert:
            issuer_public_bytes = ca_cert.subject_public_bytes
            issued_certificates = CertificateModel.objects.filter(issuer_public_bytes=issuer_public_bytes)
        else:
            issued_certificates = CertificateModel.objects.none()

        context['issued_certificates'] = issued_certificates
        context['active_crl'] = issuing_ca.get_active_crl()

        if 'crl_cycle_form' not in context:
            context['crl_cycle_form'] = IssuingCaCrlCycleForm(instance=issuing_ca)

        if issuing_ca.is_issuing_ca and issuing_ca.credential:
            context['certificate_chain'] = issuing_ca.credential.ordered_certificate_chain_queryset
        elif issuing_ca.chain_truststore:
            if issuing_ca.ca_type in [CaModel.CaTypeChoice.REMOTE_EST_RA, CaModel.CaTypeChoice.REMOTE_CMP_RA]:
                context['certificate_chain'] = issuing_ca.chain_truststore.truststoreordermodel_set.filter(
                    order__gt=0
                ).order_by('order')
            else:
                context['certificate_chain'] = issuing_ca.chain_truststore.truststoreordermodel_set.order_by('order')
        else:
            context['certificate_chain'] = []

        # --- CA Rollover context ---
        active_rollover = CaRolloverService.get_active_rollover(issuing_ca)
        context['active_rollover'] = active_rollover
        context['rollover_history'] = CaRolloverModel.objects.filter(
            old_issuing_ca=issuing_ca,
            state__in=[CaRolloverState.COMPLETED, CaRolloverState.CANCELLED],
        ).order_by('-planned_at')[:10]

        has_completed = CaRolloverService.has_completed_rollover(issuing_ca)
        context['rollover_completed'] = has_completed

        if active_rollover is None and not has_completed:
            context['rollover_form'] = ImportCaRolloverForm()
            context['available_strategies'] = CaRolloverService.get_available_strategies()
        else:
            context['rollover_form'] = None
            context['available_strategies'] = []

        return context

    def get(self, request: HttpRequest, *args: Any, **kwargs: Any) -> HttpResponse:
        """Handle GET requests."""
        return super().get(request, *args, **kwargs)

    def post(self, request: HttpRequest, *_args: Any, **_kwargs: Any) -> HttpResponse:
        """Handle POST request to update CRL cycle settings."""
        if not request.user.has_perm(AppPermissions.MANAGE_CAS):
            raise PermissionDenied
        issuing_ca = self.get_object()
        self.object = issuing_ca

        if not issuing_ca.is_active:
            messages.error(
                request, _('Cannot update settings for Issuing CA %s: CA is deactivated.') % issuing_ca.unique_name
            )
            return redirect('pki:issuing_cas-config', pk=issuing_ca.pk)

        form = IssuingCaCrlCycleForm(request.POST, instance=issuing_ca)

        if form.is_valid():
            with security_change(target=issuing_ca, actor=request.user):
                form.save()
            messages.success(request, _('CRL cycle settings updated successfully.'))
            return redirect('pki:issuing_cas-config', pk=issuing_ca.pk)

        context = self.get_context_data()
        context['crl_cycle_form'] = form
        return self.render_to_response(context)


def _complete_rollover_for_state(state: dict[str, Any], ca: CaModel) -> None:
    """Attach a certificate-request result to the rollover that started it."""
    rollover_pk = state.get('rollover_pk')
    if not rollover_pk:
        return
    rollover = CaRolloverModel.objects.filter(
        pk=rollover_pk,
        state=CaRolloverState.AWAITING_NEW_CA,
        new_issuing_ca__isnull=True,
    ).first()
    if rollover is None:
        return
    rollover.new_issuing_ca = ca
    rollover.save(update_fields=['new_issuing_ca'])
    CaRolloverService.complete_awaiting_rollover_for_ca(ca)


class IssuingCaRequestCertEstView(UserPermissionRequiredMixin, IssuingCaContextMixin, EstRequestCertView):
    """Review the EST request, then create the Issuing CA from the issued certificate."""

    permission_required = AppPermissions.MANAGE_CAS
    title = 'Request CA Certificate via EST'
    description = 'Review the request and enroll the Issuing CA certificate from the external EST PKI.'
    credential_type = CredentialModel.CredentialTypeChoice.ISSUING_CA
    session_scope = 'issuing-ca-est'
    allow_ca_certificate_request = True
    edit_url_name = 'pki:issuing_cas-define-cert-content-est'
    request_cert_url_name = 'pki:issuing_cas-request-cert-est'
    cancel_url_name = 'pki:issuing_cas'

    def build_request_data_for_enrollment(self, content: dict[str, Any]) -> dict[str, Any]:
        """Build the CA-specific request data contract."""
        return build_ca_request_data(content)

    def finalize(
        self,
        credential: CredentialModel,
        issued_cert: Any,
        extra_certs: list[Any],
        truststore: TruststoreModel,
    ) -> CaModel:
        """Create the Issuing CA from the EST-issued certificate."""
        profile = get_object_or_404(CertificateProfileModel, pk=self.state.get('profile_pk'))
        ca = finalize_est_issuing_ca(
            credential=credential,
            issued_cert=issued_cert,
            extra_certs=extra_certs,
            truststore=truststore,
            cert_profile=profile,
            unique_name=self.state['unique_name'],
            remote_host=self.state['remote_host'],
            remote_port=self.state['remote_port'],
            remote_path=self.state['remote_path'],
            est_username=self.state['est_username'],
            est_password=self.state['est_password'],
            ca_role=CaModel.CaRole(int(self.state.get('ca_role', CaModel.CaRole.ISSUING))),
        )
        _complete_rollover_for_state(self.state, ca)
        return ca

    def _redirect_after_finalize(self, result: CaModel) -> HttpResponse:
        """Return to the created CA's configuration page."""
        return redirect('pki:issuing_cas-config', pk=result.pk)


class IssuingCaRequestCertCmpView(UserPermissionRequiredMixin, IssuingCaContextMixin, CmpRequestCertView):
    """Review the CMP request, then create the Issuing CA from the issued certificate."""

    permission_required = AppPermissions.MANAGE_CAS
    title = 'Request CA Certificate via CMP'
    description = 'Review the request and enroll the Issuing CA certificate from the external PKI via CMP.'
    credential_type = CredentialModel.CredentialTypeChoice.ISSUING_CA
    session_scope = 'issuing-ca-cmp'
    allow_ca_certificate_request = True
    edit_url_name = 'pki:issuing_cas-define-cert-content-cmp'
    request_cert_url_name = 'pki:issuing_cas-request-cert-cmp'
    cancel_url_name = 'pki:issuing_cas'

    def build_request_data_for_enrollment(self, content: dict[str, Any]) -> dict[str, Any]:
        """Build the CA-specific request data contract."""
        return build_ca_request_data(content)

    def finalize(
        self,
        credential: CredentialModel,
        issued_cert: Any,
        extra_certs: list[Any],
        truststore: TruststoreModel,
    ) -> CaModel:
        """Create the Issuing CA from the CMP-issued certificate and chain."""
        profile = get_object_or_404(CertificateProfileModel, pk=self.state.get('profile_pk'))
        ca = finalize_cmp_issuing_ca(
            credential=credential,
            issued_cert=issued_cert,
            chain_certs=extra_certs,
            truststore=truststore,
            cert_profile=profile,
            unique_name=self.state['unique_name'],
            remote_host=self.state['remote_host'],
            remote_port=self.state['remote_port'],
            remote_path=self.state['remote_path'],
            cmp_shared_secret=self.state['cmp_shared_secret'],
            cmp_sender_kid=self.state.get('cmp_sender_kid'),
            ca_role=CaModel.CaRole(int(self.state.get('ca_role', CaModel.CaRole.ISSUING))),
        )
        _complete_rollover_for_state(self.state, ca)
        return ca

    def _redirect_after_finalize(self, result: CaModel) -> HttpResponse:
        """Return to the created CA's configuration page."""
        return redirect('pki:issuing_cas-config', pk=result.pk)


class KeylessCaConfigView(UserPermissionRequiredMixin, LoggerMixin, KeylessCaContextMixin, DetailView[CaModel]):
    """View to display the details of a Keyless CA."""

    permission_required = AppPermissions.MANAGE_CAS
    http_method_names = ('get',)

    model = CaModel
    success_url = reverse_lazy('pki:cas')
    ignore_url = reverse_lazy('pki:cas')
    template_name = 'pki/keyless_cas/config.html'
    context_object_name = 'keyless_ca'

    def get_queryset(self) -> QuerySet[CaModel, CaModel]:
        """Return only keyless CAs."""
        return super().get_queryset().filter(ca_type=CaModel.CaTypeChoice.KEYLESS)

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        """Add active CRL information and a safe return destination."""
        context = super().get_context_data(**kwargs)
        ca = context['keyless_ca']
        context['active_crl'] = ca.get_active_crl()
        back = self.request.GET.get('back', '')
        valid_back = (
            back.startswith('/')
            and not back.startswith('//')
            and url_has_allowed_host_and_scheme(
                back, allowed_hosts={self.request.get_host()}, require_https=self.request.is_secure()
            )
        )
        context['back_url'] = back if valid_back else reverse('pki:cas')
        return context


class IssuedCertificatesListView(UserPermissionRequiredMixin, IssuingCaContextMixin, ListView[CertificateModel]):
    """View to display all certificates issued by a specific Issuing CA."""

    permission_required = AppPermissions.MANAGE_CAS
    model = CertificateModel
    template_name = 'pki/issuing_cas/issued_certificates.html'
    context_object_name = 'issued_certificates'
    paginate_by = UIConfig.paginate_by

    def get_queryset(self) -> QuerySet[CertificateModel, CertificateModel]:
        """Gets the required and filtered QuerySet.

        Returns:
            The filtered QuerySet.
        """
        issuing_ca = get_object_or_404(
            CaModel.objects.exclude(ca_type__in=[CaModel.CaTypeChoice.KEYLESS, CaModel.CaTypeChoice.AUTOGEN_ROOT]),
            pk=self.kwargs['pk'],
        )

        return issuing_ca.get_issued_certificates().select_related('revoked_certificate').order_by('common_name', 'pk')

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        """Adds the issuing ca model object to the context.

        Args:
            **kwargs: Keyword arguments passed to super().get_context_data()

        Returns:
            The context to render the page.
        """
        context = super().get_context_data(**kwargs)
        context['issuing_ca'] = get_object_or_404(
            CaModel.objects.exclude(ca_type__in=[CaModel.CaTypeChoice.KEYLESS, CaModel.CaTypeChoice.AUTOGEN_ROOT]),
            pk=self.kwargs['pk'],
        )
        return context


class IssuingCaDetailView(UserPermissionRequiredMixin, IssuingCaContextMixin, DetailView[CaModel]):
    """Detail view for an Issuing CA."""

    permission_required = AppPermissions.MANAGE_CAS
    model = CaModel
    success_url = reverse_lazy('pki:issuing_cas')
    ignore_url = reverse_lazy('pki:issuing_cas')
    template_name = 'pki/issuing_cas/details.html'
    context_object_name = 'issuing_ca'

    def get_queryset(self) -> QuerySet[CaModel, CaModel]:
        """Return only issuing CAs (excluding RAs and keyless CAs)."""
        return (
            super()
            .get_queryset()
            .exclude(
                ca_type__in=[
                    CaModel.CaTypeChoice.KEYLESS,
                    CaModel.CaTypeChoice.AUTOGEN_ROOT,
                    CaModel.CaTypeChoice.REMOTE_EST_RA,
                    CaModel.CaTypeChoice.REMOTE_CMP_RA,
                ]
            )
        )


class IssuingCaBulkDeleteConfirmView(IssuingCaContextMixin, AuditedBulkDeleteView):
    """View to confirm the deletion of multiple Issuing CAs."""

    model = CaModel
    success_url = reverse_lazy('pki:issuing_cas')
    ignore_url = reverse_lazy('pki:issuing_cas')
    template_name = 'pki/issuing_cas/confirm_delete.html'
    context_object_name = 'issuing_cas'

    delete_permission = AppPermissions.MANAGE_CAS
    protected_error_message = gettext_lazy(
        'Cannot delete the selected Issuing CA(s) because they are referenced by other objects.'
    )
    delete_success_message = gettext_lazy('Successfully deleted {count} Issuing CA(s).')

    def get(self, request: HttpRequest, *args: Any, **kwargs: Any) -> HttpResponse:
        """Handle GET requests."""
        queryset = self.get_queryset()
        if not queryset.exists():
            messages.error(request, _('No Issuing CAs selected for deletion.'))
            return HttpResponseRedirect(self.success_url)
        return super().get(request, *args, **kwargs)

    def get_queryset(self) -> QuerySet[CaModel, CaModel]:
        """Return only issuing CAs."""
        return (
            super()
            .get_queryset()
            .exclude(ca_type__in=[CaModel.CaTypeChoice.KEYLESS, CaModel.CaTypeChoice.AUTOGEN_ROOT])
        )


class IssuingCaCrlGenerationView(UserPermissionRequiredMixin, IssuingCaContextMixin, DetailView[CaModel]):
    """View to manually generate a CRL for an Issuing CA."""

    model = CaModel
    success_url = reverse_lazy('pki:issuing_cas')
    ignore_url = reverse_lazy('pki:issuing_cas')
    context_object_name = 'issuing_ca'

    http_method_names = ('post',)
    permission_required = AppPermissions.MANAGE_CAS

    def get_queryset(self) -> QuerySet[CaModel, CaModel]:
        """Return only issuing CAs."""
        return (
            super()
            .get_queryset()
            .exclude(ca_type__in=[CaModel.CaTypeChoice.KEYLESS, CaModel.CaTypeChoice.AUTOGEN_ROOT])
        )

    def post(self, request: HttpRequest, *args: Any, **kwargs: Any) -> HttpResponse:
        """Generate a CRL for the Issuing CA after a CSRF-protected submission."""
        del args
        del kwargs

        issuing_ca = self.get_object()

        if not issuing_ca.is_active:
            messages.error(
                request, _('Cannot generate CRL for Issuing CA %s: CA is deactivated.') % issuing_ca.unique_name
            )
            return redirect('pki:issuing_cas-config', pk=issuing_ca.pk)

        if issuing_ca.issue_crl(crl_validity_hours=issuing_ca.crl_validity_hours):
            messages.success(request, _('CRL for Issuing CA %s has been generated.') % issuing_ca.unique_name)
        else:
            messages.error(request, _('Failed to generate CRL for Issuing CA %s.') % issuing_ca.unique_name)
        next_url = request.GET.get('next')
        if next_url and url_has_allowed_host_and_scheme(next_url, allowed_hosts=[request.get_host()]):
            return redirect(next_url)
        return redirect('pki:issuing_cas-config', pk=issuing_ca.pk)


class CrlDownloadView(IssuingCaContextMixin, DetailView[CaModel]):
    """Unauthenticated view to download the certificate revocation list of any CA."""

    http_method_names = ('get',)

    model = CaModel
    success_url = reverse_lazy('pki:issuing_cas')
    ignore_url = reverse_lazy('pki:issuing_cas')
    context_object_name = 'ca'

    def get_queryset(self) -> QuerySet[CaModel, CaModel]:
        """Return all CAs."""
        return super().get_queryset().all()

    def get(self, request: HttpRequest, *args: Any, **kwargs: Any) -> HttpResponse:
        """Download the CRL of the CA."""
        del args
        del kwargs

        ca = self.get_object()
        crl_pem = ca.crl_pem
        if not crl_pem:
            messages.warning(request, _('No CRL available for CA %s.') % ca.unique_name)
            return redirect('pki:issuing_cas')
        encoding = request.GET.get('encoding', '').lower()
        if encoding == 'der':
            pem_lines = [line.strip() for line in crl_pem.splitlines() if line and not line.startswith('-----')]
            b64data = ''.join(pem_lines)
            try:
                crl_der = b64decode(b64data)
            except (binascii.Error, ValueError) as exc:
                messages.error(
                    request,
                    _('Failed to convert CRL to DER for CA %s: %s') % (ca.unique_name, str(exc)),
                )
                return redirect('pki:issuing_cas')

            response = HttpResponse(crl_der, content_type='application/pkix-crl')
            response['Content-Disposition'] = content_disposition_header(
                as_attachment=True, filename=f'{ca.unique_name}.crl.der'
            )
        else:
            response = HttpResponse(crl_pem, content_type='application/x-pem-file')
            response['Content-Disposition'] = content_disposition_header(
                as_attachment=True, filename=f'{ca.unique_name}.crl'
            )
        return response


class CanManageIssuingCas(BasePermission):
    """Allow only users permitted to manage issuing CAs."""

    def has_permission(self, request: Request, _view: Any) -> bool:
        """Check if the user has permission to manage issuing CAs."""
        return bool(request.user and request.user.is_authenticated and request.user.has_perm(AppPermissions.MANAGE_CAS))


@extend_schema(tags=['Issuing-CA'])
@extend_schema_view(
    list=extend_schema(summary='List Issuing CAs', description='Retrieve all Issuing CAs from the database.'),
)
class IssuingCaViewSet(LoggerMixin, viewsets.ModelViewSet[CaModel]):
    """ViewSet for managing Issuing CA instances via REST API."""

    queryset = (
        CaModel.queryset_with_crl_summary()
        .exclude(ca_type__in=[CaModel.CaTypeChoice.KEYLESS, CaModel.CaTypeChoice.AUTOGEN_ROOT])
        .order_by('-created_at')
    )
    serializer_class = IssuingCaSerializer
    permission_classes = (CanManageIssuingCas,)
    filter_backends = (
        DjangoFilterBackend,
        filters.SearchFilter,
        filters.OrderingFilter,
    )
    filterset_fields: ClassVar = ['unique_name', 'is_active']
    search_fields: ClassVar = ['unique_name', 'credential__certificate__common_name']
    ordering_fields: ClassVar = ['unique_name', 'created_at', 'updated_at']

    http_method_names = ['get', 'post', 'head', 'options']  # noqa: RUF012

    @extend_schema(
        summary='Retrieve Issuing CA',
        description='Retrieve details of a specific Issuing CA by ID.',
    )
    def retrieve(self, request: Request, *args: Any, **kwargs: Any) -> Response:
        """API endpoint to get a single Issuing CA by ID."""
        return super().retrieve(request, *args, **kwargs)

    @extend_schema(
        summary='Import Issuing CA from PEM files',
        description=(
            'Import a new Issuing CA by supplying the private key, CA certificate, and an '
            'optional certificate chain as PEM-encoded strings. '
            'The certificate must be a CA certificate with keyCertSign and cRLSign key usages.'
        ),
        request=IssuingCaImportSerializer,
        responses={
            201: IssuingCaSerializer,
            400: OpenApiTypes.OBJECT,
        },
        examples=[
            OpenApiExample(
                name='Import Issuing CA',
                summary='Import an Issuing CA from separate PEM strings',
                value={
                    'unique_name': 'my-issuing-ca',
                    'private_key_pem': '-----BEGIN EC PRIVATE KEY-----\n...\n-----END EC PRIVATE KEY-----',
                    'private_key_password': '',
                    'ca_certificate_pem': '-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----',
                    'certificate_chain_pem': '-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----',
                },
                request_only=True,
            ),
        ],
    )
    @transaction.atomic
    def create(self, request: Request, **_kwargs: Any) -> Response:
        """Import a new Issuing CA from PEM-encoded key, certificate, and optional chain."""
        serializer = IssuingCaImportSerializer(data=request.data)
        if not serializer.is_valid():
            return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)

        error_response, credential_serializer, unique_name, cert, _pk = self._build_credential_from_import_data(
            serializer.validated_data
        )
        if error_response is not None:
            return error_response

        mixin = IssuingCaImportMixin()
        chain = list(credential_serializer.additional_certificates or [])
        try:
            issuing_ca = mixin._finalize_issuing_ca_creation(  # noqa: SLF001
                unique_name or None, cert, credential_serializer, chain
            )
        except ValidationError as exc:
            return Response({'detail': exc.messages}, status=status.HTTP_400_BAD_REQUEST)

        audit_security_change(target=issuing_ca, actor=request.user, before=None, action='created')
        response_serializer = IssuingCaSerializer(issuing_ca)
        return Response(response_serializer.data, status=status.HTTP_201_CREATED)

    def _build_credential_from_import_data(self, data: dict[str, Any]) -> tuple[Response | None, Any, str, Any, Any]:
        """Parse and validate PEM inputs; return an error Response or the built credential components."""
        from trustpoint_core.serializer import (  # noqa: PLC0415
            CertificateCollectionSerializer,
            CertificateSerializer,
            CredentialSerializer,
            PrivateKeySerializer,
        )

        mixin = IssuingCaImportMixin()
        unique_name: str = data.get('unique_name', '') or ''
        private_key_pem: str = data['private_key_pem']
        private_key_password: str = data.get('private_key_password', '') or ''
        ca_certificate_pem: str = data['ca_certificate_pem']
        certificate_chain_pem: str = data.get('certificate_chain_pem', '') or ''

        try:
            password_bytes = private_key_password.encode('utf-8') if private_key_password else None
            private_key_serializer = PrivateKeySerializer.from_bytes(private_key_pem.encode('utf-8'), password_bytes)
        except Exception:  # noqa: BLE001
            err: Response = Response(
                {'private_key_pem': 'Failed to parse private key. Check the PEM encoding and password.'},
                status=status.HTTP_400_BAD_REQUEST,
            )
            return err, None, unique_name, None, None

        try:
            ca_certificate_serializer = CertificateSerializer.from_bytes(ca_certificate_pem.encode('utf-8'))
        except Exception:  # noqa: BLE001
            err = Response(
                {'ca_certificate_pem': 'Failed to parse CA certificate. Check the PEM encoding.'},
                status=status.HTTP_400_BAD_REQUEST,
            )
            return err, None, unique_name, None, None

        cert_crypto = ca_certificate_serializer.as_crypto()
        try:
            mixin._validate_ca_certificate(cert_crypto)  # noqa: SLF001
            mixin._check_duplicate_issuing_ca(cert_crypto)  # noqa: SLF001
        except ValidationError as exc:
            err = Response({'ca_certificate_pem': exc.message}, status=status.HTTP_400_BAD_REQUEST)
            return err, None, unique_name, None, None

        ca_certificate_chain_serializer = None
        if certificate_chain_pem:
            try:
                ca_certificate_chain_serializer = CertificateCollectionSerializer.from_bytes(
                    certificate_chain_pem.encode('utf-8')
                )
            except Exception:  # noqa: BLE001
                err = Response(
                    {'certificate_chain_pem': 'Failed to parse certificate chain. Check the PEM encoding.'},
                    status=status.HTTP_400_BAD_REQUEST,
                )
                return err, None, unique_name, None, None

        credential_serializer = CredentialSerializer.from_serializers(
            private_key_serializer=private_key_serializer,
            certificate_serializer=ca_certificate_serializer,
            certificate_collection_serializer=ca_certificate_chain_serializer,
        )

        try:
            cert, pk = mixin._validate_credential_components(credential_serializer)  # noqa: SLF001
        except ValidationError as exc:
            return Response({'detail': exc.message}, status=status.HTTP_400_BAD_REQUEST), None, unique_name, None, None

        mixin._prepare_credential_serializer(credential_serializer, unique_name or None, pk)  # noqa: SLF001
        return None, credential_serializer, unique_name, cert, pk

    @extend_schema(
        summary='Generate CRL',
        description=(
            'Manually generate a new Certificate Revocation List (CRL) for this Issuing CA. '
            'No request body is required.'
        ),
        request=inline_serializer(name='Empty', fields={}),
        responses={
            200: OpenApiTypes.OBJECT,
            500: OpenApiTypes.OBJECT,
        },
        examples=[
            OpenApiExample(
                name='CRL Generated',
                value={
                    'message': 'CRL generated successfully for Issuing CA "MyCA".',
                    'last_crl_issued_at': '2025-12-02T16:30:00Z',
                },
                response_only=True,
                status_codes=[200],
                media_type='application/json',
            ),
            OpenApiExample(
                name='Server Error',
                value={'detail': 'Failed to generate CRL'},
                response_only=True,
                status_codes=[500],
                media_type='application/json',
            ),
        ],
    )
    @action(
        detail=True,
        methods=['post'],
        permission_classes=[IsAuthenticated],
        url_path='generate-crl',
    )
    def generate_crl(self, _request: Request, pk: int | None = None, **_kwargs: Any) -> Response:
        """Generate a new CRL for this Issuing CA."""
        if not _request.user.has_perm(AppPermissions.MANAGE_CAS):
            raise PermissionDenied
        del pk  # not needed, but passed by DRF
        ca = self.get_object()

        if ca.issue_crl(crl_validity_hours=ca.crl_validity_hours):
            return Response(
                {
                    'message': f'CRL generated successfully for Issuing CA "{ca.unique_name}".',
                    'last_crl_issued_at': ca.last_crl_issued_at,
                },
                status=status.HTTP_200_OK,
            )

        return Response(
            {'error': f'Failed to generate CRL for Issuing CA "{ca.unique_name}".'},
            status=status.HTTP_500_INTERNAL_SERVER_ERROR,
        )

    @extend_schema(
        summary='Download CRL',
        description=(
            'Download the Certificate Revocation List (CRL) for this Issuing CA. '
            'Requires authentication. '
            'Supports both PEM (default) and DER formats via the format query parameter. '
            'If no CRL is available, use the POST /api/issuing-cas/<pk>/generate-crl/ endpoint to generate one first.'
        ),
        parameters=[
            OpenApiParameter(
                'encoding',
                location=OpenApiParameter.QUERY,
                description='CRL encoding: "pem" (default) or "der"',
                type=OpenApiTypes.STR,
                enum=['pem', 'der'],
                default='pem',
            ),
        ],
        responses={200: OpenApiTypes.OBJECT, 400: OpenApiTypes.OBJECT, 404: OpenApiTypes.OBJECT},
        examples=[
            OpenApiExample(
                name='CRL Generated',
                value={
                    'detail': 'CRL file downloaded successfully.',
                },
                response_only=True,
                status_codes=[200],
                media_type='application/json',
            ),
            OpenApiExample(
                name='Invalid format parameter',
                value={
                    'error': 'No CRL available for Issuing CA "MyCA".',
                    'hint': 'Generate a CRL first using POST /api/issuing-cas/1/generate-crl/',
                },
                response_only=True,
                status_codes=[400],
                media_type='application/json',
            ),
            OpenApiExample(
                name='Not Found',
                value={
                    'error': 'No CRL available for Issuing CA "MyCA".',
                    'hint': 'Generate a CRL first using POST /api/issuing-cas/1/generate-crl/',
                },
                response_only=True,
                status_codes=[404],
                media_type='application/json',
            ),
        ],
    )
    @action(
        detail=True,
        methods=['get'],
        permission_classes=[IsAuthenticated],
        url_path='crl',
    )
    def crl(self, request: Request, pk: int | None = None, **_kwargs: Any) -> Response | HttpResponse:
        """Download the CRL for this Issuing CA."""
        del pk  # not needed, but passed by DRF
        ca = self.get_object()
        crl_pem = ca.crl_pem

        if not crl_pem:
            return Response(
                {
                    'error': f'No CRL available for Issuing CA "{ca.unique_name}".',
                    'hint': f'Generate a CRL first using POST /api/issuing-cas/{ca.pk}/generate-crl/',
                },
                status=status.HTTP_404_NOT_FOUND,
            )

        crl_format = request.GET.get('encoding', 'pem').lower()

        if crl_format not in ('pem', 'der'):
            return Response(
                {'error': 'Invalid format parameter. Must be "pem" or "der".'},
                status=status.HTTP_400_BAD_REQUEST,
            )

        if crl_format == 'pem':
            response = HttpResponse(crl_pem, content_type='application/x-pem-file')
            response['Content-Disposition'] = content_disposition_header(
                as_attachment=True, filename=f'{ca.unique_name}.crl'
            )
        else:  # der
            try:
                crl_obj = x509.load_pem_x509_crl(crl_pem.encode(), default_backend())
                crl_der = crl_obj.public_bytes(encoding=serialization.Encoding.DER)
                response = HttpResponse(crl_der, content_type='application/pkix-crl')
                response['Content-Disposition'] = content_disposition_header(
                    as_attachment=True, filename=f'{ca.unique_name}.crl'
                )
            except (ValueError, TypeError):
                self.logger.exception('Failed to convert CRL to DER format')
                return Response(
                    {'error': 'Failed to convert CRL to DER format'},
                    status=status.HTTP_500_INTERNAL_SERVER_ERROR,
                )

        return response
