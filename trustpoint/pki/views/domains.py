# Copyright (c) 2024 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Views for managing Domains."""

from __future__ import annotations

from collections import defaultdict
from typing import TYPE_CHECKING, Any, cast

from django.contrib import messages
from django.core.exceptions import FieldError, PermissionDenied, ValidationError
from django.db import transaction
from django.db.models import Q
from django.db.models.deletion import ProtectedError
from django.forms import BaseModelForm
from django.http import Http404, HttpResponse, HttpResponseRedirect
from django.shortcuts import get_object_or_404
from django.urls import reverse, reverse_lazy
from django.utils.translation import gettext_lazy
from django.utils.translation import gettext_lazy as _
from django.views.generic import DeleteView
from django.views.generic.detail import DetailView
from django.views.generic.edit import CreateView, FormView
from django.views.generic.list import ListView
from django_filters.rest_framework import DjangoFilterBackend
from drf_spectacular.utils import extend_schema, extend_schema_view
from rest_framework import filters, status
from rest_framework.exceptions import ValidationError as ApiValidationError
from rest_framework.permissions import BasePermission
from rest_framework.response import Response
from trustpoint_core.oid import AlgorithmIdentifier

from management.models.organization import OrganizationModel
from management.security_change_audit import audit_security_change, security_change
from pki.filters import DomainFilter
from pki.forms import DevIdAddMethodSelectForm, DevIdRegistrationForm
from pki.models import (
    CaModel,
    CertificateModel,
    CertificateProfileModel,
    DevIdRegistration,
    DomainModel,
    SpiffeIdentityAssignmentModel,
)
from pki.models.domain import DomainAllowedCertificateProfileModel
from pki.models.truststore import TruststoreModel
from pki.serializer.devid_registration import DevIdRegistrationDetailSerializer, DevIdRegistrationSerializer
from pki.serializer.domain import DomainDetailSerializer, DomainSerializer
from pki.services.spiffe import create_spiffe_assignment, update_spiffe_assignment
from pki.views.certificates import CertificateViewPermissionMixin
from shared.api import AuditedModelViewSet
from shared.exports import ExportColumn, ExportConfig, ExportMixin
from shared.views import AuditedBulkDeleteView
from trustpoint.settings import UIConfig
from trustpoint.views.base import (
    ContextDataMixin,
    ListInDetailView,
    SortableTableMixin,
    UserPermissionRequiredMixin,
    safe_sort_param,
)
from users.permissions import AppPermissions

if TYPE_CHECKING:
    from typing import ClassVar

    from django.db.models import QuerySet
    from django.forms import Form
    from django.http import HttpRequest
    from rest_framework.request import Request


class DomainContextMixin(ContextDataMixin):
    """Mixin which adds context_data for the PKI -> Issuing CAs pages."""

    context_page_category = 'pki'
    context_page_name = 'domains'


def _posted_int(request: HttpRequest, key: str) -> int | None:
    """Return a posted integer identifier or ``None`` when it is missing or malformed."""
    try:
        return int(request.POST.get(key, ''))
    except (TypeError, ValueError):
        return None


class DomainTableView(
    UserPermissionRequiredMixin,
    ExportMixin,
    DomainContextMixin,
    SortableTableMixin[DomainModel],
    ListView[DomainModel],
):
    """Domain Table View."""

    permission_required = AppPermissions.MANAGE_DOMAINS
    model = DomainModel
    allowed_sort_relations = frozenset({'issuing_ca__unique_name'})
    template_name = 'pki/domains/domain_table.html'  # Template file
    context_object_name = 'domain-new'
    paginate_by = UIConfig.paginate_by
    default_sort_param = 'unique_name'
    filterset_class = DomainFilter

    def get_export_config(self) -> ExportConfig:
        """Return the CSV export configuration for the domains table."""
        return ExportConfig.from_model(
            DomainModel,
            include=['unique_name', 'issuing_ca', 'created_at'],
            labels={
                'unique_name': str(_('Domain Name')),
                'issuing_ca': str(_('Issuing CA')),
                'created_at': str(_('Created At')),
            },
            extra=[
                ExportColumn(
                    key='signature_suite',
                    label=str(_('Signature Suite')),
                    accessor=self._domain_signature_suite,
                ),
            ],
            filename='domains',
        )

    @staticmethod
    def _domain_signature_suite(domain: Any) -> str:
        """Safely return the signature suite label for a domain."""
        try:
            ss = domain.signature_suite
            if ss is None:
                return '-'
            # For ML-DSA (pure signature scheme), format without hash algorithm
            if hasattr(ss, 'signature_algorithm') and ss.signature_algorithm:
                sig_alg = ss.signature_algorithm
                # Check if it's ML-DSA by comparing with AlgorithmIdentifier constants
                if hasattr(sig_alg, 'value'):
                    if sig_alg.value == AlgorithmIdentifier.ML_DSA_44.dotted_string:
                        return 'ML-DSA-44'
                    if sig_alg.value == AlgorithmIdentifier.ML_DSA_65.dotted_string:
                        return 'ML-DSA-65'
                    if sig_alg.value == AlgorithmIdentifier.ML_DSA_87.dotted_string:
                        return 'ML-DSA-87'
            return str(ss)
        except ValueError:
            return '-'

    def apply_filters(self, qs: QuerySet[DomainModel]) -> QuerySet[DomainModel]:
        """Apply the DomainFilter to the given queryset."""
        self.filterset = DomainFilter(self.request.GET, queryset=qs)
        return cast('QuerySet[DomainModel]', self.filterset.qs)

    def get_queryset(self) -> QuerySet[DomainModel]:
        """Return all domains with the issuing CA relationship prefetched."""
        base_qs = DomainModel.objects.select_related('organization', 'issuing_ca__credential__certificate')
        qs = self.apply_filters(base_qs)
        sort_param = safe_sort_param(
            self.model,
            self.request.GET.get('sort', self.default_sort_param),
            default=self.default_sort_param,
            allowed_relations=self.allowed_sort_relations,
        )
        try:
            return qs.order_by(sort_param)
        except FieldError:
            return qs.order_by(self.default_sort_param)

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        """Add filter state to the context."""
        context = super().get_context_data(**kwargs)
        context['filter'] = getattr(self, 'filterset', None)
        context['filters_active'] = any(
            self.request.GET.get(k) for k in ('unique_name', 'issuing_ca', 'created_at_from', 'created_at_to')
        )
        return context


class DomainCreateView(DomainContextMixin, CreateView[DomainModel, BaseModelForm[DomainModel]]):
    """View to create a new domain."""

    model = DomainModel
    fields = '__all__'
    template_name = 'pki/domains/add.html'
    success_url = reverse_lazy('pki:domains')
    ignore_url = reverse_lazy('pki:domains')

    def get_form(self, _form_class: Any = None) -> Any:
        """Override get_form to filter out keyless CAs and autogen root CAs.

        Only issuing CAs (those with credentials that can sign certificates) should be assignable to domains.
        """
        form = super().get_form()
        form.fields['issuing_ca'].queryset = CaModel.objects.filter(  # type: ignore[attr-defined]
            is_active=True,
            ca_role=CaModel.CaRole.ISSUING,
        ).exclude(
            ca_type__in=[
                CaModel.CaTypeChoice.AUTOGEN_ROOT,
                CaModel.CaTypeChoice.KEYLESS,
            ]
        )
        form.fields['issuing_ca'].empty_label = None  # type: ignore[attr-defined]
        del form.fields['is_active']
        if 'domain_credential_profile' in form.fields:
            del form.fields['domain_credential_profile']
        return form

    def form_valid(self, form: BaseModelForm[DomainModel]) -> HttpResponse:
        """Handle the case where the form is valid."""
        if not self.request.user.has_perm(AppPermissions.MANAGE_DOMAINS):
            raise PermissionDenied
        with transaction.atomic():
            domain = form.save()
            messages.success(
                self.request,
                _('Successfully created domain {name}.').format(name=domain.unique_name),
            )
            actor = self.request.user if self.request.user.is_authenticated else None
            audit_security_change(target=domain, actor=actor, before=None, action='created')
            self.object = domain
            return HttpResponseRedirect(self.get_success_url())


class DomainDevIdRegistrationTableMixin(SortableTableMixin[DevIdRegistration], ListInDetailView):
    """Mixin to add a table of DevID Registrations to the domain config view."""

    model = DevIdRegistration
    paginate_by = UIConfig.paginate_by
    context_object_name = 'devid_registrations'
    default_sort_param = 'unique_name'

    def get_queryset(self) -> QuerySet[DevIdRegistration]:
        """Gets the queryset for the DevID Registration table."""
        domain: DomainModel = cast('DomainModel', self.get_object())
        self.queryset = DevIdRegistration.objects.filter(domain=domain)
        return super().get_queryset()


class DomainConfigView(
    UserPermissionRequiredMixin, DomainContextMixin, DomainDevIdRegistrationTableMixin, ListInDetailView
):
    """View to configure a domain, allows adding DevID registration patterns."""

    permission_required = AppPermissions.MANAGE_DOMAINS
    detail_model = DomainModel
    template_name = 'pki/domains/config.html'
    detail_context_object_name = 'domain'
    success_url = reverse_lazy('pki:domains')

    def get_queryset_for_object(self) -> QuerySet[DomainModel]:
        """Return detail queryset with required relations for template rendering."""
        return DomainModel.objects.select_related('organization', 'issuing_ca__credential__certificate')

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        """Adds additional context data."""
        context = super().get_context_data(**kwargs)
        domain: DomainModel = cast('DomainModel', self.get_object())

        context['profile_data'] = {
            profile.id: {'unique_name': profile.unique_name, 'alias': '', 'is_allowed': False}
            for profile in CertificateProfileModel.objects.all()
        }

        for allowed_profile in domain.certificate_profiles.all():
            profile_id = allowed_profile.certificate_profile.id
            context['profile_data'][profile_id]['alias'] = allowed_profile.alias
            context['profile_data'][profile_id]['is_allowed'] = True

        domain_credential_profiles = list(
            CertificateProfileModel.objects.filter(credential_type=CertificateProfileModel.ProfileCredentialType.DOMAIN)
        )
        context['domain_credential_profiles'] = domain_credential_profiles
        context['current_domain_credential_profile_id'] = (
            domain.domain_credential_profile.id if domain.domain_credential_profile else None
        )

        context['certificate_count'] = CertificateModel.objects.filter(
            credential__issued_credential__domain=domain
        ).count()
        context['domain_options'] = {}
        context['domain_help_texts'] = {}
        context['domain_verbose_name'] = {}
        context['organizations'] = OrganizationModel.objects.order_by('name', 'organization', 'id')

        assignments = list(
            SpiffeIdentityAssignmentModel.objects.filter(trust_domain=domain.unique_name)
            .select_related('device', 'certificate_profile')
            .order_by('device__common_name', 'path')
        )

        by_path: dict[str, list[SpiffeIdentityAssignmentModel]] = defaultdict(list)
        for assignment in assignments:
            if assignment.enabled:
                by_path[assignment.path].append(assignment)

        def holders_for(assignment: SpiffeIdentityAssignmentModel) -> list[SpiffeIdentityAssignmentModel]:
            return [other for other in by_path[assignment.path] if other.pk != assignment.pk]

        context['spiffe_assignments'] = [
            (assignment, holders_for(assignment)) for assignment in assignments if assignment.enabled
        ]
        context['disabled_spiffe_assignments'] = [
            (assignment, holders_for(assignment)) for assignment in assignments if not assignment.enabled
        ]
        context['spiffe_devices'] = domain.devices.order_by('common_name')
        context['spiffe_profiles'] = CertificateProfileModel.objects.filter(
            credential_type=CertificateProfileModel.ProfileCredentialType.APPLICATION
        ).order_by('unique_name')
        return context

    def _config_redirect(self, domain: DomainModel) -> HttpResponse:
        return HttpResponseRedirect(reverse('pki:domains-config', kwargs={'pk': domain.pk}))

    def _selected_profile(self, request: HttpRequest) -> CertificateProfileModel | None:
        profile_id = _posted_int(request, 'assignment_profile')
        if profile_id is None:
            return None
        return CertificateProfileModel.objects.filter(pk=profile_id).first()

    def _handle_spiffe_assignment_post(self, request: HttpRequest, domain: DomainModel) -> HttpResponse:
        action = request.POST.get('spiffe_assignment_action')
        profile = self._selected_profile(request)
        if action == 'create':
            device_id = _posted_int(request, 'assignment_device')
            device = domain.devices.filter(pk=device_id).first() if device_id is not None else None
            if device is None or profile is None:
                messages.error(request, _('Invalid device or certificate profile selected.'))
                return self._config_redirect(domain)
            try:
                create_spiffe_assignment(
                    device=device,
                    certificate_profile=profile,
                    path=request.POST.get('assignment_path', '').strip(),
                    confirm_shared=request.POST.get('assignment_confirm_shared') == 'on',
                )
            except (ValidationError, ValueError) as exc:
                messages.error(request, ' '.join(exc.messages) if isinstance(exc, ValidationError) else str(exc))
            else:
                messages.success(request, _('SPIFFE identity assignment created.'))
            return self._config_redirect(domain)
        if action == 'update':
            assignment_id = _posted_int(request, 'assignment_id')
            assignment = (
                SpiffeIdentityAssignmentModel.objects.filter(
                    pk=assignment_id,
                    trust_domain=domain.unique_name,
                ).first()
                if assignment_id is not None
                else None
            )
            if assignment is None or profile is None:
                messages.error(request, _('Invalid SPIFFE identity assignment or certificate profile selected.'))
                return self._config_redirect(domain)
            try:
                update_spiffe_assignment(
                    assignment=assignment,
                    certificate_profile=profile,
                    path=request.POST.get('assignment_path', '').strip(),
                    enabled=request.POST.get('assignment_enabled') == 'on',
                    confirm_shared=request.POST.get('assignment_confirm_shared') == 'on',
                )
            except (ValidationError, ValueError) as exc:
                messages.error(request, ' '.join(exc.messages) if isinstance(exc, ValidationError) else str(exc))
            else:
                messages.success(request, _('SPIFFE identity assignment updated.'))
            return self._config_redirect(domain)
        messages.error(request, _('Unknown SPIFFE identity assignment action.'))
        return self._config_redirect(domain)

    def _handle_settings_post(self, request: HttpRequest, domain: DomainModel) -> HttpResponse:
        domain.spiffe_enabled = request.POST.get('spiffe_enabled') == 'on'
        domain.spiffe_bundle_enabled = request.POST.get('spiffe_bundle_enabled') == 'on'
        try:
            domain.clean()
        except ValidationError as exc:
            messages.error(request, ' '.join(exc.messages))
            return self._config_redirect(domain)

        allowed_profile_data = {
            profile_id: request.POST.get(f'cert_p_alias_{profile_id}', '').strip()
            for key in request.POST
            if key.startswith('cert_p_allowed_') and (profile_id := key.removeprefix('cert_p_allowed_'))
        }
        invalid_aliases = [
            profile_id
            for profile_id, alias in allowed_profile_data.items()
            if len(alias) > DomainAllowedCertificateProfileModel.MAX_ALIAS_LENGTH
        ]
        if invalid_aliases:
            messages.error(
                request,
                _('Aliases for profiles %(ids)s must be at most %(length)s characters.')
                % {'ids': ', '.join(invalid_aliases), 'length': DomainAllowedCertificateProfileModel.MAX_ALIAS_LENGTH},
            )
            return self._config_redirect(domain)

        with security_change(target=domain, actor=request.user):
            organization_id = request.POST.get('organization', '')
            if organization_id:
                try:
                    domain.organization = OrganizationModel.objects.get(pk=int(organization_id))
                except (OrganizationModel.DoesNotExist, TypeError, ValueError):
                    messages.error(request, _('Invalid organization selected.'))
                    return self._config_redirect(domain)
            else:
                domain.organization = None

            domain_cred_profile_id = request.POST.get('domain_credential_profile', '')
            if domain_cred_profile_id:
                try:
                    profile = CertificateProfileModel.objects.get(pk=int(domain_cred_profile_id))
                    if profile.credential_type != CertificateProfileModel.ProfileCredentialType.DOMAIN:
                        messages.error(request, _('The selected profile is not a domain credential profile.'))
                        return self._config_redirect(domain)
                    domain.domain_credential_profile = profile
                except (CertificateProfileModel.DoesNotExist, ValueError):
                    messages.error(request, _('Invalid domain credential profile selected.'))
                    return self._config_redirect(domain)
            else:
                domain.domain_credential_profile = None

            rejected_aliases = domain.set_allowed_cert_profiles(allowed_profile_data)
            for alias_value, profile_name in rejected_aliases:
                messages.warning(
                    request,
                    _(
                        'Alias "{alias}" not applied for profile {profile} as it is already in use. '
                        'Please use an unique domain alias for each Certificate Profile.'
                    ).format(alias=alias_value, profile=profile_name),
                )

            domain.save()

            messages.success(request, _('Settings updated successfully.'))
            return HttpResponseRedirect(self.success_url)

    def post(self, request: HttpRequest, *args: Any, **kwargs: Any) -> HttpResponse:
        """Handle config form submission."""
        if not self.request.user.has_perm(AppPermissions.MANAGE_DOMAINS):
            raise PermissionDenied
        del args
        del kwargs

        domain: DomainModel = cast('DomainModel', self.get_object())
        if request.POST.get('spiffe_assignment_action'):
            return self._handle_spiffe_assignment_post(request, domain)
        return self._handle_settings_post(request, domain)


class DomainDetailView(
    UserPermissionRequiredMixin, DomainContextMixin, DomainDevIdRegistrationTableMixin, ListInDetailView
):
    """View to display domain details."""

    permission_required = AppPermissions.MANAGE_DOMAINS
    detail_model = DomainModel
    template_name = 'pki/domains/details.html'
    detail_context_object_name = 'domain'

    def get_queryset_for_object(self) -> QuerySet[DomainModel]:
        """Return detail queryset with required relations for template rendering."""
        return DomainModel.objects.select_related('organization', 'issuing_ca__credential__certificate')


class DomainCaBulkDeleteConfirmView(DomainContextMixin, AuditedBulkDeleteView):
    """View to confirm the deletion of multiple Domains."""

    model = DomainModel
    success_url = reverse_lazy('pki:domains')
    ignore_url = reverse_lazy('pki:domains')
    template_name = 'pki/domains/confirm_delete.html'
    context_object_name = 'domains'

    delete_permission = AppPermissions.MANAGE_DOMAINS
    protected_error_message = gettext_lazy(
        'Cannot delete the selected Domain(s) because they are referenced by other objects.'
    )
    delete_success_message = gettext_lazy('Successfully deleted {count} Domains.')

    def get(self, request: HttpRequest, *args: Any, **kwargs: Any) -> HttpResponse:
        """Handle GET requests."""
        queryset = self.get_queryset()
        if not queryset.exists():
            messages.error(request, _('No domains selected for deletion.'))
            return HttpResponseRedirect(self.success_url)
        return super().get(request, *args, **kwargs)


class DevIdRegistrationCreateView(DomainContextMixin, FormView[DevIdRegistrationForm]):
    """View to create a new DevID Registration."""

    http_method_names = ('get', 'post')

    template_name = 'pki/devid_registration/add.html'
    form_class = DevIdRegistrationForm

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        """Add additional context data."""
        context = super().get_context_data(**kwargs)
        domain = self.get_domain()
        context['domain'] = domain
        truststore_id = self.kwargs.get('truststore_id')
        if not truststore_id:
            truststore_id = self.request.GET.get('truststore_id')
        if truststore_id:
            context['truststore'] = self.get_truststore(truststore_id)
        else:
            context['truststore'] = None

        return context

    def get_initial(self) -> dict[str, Any]:
        """Initialize the form with default values."""
        initial = super().get_initial()
        domain = self.get_domain()
        if domain:
            initial['domain'] = domain
        truststore_id = self.kwargs.get('truststore_id')
        if not truststore_id:
            truststore_id = self.request.GET.get('truststore_id')
        if truststore_id:
            initial['truststore'] = self.get_truststore(truststore_id)
        else:
            initial['truststore'] = None
        return initial

    def get_form_kwargs(self) -> dict[str, Any]:
        """Provide additional arguments to the form."""
        form_kwargs = super().get_form_kwargs()
        form_kwargs['initial'] = self.get_initial()
        return form_kwargs

    def get_domain(self) -> DomainModel | None:
        """Get domain from URL pk (GET) or form data (POST)."""
        pk = self.kwargs.get('pk')
        if pk:
            try:
                return DomainModel.objects.get(pk=pk)
            except DomainModel.DoesNotExist as err:
                msg = 'Domain does not exist.'
                raise Http404(msg) from err
        if self.request.method == 'POST':
            domain_id = self.request.POST.get('domain')
            if domain_id:
                try:
                    return get_object_or_404(DomainModel, pk=domain_id)
                except (DomainModel.DoesNotExist, ValueError) as err:
                    msg = 'Domain does not exist.'
                    raise Http404(msg) from err

        return None

    def get_truststore(self, truststore_id: int) -> TruststoreModel:
        """Fetch the truststore based on the primary key passed in the URL."""
        try:
            return TruststoreModel.objects.get(pk=truststore_id)
        except TruststoreModel.DoesNotExist as e:
            exc_msg = 'This Truststore does not exist.'
            raise Http404(exc_msg) from e

    def form_valid(self, form: DevIdRegistrationForm) -> HttpResponse:
        """Handle the case where the form is valid."""
        if not self.request.user.has_perm(AppPermissions.MANAGE_DOMAINS):
            raise PermissionDenied
        with transaction.atomic():
            dev_id_registration = form.save()
            audit_security_change(target=dev_id_registration, actor=self.request.user, before=None, action='created')
            self.object = dev_id_registration
            messages.success(
                self.request,
                _('Successfully created DevID registration pattern {name}.').format(
                    name=dev_id_registration.unique_name
                ),
            )
            return super().form_valid(form)

    def get_success_url(self) -> str:
        """Return the URL to redirect to upon successful form submission."""
        if self.kwargs.get('pk'):
            domain = get_object_or_404(DomainModel, pk=self.kwargs['pk'])
            return cast('str', reverse_lazy('pki:domains-config', kwargs={'pk': domain.id}))
        return cast('str', reverse_lazy('devices:devices'))


class DevIdRegistrationDeleteView(DomainContextMixin, DeleteView[DevIdRegistration, Any]):
    """View to delete a DevID Registration."""

    model = DevIdRegistration
    template_name = 'pki/devid_registration/confirm_delete.html'
    success_url = reverse_lazy('pki:domains')

    def form_valid(self, form: Form) -> HttpResponse:
        """Delete and audit a DevID registration on confirmed POST."""
        if not self.request.user.has_perm(AppPermissions.MANAGE_DOMAINS):
            raise PermissionDenied
        with security_change(target=self.object, actor=self.request.user, action='deleted'):
            response = super().form_valid(form)
        messages.success(self.request, _('DevID Registration Pattern deleted successfully.'))
        return response


class DevIdMethodSelectView(DomainContextMixin, FormView[DevIdAddMethodSelectForm]):
    """View to select the method to add a DevID Registration pattern."""

    template_name = 'pki/devid_registration/method_select.html'
    form_class = DevIdAddMethodSelectForm

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        """Add additional context data."""
        context = super().get_context_data(**kwargs)
        pk = self.kwargs.get('pk')

        if pk:
            context['domain'] = DomainModel.objects.get(pk=pk)
        else:
            context['domain'] = None
        return context

    def form_valid(self, form: DevIdAddMethodSelectForm) -> HttpResponseRedirect:
        """Redirect to the view for the selected method."""
        if not self.request.user.has_perm(AppPermissions.MANAGE_DOMAINS):
            raise PermissionDenied
        method_select = form.cleaned_data.get('method_select')
        domain_pk = self.kwargs.get('pk')  # Get domain ID

        if method_select == 'import_truststore':
            if domain_pk:
                return HttpResponseRedirect(reverse('pki:truststores-add-with-pk', kwargs={'pk': domain_pk}))
            return HttpResponseRedirect(reverse('pki:truststores-add'))

        if method_select == 'configure_pattern':
            return HttpResponseRedirect(reverse('pki:devid_registration_create', kwargs={'pk': domain_pk}))

        # Try again if none or invalid method was selected
        return HttpResponseRedirect(reverse('pki:devid_registration-method_select', kwargs={'pk': domain_pk}))


class IssuedCertificatesView(CertificateViewPermissionMixin, ContextDataMixin, ListView[CertificateModel]):
    """View to list certificates issued to devices in a specific domain."""

    model = CertificateModel
    template_name = 'pki/domains/issued_certificates.html'
    context_object_name = 'issued_certificates'
    paginate_by = UIConfig.paginate_by

    def get_queryset(self) -> QuerySet[CertificateModel]:
        """Return only the primary certificates of this domain's issued credentials."""
        domain: DomainModel = self.get_domain()
        return (
            CertificateModel.objects.select_related('revoked_certificate')
            .filter(
                Q(credential_set__issued_credential__domain=domain)
                | Q(credential_set__remote_issued_credential__domain=domain)
            )
            .distinct()
            .order_by('common_name')
        )

    def get_domain(self) -> DomainModel:
        """Get the domain object based on the URL parameter."""
        domain_id = self.kwargs.get('pk')
        return DomainModel.objects.get(pk=domain_id)

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        """Pass additional context data to the template."""
        context = super().get_context_data(**kwargs)
        domain = self.get_domain()
        context['domain'] = domain
        return context


class OnboardingMethodSelectIdevidHelpView(DomainContextMixin, DetailView[DevIdRegistration]):
    """View to select the protocol for IDevID enrollment."""

    template_name = 'pki/domains/idevid_method_select.html'
    context_object_name = 'devid_registration'
    model = DevIdRegistration

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        """Add the required context for the template."""
        context = super().get_context_data(**kwargs)
        context['pk'] = self.object.pk

        return context


class CanManageDomains(BasePermission):
    """Allow only users permitted to manage domains."""

    def has_permission(self, request: Request, _view: Any) -> bool:
        """Check if the user has permission to manage domains."""
        return bool(
            request.user and request.user.is_authenticated and request.user.has_perm(AppPermissions.MANAGE_DOMAINS)
        )


@extend_schema(tags=['Domain'])
@extend_schema_view(
    list=extend_schema(description='Retrieve a list of all domains.'),
    retrieve=extend_schema(description='Retrieve a single domain by id.'),
    create=extend_schema(description='Create a domain.'),
    update=extend_schema(description='Update an existing domain.'),
    partial_update=extend_schema(description='Partially update an existing domain.'),
    destroy=extend_schema(description='Delete a domain.'),
)
class DomainViewSet(AuditedModelViewSet[DomainModel]):
    """ViewSet for managing Domain instances.

    Supports standard CRUD operations such as list, retrieve,
    create, update, and delete.
    """

    queryset = DomainModel.objects.select_related('organization')
    serializer_class = DomainSerializer
    permission_classes = (CanManageDomains,)

    def get_serializer_class(self) -> type[DomainDetailSerializer | DomainSerializer]:
        """Return the detail serializer for retrieve, and the list serializer for all other actions."""
        if self.action == 'retrieve':
            return DomainDetailSerializer
        return DomainSerializer

    def perform_destroy(self, instance: DomainModel) -> None:
        """Return a client error if records still reference the domain."""
        try:
            super().perform_destroy(instance)
        except ProtectedError as exc:
            msg = 'This domain cannot be deleted while devices or issued credentials reference it.'
            raise ApiValidationError({'detail': msg}) from exc


@extend_schema(tags=['DevID Registration'])
@extend_schema_view(
    list=extend_schema(description='Retrieve a list of all DevID registrations.'),
    retrieve=extend_schema(description='Retrieve a single DevID registration by id.'),
    create=extend_schema(description='Create a new DevID registration.'),
    update=extend_schema(description='Update an existing DevID registration.'),
    partial_update=extend_schema(description='Partially update an existing DevID registration.'),
    destroy=extend_schema(description='Delete a DevID registration.'),
)
class DevIdRegistrationViewSet(AuditedModelViewSet[DevIdRegistration]):
    """ViewSet for managing DevIdRegistration instances via REST API.

    Supports standard CRUD operations such as list, retrieve,
    create, update, and delete.
    """

    queryset = DevIdRegistration.objects.all()
    serializer_class = DevIdRegistrationSerializer
    permission_classes = (CanManageDomains,)
    filter_backends = (DjangoFilterBackend, filters.SearchFilter, filters.OrderingFilter)
    filterset_fields: ClassVar = ['domain', 'truststore']
    search_fields: ClassVar = ['unique_name', 'serial_number_pattern']
    ordering_fields: ClassVar = ['unique_name']

    def get_serializer_class(
        self,
    ) -> type[DevIdRegistrationDetailSerializer | DevIdRegistrationSerializer]:
        """Return the detail serializer for retrieve, and the list serializer for all other actions."""
        if self.action == 'retrieve':
            return DevIdRegistrationDetailSerializer
        return DevIdRegistrationSerializer

    def create(self, request: Request, *_args: Any, **_kwargs: Any) -> Response:
        """Create a new DevID registration.

        If ``unique_name`` is blank the truststore's name is used as default.
        """
        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)

        unique_name: str = serializer.validated_data.get('unique_name', '')
        if not unique_name:
            truststore = serializer.validated_data.get('truststore')
            if truststore is not None:
                serializer.validated_data['unique_name'] = truststore.unique_name

        self.perform_create(serializer)
        return Response(serializer.data, status=status.HTTP_201_CREATED)

    def destroy(self, request: Request, *args: Any, **kwargs: Any) -> Response:
        """Delete a DevID registration."""
        del request, args, kwargs
        instance = self.get_object()
        self.perform_destroy(instance)
        return Response(status=status.HTTP_204_NO_CONTENT)
