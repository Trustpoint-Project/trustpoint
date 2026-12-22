# Copyright (c) 2025 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Views for Certificate Profile management."""

from __future__ import annotations

import contextlib
import json
from pathlib import Path
from typing import TYPE_CHECKING, Any, ClassVar, cast

from django.contrib import messages
from django.contrib.auth.decorators import permission_required
from django.core.exceptions import PermissionDenied
from django.core.exceptions import ValidationError as DjangoValidationError
from django.db import transaction
from django.db.models import ProtectedError
from django.http import HttpRequest, HttpResponse, HttpResponseRedirect, JsonResponse
from django.shortcuts import get_object_or_404
from django.urls import reverse_lazy
from django.utils.translation import gettext as _
from django.utils.translation import gettext_lazy
from django.views.decorators.http import require_POST
from django.views.generic.edit import FormView, UpdateView
from django.views.generic.list import ListView
from django_filters.rest_framework import DjangoFilterBackend
from drf_spectacular.utils import OpenApiExample, extend_schema, extend_schema_view
from rest_framework import filters
from rest_framework.exceptions import ValidationError
from rest_framework.permissions import BasePermission

from devices.models import GdsPushCertificateMapping
from management.models.certificate_authentication import CertificateAuthenticationConfig
from management.security_change_audit import audit_security_change, security_change
from pki.forms import CertificateIssuanceForm, CertProfileConfigForm
from pki.forms.cert_profiles import parse_cert_profile_json, validate_cert_profile_dict
from pki.models import (
    CertificateProfileModel,
    DomainAllowedCertificateProfileModel,
    DomainModel,
    IssuedCredentialModel,
    RemoteIssuedCredentialModel,
)
from pki.serializer.cert_profile import CertProfileDetailSerializer, CertProfileSerializer
from pki.util.cert_profile import CertProfileModel as CertProfilePydanticModel
from pki.util.cert_profile import validity_days
from shared.api import AuditedModelViewSet
from shared.views import AuditedBulkDeleteView, FormErrorMessageMixin
from trustpoint.logger import LoggerMixin
from trustpoint.settings import UIConfig
from trustpoint.views.base import (
    ContextDataMixin,
    SortableTableMixin,
    UserPermissionRequiredMixin,
)
from users.permissions import AppPermissions

if TYPE_CHECKING:
    from django.db.models import QuerySet
    from rest_framework.request import Request


class CertProfileContextMixin(ContextDataMixin):
    """Mixin which adds context_data for the PKI -> Cert Profiles pages."""

    context_page_category = 'pki'
    context_page_name = 'cert_profiles'


def _profile_starters() -> list[dict[str, Any]]:
    """Load bundled default profiles usable as starters for new profiles."""
    profile_dir = Path(__file__).resolve().parent.parent / 'default_certificate_profiles'
    starters: list[dict[str, Any]] = []
    for profile_file in sorted(profile_dir.glob('*.json')):
        if profile_file.stem == 'test':
            continue
        with contextlib.suppress(OSError, json.JSONDecodeError):
            profile = json.loads(profile_file.read_text(encoding='utf-8'))
            if isinstance(profile, dict):
                starters.append(
                    {
                        'key': profile_file.stem,
                        'label': profile.get('display_name') or profile_file.stem.replace('_', ' ').title(),
                        'profile': profile,
                    }
                )
    return sorted(starters, key=lambda starter: str(starter['label']).lower())


def _profile_summary(validated: CertProfilePydanticModel) -> list[dict[str, str]]:
    """Build a compact human-readable summary of a validated certificate profile."""

    def describe(value: Any) -> str:
        if isinstance(value, dict):
            if any(key in value for key in ('value', 'default', 'required', 'mutable')):
                parts: list[str] = []
                if value.get('required'):
                    parts.append('required')
                if value.get('mutable'):
                    parts.append('mutable')
                if value.get('value') is not None:
                    parts.append(f'value={json.dumps(value["value"], ensure_ascii=False)}')
                if value.get('default') is not None:
                    parts.append(f'default={json.dumps(value["default"], ensure_ascii=False)}')
                return ', '.join(parts) or 'configured'
            return ', '.join(f'{key}: {describe(nested)}' for key, nested in value.items()) or 'configured'
        return json.dumps(value, ensure_ascii=False, default=str)

    credential_label = str(
        dict(CertificateProfileModel.ProfileCredentialType.choices).get(
            validated.credential_type, validated.credential_type
        )
    )
    total_days = validity_days(validated.validity.model_dump())
    if total_days:
        validity = f'{total_days:g} days'
    else:
        configured_validity = validated.validity.model_dump(exclude_unset=True)
        validity_parts = [
            f'{key.replace("_", " ")}: {describe(value)}'
            for key, value in configured_validity.items()
            if value is not None and key not in {'mutable', 'allow', 'reject_mods', 'required', 'default', 'value'}
        ]
        validity = ', '.join(validity_parts) or 'not set'
    subject = validated.subject.model_dump(exclude_unset=True)
    subject_text = ', '.join(f'{name}: {describe(value)}' for name, value in subject.items() if value is not None)
    extensions = validated.extensions.model_dump(exclude_unset=True)
    extension_text = ', '.join(
        f'{name.replace("_", " ")}: {describe(value)}' for name, value in extensions.items() if value is not None
    )
    return [
        {'label': 'Display name', 'value': validated.display_name or '—'},
        {'label': 'Credential type', 'value': credential_label},
        {'label': 'Validity', 'value': validity},
        {'label': 'Subject rules', 'value': subject_text or 'not configured'},
        {'label': 'Extensions', 'value': extension_text or 'not configured'},
    ]


@permission_required(AppPermissions.MANAGE_CERTIFICATE_PROFILES, raise_exception=True)
@require_POST
def validate_cert_profile_json(request: HttpRequest) -> JsonResponse:
    """Validate and summarize a certificate profile JSON payload for live preview."""
    try:
        json_dict = parse_cert_profile_json(request.POST.get('profile_json', ''))
        validated = validate_cert_profile_dict(json_dict)
        profile_id = request.POST.get('profile_id', '')
        if profile_id.isdecimal():
            profile = CertificateProfileModel.objects.filter(pk=int(profile_id)).first()
            if profile is not None:
                profile.validate_credential_type_change(validated.credential_type)
    except DjangoValidationError as exc:
        return JsonResponse({'valid': False, 'errors': list(exc.messages), 'summary': []})
    return JsonResponse({'valid': True, 'errors': [], 'summary': _profile_summary(validated)})


class CertProfileTableView(
    UserPermissionRequiredMixin,
    CertProfileContextMixin,
    SortableTableMixin[CertificateProfileModel],
    ListView[CertificateProfileModel],
):
    """Certificate Profile Table View."""

    permission_required = AppPermissions.MANAGE_CERTIFICATE_PROFILES
    model = CertificateProfileModel
    template_name = 'pki/cert_profiles/cert_profiles.html'  # Template file
    context_object_name = 'cert_profiles'
    paginate_by = UIConfig.paginate_by  # Number of items per page
    default_sort_param = 'unique_name'


class CertProfileConfigView(
    UserPermissionRequiredMixin,
    LoggerMixin,
    CertProfileContextMixin,
    UpdateView[CertificateProfileModel, CertProfileConfigForm],
):
    """View to display the details of and edit a Certificate Profile."""

    permission_required = AppPermissions.MANAGE_CERTIFICATE_PROFILES
    http_method_names = ('get', 'post')

    model = CertificateProfileModel
    success_url = reverse_lazy('pki:cert_profiles')
    template_name = 'pki/cert_profiles/config.html'
    context_object_name = 'profile'
    form_class = CertProfileConfigForm

    # this is an LSP violation as superclass cannot return None, but makes sense to not add a duplicate "add" view
    def get_object(self, _queryset: QuerySet[Any, Any] | None = None) -> CertificateProfileModel | None:  # type: ignore[override]
        """Retrieve the CertificateProfileModel object based on the primary key in the URL."""
        pk = self.kwargs.get('pk')
        if pk:
            return get_object_or_404(CertificateProfileModel, pk=pk)
        return None  # Add view case

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        """Add additional context data."""
        context = super().get_context_data(**kwargs)
        form = context['form']

        raw_json = form['profile_json'].value()
        context['is_new'] = self.object is None

        default_json = {  # new profile default
            'type': 'cert_profile',
            'credential_type': CertificateProfileModel.ProfileCredentialType.APPLICATION,
            'subj': {},
            'ext': {},
        }

        context['json_valid'] = True
        if context['is_new']:
            context['profile_starters'] = _profile_starters()
        elif self.object is not None:
            context['profile_usage'] = {
                'domain_credential_count': DomainModel.objects.filter(domain_credential_profile=self.object).count(),
                'allowed_domain_count': DomainAllowedCertificateProfileModel.objects.filter(
                    certificate_profile=self.object
                ).count(),
                'issued_credential_count': (
                    IssuedCredentialModel.objects.filter(certificate_profile=self.object).count()
                    + RemoteIssuedCredentialModel.objects.filter(certificate_profile=self.object).count()
                ),
                'certificate_authentication_count': CertificateAuthenticationConfig.objects.filter(
                    certificate_profile=self.object
                ).count(),
                'gds_push_mapping_count': GdsPushCertificateMapping.objects.filter(
                    profile_override=self.object
                ).count(),
            }

        if not raw_json or raw_json == 'null':
            context['profile_json'] = default_json
            return context

        # Profiles may be stored either as a JSON object or as a JSON string containing JSON.
        cleaned_raw = raw_json
        parsed_json: Any = None
        parsed = False
        with contextlib.suppress(json.JSONDecodeError):
            parsed_json = json.loads(raw_json)
            if isinstance(parsed_json, str):
                cleaned_raw = parsed_json
                parsed_json = json.loads(parsed_json)
            parsed = True

        if parsed:
            context['profile_json'] = parsed_json
            return context

        # Invalid JSON typed by the user - render as-is to revise
        context['json_valid'] = False
        context['profile_json'] = cleaned_raw
        return context

    def get_initial(self) -> dict[str, Any]:
        """Initialize the form with default values or a cloned profile."""
        initial = super().get_initial()
        if self.object:
            initial['unique_name'] = self.object.unique_name
            return initial
        clone_id = self.request.GET.get('clone')
        if clone_id:
            clone = get_object_or_404(CertificateProfileModel, pk=clone_id)
            base_name = f'{clone.unique_name}-copy'
            unique_name = base_name
            suffix = 2
            while CertificateProfileModel.objects.filter(unique_name=unique_name).exists():
                unique_name = f'{base_name}-{suffix}'
                suffix += 1
            initial['unique_name'] = unique_name
            initial['display_name'] = clone.display_name
            initial['credential_type'] = clone.credential_type
            initial['profile_json'] = clone.profile_json
            initial['is_default'] = False
            return initial
        initial['unique_name'] = ''
        initial['display_name'] = ''
        initial['credential_type'] = CertificateProfileModel.ProfileCredentialType.APPLICATION
        return initial

    def form_valid(self, form: CertProfileConfigForm) -> HttpResponse:
        """Handle the case where the form is valid."""
        if not self.request.user.has_perm(AppPermissions.MANAGE_CERTIFICATE_PROFILES):
            raise PermissionDenied
        is_new = form.instance.pk is None
        with transaction.atomic():
            if is_new:
                cert_profile = form.save()
                audit_security_change(target=cert_profile, actor=self.request.user, before=None, action='created')
            else:
                with security_change(target=form.instance, actor=self.request.user):
                    cert_profile = form.save()
        self.object = cert_profile
        messages.success(
            self.request,
            _('Successfully updated Certificate Profile {name}.').format(name=cert_profile.unique_name),
        )
        return HttpResponseRedirect(self.get_success_url())


class CertProfileIssuanceView(
    FormErrorMessageMixin, LoggerMixin, CertProfileContextMixin, FormView[CertificateIssuanceForm]
):
    """View to display the issuance form for a Certificate Profile."""

    http_method_names = ('get', 'post')
    template_name = 'pki/cert_profiles/issuance.html'
    form_class = CertificateIssuanceForm

    def dispatch(self, request: HttpRequest, *args: Any, **kwargs: Any) -> HttpResponse:
        """Dispatch the request, ensuring the profile exists."""
        self.profile = get_object_or_404(CertificateProfileModel, pk=kwargs['pk'])
        return cast('HttpResponse', super().dispatch(request, *args, **kwargs))

    def get_form_kwargs(self) -> dict[str, Any]:
        """Get form kwargs, including the profile."""
        kwargs = super().get_form_kwargs()
        kwargs['profile'] = self.profile.profile
        return kwargs

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        """Add additional context data."""
        context = super().get_context_data(**kwargs)
        context['profile'] = self.profile
        context['profile_dict'] = self.get_form_kwargs()['profile']
        return context

    def form_valid(self, form: CertificateIssuanceForm) -> HttpResponse:
        """Handle the case where the form is valid."""
        try:
            form.get_certificate_builder()
        except ValueError as e:
            messages.error(self.request, _('Error generating certificate builder: {error}').format(error=str(e)))
            return self.form_invalid(form)

        messages.success(
            self.request,
            _('Certificate builder generated successfully.'),
        )
        return HttpResponseRedirect(reverse_lazy('pki:cert_profiles'))


class CertProfileBulkDeleteConfirmView(CertProfileContextMixin, AuditedBulkDeleteView):
    """View to confirm the deletion of multiple certificate profiles."""

    model = CertificateProfileModel
    success_url = reverse_lazy('pki:cert_profiles')
    ignore_url = reverse_lazy('pki:cert_profiles')
    template_name = 'pki/cert_profiles/confirm_delete.html'
    context_object_name = 'cert_profiles'
    queryset: QuerySet[CertificateProfileModel]

    delete_permission = AppPermissions.MANAGE_CERTIFICATE_PROFILES
    protected_error_message = gettext_lazy(
        'Cannot delete the selected Certificate Profile(s) because they are referenced by other objects.'
    )
    delete_success_message = gettext_lazy('Successfully deleted {count} certificate profile(s).')

    def get(self, request: HttpRequest, *args: Any, **kwargs: Any) -> HttpResponse:
        """Handle GET requests."""
        queryset = self.get_queryset()
        if not queryset.exists():
            messages.error(request, _('No certificate profiles selected for deletion.'))
            return HttpResponseRedirect(self.success_url)
        return super().get(request, *args, **kwargs)


class CanManageCertificateProfiles(BasePermission):
    """Allow only users permitted to manage certificate profiles."""

    def has_permission(self, request: Request, _view: Any) -> bool:
        """Check if the user has permission to manage certificate profiles."""
        return bool(
            request.user
            and request.user.is_authenticated
            and request.user.has_perm(AppPermissions.MANAGE_CERTIFICATE_PROFILES)
        )


@extend_schema(tags=['Certificate Profile'])
@extend_schema_view(
    retrieve=extend_schema(description='Retrieve a single certificate profile by id.'),
    create=extend_schema(
        description='Create a certificate profile.',
        examples=[
            OpenApiExample(
                name='OPC UA Profile',
                summary='Example certificate profile for OPC UA',
                value={
                    'unique_name': 'opc_ua',
                    'display_name': 'OPC UA',
                    'profile_json': {
                        'type': 'cert_profile',
                        'display_name': 'OPC UA',
                        'subj': {
                            'allow': '*',
                            'cn': {'default': 'OPC-UA'},
                        },
                        'reject_mods': False,
                        'ext': {
                            'basic_constraints': {'ca': False},
                            'key_usage': {
                                'digital_signature': True,
                                'content_commitment': True,
                                'key_encipherment': True,
                                'data_encipherment': True,
                                'critical': True,
                            },
                            'extended_key_usage': {
                                'usages': ['server_auth', 'client_auth'],
                                'critical': False,
                            },
                            'subject_alternative_name': {
                                'uris': {
                                    'required': True,
                                    'default': ['urn:example_trustpoint_opcua'],
                                },
                                'critical': True,
                            },
                        },
                        'validity': {'days': 10},
                    },
                    'is_default': False,
                },
                request_only=True,
            ),
        ],
    ),
    update=extend_schema(description='Update an existing certificate profile.'),
    partial_update=extend_schema(description='Partially update an existing certificate profile.'),
    destroy=extend_schema(description='Delete a certificate profile.'),
)
class CertProfileViewSet(AuditedModelViewSet[CertificateProfileModel]):
    """ViewSet for managing Certificate Profile instances.

    Supports standard CRUD operations such as list, retrieve,
    create, update, and delete.
    """

    queryset = CertificateProfileModel.objects.all().order_by('-created_at')
    serializer_class = CertProfileSerializer
    permission_classes = (CanManageCertificateProfiles,)
    filter_backends = (DjangoFilterBackend, filters.SearchFilter, filters.OrderingFilter)
    filterset_fields: ClassVar = ['unique_name', 'created_at']
    search_fields: ClassVar = ['unique_name', 'display_name']
    ordering_fields: ClassVar = ['unique_name', 'created_at']

    def perform_destroy(self, instance: CertificateProfileModel) -> None:
        """Explain protected profile references instead of returning a server error."""
        try:
            super().perform_destroy(instance)
        except ProtectedError as exc:
            raise ValidationError(_('This certificate profile is referenced by issued credentials.')) from exc

    def get_serializer_class(self) -> type[CertProfileDetailSerializer | CertProfileSerializer]:
        """Return the detail serializer for retrieve, and the list serializer for all other actions."""
        if self.action == 'retrieve':
            return CertProfileDetailSerializer
        return CertProfileSerializer
