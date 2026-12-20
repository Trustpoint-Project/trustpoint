# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Views for device credential issuance workflows."""

import abc
import asyncio
import base64
import uuid
from collections.abc import Callable
from typing import Any, cast

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from django import forms
from django.contrib import messages
from django.core.exceptions import PermissionDenied
from django.db import transaction
from django.db.models import QuerySet
from django.http import Http404, HttpResponse, HttpResponseRedirect
from django.http.request import HttpRequest
from django.shortcuts import get_object_or_404, redirect
from django.urls import reverse, reverse_lazy
from django.utils.html import format_html
from django.utils.http import url_has_allowed_host_and_scheme
from django.utils.translation import gettext_lazy, ngettext
from django.views.generic.detail import DetailView
from django.views.generic.edit import FormMixin, FormView

from devices.forms import (
    OpcUaGdsPushTruststoreAssociationForm,
)
from devices.models import (
    DeviceModel,
)
from devices.presentation import can_view_secret_help
from devices.secrets import retire_onboarding_secrets
from onboarding.models import (
    NoOnboardingPkiProtocol,
    OnboardingPkiProtocol,
    OnboardingProtocol,
)
from pki.forms import TruststoreAddForm
from pki.forms.cert_profiles import CertificateIssuanceForm
from pki.forms.csr import CsrIssuanceForm
from pki.models import IssuedCredentialModel
from pki.models.ca import CaModel
from pki.models.cert_profile import CertificateProfileModel
from pki.models.domain import DomainAllowedCertificateProfileModel
from pki.models.truststore import TruststoreModel, TruststoreOrderModel
from pki.services.csr import csr_to_request
from request.authorization import ManualAuthorization
from request.operation_processor.issue_cred import CredentialIssueProcessor
from request.request_context import ManualCredentialRequestContext, ManualIssuanceMethod
from shared.views import FormErrorMessageMixin
from trustpoint.logger import LoggerMixin
from trustpoint.page_context import (
    DEVICES_PAGE_CATEGORY,
    DEVICES_PAGE_DEVICES_SUBCATEGORY,
    PageContextMixin,
)
from trustpoint.views.base import UserPermissionRequiredMixin
from users.permissions import AppPermissions

DeviceWithoutDomainErrorMsg = gettext_lazy('Device does not have an associated domain.')
NamedCurveMissingForEccErrorMsg = gettext_lazy('Failed to retrieve named curve for ECC algorithm.')
ActiveTrustpointTlsServerCredentialModelMissingErrorMsg = gettext_lazy(
    'No active trustpoint TLS server credential found.'
)

# This only occurs if no domain is configured
PublicKeyInfoMissingErrorMsg = DeviceWithoutDomainErrorMsg

DISCOVERY_TIMEOUT_SECONDS = 20


def _safe_next(request: HttpRequest) -> str:
    """Return a same-origin return URL supplied by the topology device page."""
    target = request.POST.get('next') or request.GET.get('next') or ''
    if not target.startswith('/') or target.startswith('//') or '\\' in target:
        return ''
    if not url_has_allowed_host_and_scheme(
        target, allowed_hosts={request.get_host()}, require_https=request.is_secure()
    ):
        return ''
    return target


def _get_domain_credential_profile(device: DeviceModel) -> CertificateProfileModel:
    """Return the manual-onboarding device's domain credential profile, or raise Http404."""
    onboarding_config = device.onboarding_config
    if onboarding_config is None or onboarding_config.onboarding_protocol != OnboardingProtocol.MANUAL:
        raise Http404(gettext_lazy('Manual domain credential issuance requires manual onboarding.'))
    if device.domain is None:
        raise Http404(DeviceWithoutDomainErrorMsg)
    try:
        return device.domain.get_domain_credential_profile()
    except ValueError as exc:
        raise Http404(str(exc)) from exc


def _complete_manual_onboarding(device: DeviceModel) -> None:
    """Mark manual onboarding complete after its domain credential is issued."""
    config = device.onboarding_config
    if config is not None and config.onboarding_protocol == OnboardingProtocol.MANUAL:
        retire_onboarding_secrets(config)


def _issue_manual_domain_credential(
    device: DeviceModel,
    form: forms.Form,
    issue: Callable[[DeviceModel, forms.Form], IssuedCredentialModel],
) -> IssuedCredentialModel:
    """Issue the domain credential and complete manual onboarding atomically for local CAs."""
    issuing_ca = device.domain.issuing_ca if device.domain else None
    if issuing_ca is not None and issuing_ca.ca_type in (
        CaModel.CaTypeChoice.REMOTE_EST_RA,
        CaModel.CaTypeChoice.REMOTE_CMP_RA,
    ):
        # Remote RA processors retire the bootstrap credential inside their own save transaction.
        return issue(device, form)
    with transaction.atomic():
        credential = issue(device, form)
        _complete_manual_onboarding(device)
        return credential


class AbstractNoOnboardingIssueNewApplicationCredentialView(
    UserPermissionRequiredMixin, PageContextMixin, DetailView[DeviceModel]
):
    """Abstract view for selecting how to issue a new application credential for a no-onboarding device."""

    permission_required = AppPermissions.ISSUE_CERTIFICATES
    http_method_names = ('get',)

    model = DeviceModel
    context_object_name = 'device'
    template_name = 'devices/credentials/issue_credential.html'

    page_category = DEVICES_PAGE_CATEGORY
    page_name: str

    def get_object(self, queryset: QuerySet[DeviceModel] | None = None) -> DeviceModel:
        """Return the device."""
        return super().get_object(queryset)

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        """Add the sections to the context.

        Args:
            **kwargs: Keyword arguments are passed to super().get_context_data(**kwargs).

        Returns:
            The context data for the view.
        """
        context = super().get_context_data(**kwargs)
        context['clm_url'] = f'{self.page_category}:{self.page_name}_certificate_lifecycle_management'
        context['next_url'] = _safe_next(self.request)
        context['heading'] = gettext_lazy('Issue New Application Credential')
        sections = []

        if not self.object.no_onboarding_config:
            err_msg = gettext_lazy('Device is configured for onboarding')
            raise ValueError(err_msg)

        sections.append(
            {
                'heading': gettext_lazy('CMP with OpenSSL (shared-secret)'),
                'group': 'CMP',
                'description': gettext_lazy(
                    'This option will guide you through all steps and commands that are '
                    'required to issue a new application certificate '
                    'using CMP with OpenSSL using a shared-secret (HMAC).'
                ),
                'protocol': 'cmp-shared-secret',
                'enabled': self.object.no_onboarding_config.has_pki_protocol(NoOnboardingPkiProtocol.CMP_SHARED_SECRET),
                'url': f'{self.page_category}:{self.page_name}_no_onboarding_cmp_shared_secret_help',
            }
        )

        sections.append(
            {
                'heading': gettext_lazy('EST with OpenSSL and curL (username & password)'),
                'group': 'EST',
                'description': gettext_lazy(
                    'This option will guide you through all steps and commands that are '
                    'required to issue a new application certificate using EST using OpenSSL and curL.'
                ),
                'protocol': 'est-username-password',
                'enabled': self.object.no_onboarding_config.has_pki_protocol(
                    NoOnboardingPkiProtocol.EST_USERNAME_PASSWORD
                ),
                'url': f'{self.page_category}:{self.page_name}_no_onboarding_est_username_password_help',
            }
        )

        sections.append(
            {
                'heading': gettext_lazy('Manual Issuance'),
                'group': gettext_lazy('Manual'),
                'description': gettext_lazy(
                    'Choose an application certificate profile, then generate a key pair in Trustpoint '
                    'or submit an existing certificate signing request.'
                ),
                'protocol': 'manual',
                'enabled': self.object.no_onboarding_config.has_pki_protocol(NoOnboardingPkiProtocol.MANUAL),
                'url': f'{self.page_category}:{self.page_name}_no_onboarding_select_certificate_profile',
            }
        )

        sections.append(
            {
                'heading': gettext_lazy('REST with curl (username & password)'),
                'group': 'REST',
                'description': gettext_lazy(
                    'This option will guide you through all steps and commands that are '
                    'required to issue a new application certificate using REST with curl.'
                ),
                'protocol': 'rest-username-password',
                'enabled': self.object.no_onboarding_config.has_pki_protocol(
                    NoOnboardingPkiProtocol.REST_USERNAME_PASSWORD
                ),
                'url': f'{self.page_category}:{self.page_name}_no_onboarding_rest_username_password_help',
            }
        )
        sections.append(
            {
                'heading': gettext_lazy('SCEP with sscep (enrollment secret)'),
                'group': 'SCEP',
                'description': gettext_lazy(
                    'This option will guide you through all steps and commands that are '
                    'required to issue a new application certificate using SCEP (RFC 8894).'
                ),
                'protocol': 'scep',
                'enabled': self.object.no_onboarding_config.has_pki_protocol(NoOnboardingPkiProtocol.SCEP),
                'url': f'{self.page_category}:{self.page_name}_no_onboarding_scep_help',
            }
        )
        sections.insert(
            1,
            {
                'heading': gettext_lazy('CMP with WebUI'),
                'group': 'CMP',
                'description': gettext_lazy('Configure CMP enrollment in the device WebUI using a shared secret.'),
                'protocol': 'cmp-shared-secret',
                'enabled': self.object.no_onboarding_config.has_pki_protocol(NoOnboardingPkiProtocol.CMP_SHARED_SECRET),
                'url': f'{self.page_category}:{self.page_name}_no_onboarding_cmp_webui_help',
            },
        )
        sections.insert(
            3,
            {
                'heading': gettext_lazy('EST with WebUI'),
                'group': 'EST',
                'description': gettext_lazy(
                    'Configure EST enrollment in the device WebUI using a username and password.'
                ),
                'protocol': 'est-username-password',
                'enabled': self.object.no_onboarding_config.has_pki_protocol(
                    NoOnboardingPkiProtocol.EST_USERNAME_PASSWORD
                ),
                'url': f'{self.page_category}:{self.page_name}_no_onboarding_est_webui_help',
            },
        )
        if not can_view_secret_help(self.request):
            sections = [section for section in sections if section['protocol'] == 'manual']
        context['sections'] = sections

        return context

    def _get_redirect_url(self) -> HttpResponseRedirect:
        if next_url := _safe_next(self.request):
            return HttpResponseRedirect(next_url)
        return redirect(f'{self.page_category}:{self.page_name}_certificate_lifecycle_management', pk=self.object.pk)

    def get(self, request: HttpRequest, *_args: Any, **_kwargs: Any) -> HttpResponse:
        """Adds checks if the device is configured for no-onboarding and has a domain set.

        Args:
            request: The django request object.
            *_args: Positional arguments are discarded.
            **_kwargs: Keyword arguments are discarded.

        Returns:
            The HttpResponse Or HttpRedirect to the CLM page.
        """
        self.object = self.get_object()

        if not self.object.no_onboarding_config:
            err_msg = gettext_lazy('This device is configured for onboarding.')
            messages.warning(request, err_msg)
            return self._get_redirect_url()

        if not self.object.no_onboarding_config.get_pki_protocols():
            err_msg = gettext_lazy(
                'All PKI protocols for this device to request application certifciates are disabled.'
            )
            messages.warning(request, err_msg)
            return self._get_redirect_url()

        if not self.object.domain:
            err_msg = gettext_lazy('No domain is configured for this device.')
            messages.warning(request, err_msg)
            return self._get_redirect_url()

        context = self.get_context_data(object=self.object)
        return self.render_to_response(context)


class DeviceNoOnboardingIssueNewApplicationCredentialView(AbstractNoOnboardingIssueNewApplicationCredentialView):
    """Issue a new application credential for a no-onboarding device in the Devices section."""

    page_name = DEVICES_PAGE_DEVICES_SUBCATEGORY


class AbstractSelectCertificateProfileNewApplicationCredentialView(
    UserPermissionRequiredMixin, PageContextMixin, DetailView[DeviceModel]
):
    """abc."""

    permission_required = AppPermissions.ISSUE_CERTIFICATES
    http_method_names = ('get',)

    model = DeviceModel
    context_object_name = 'device'
    template_name = 'devices/credentials/profile_select.html'

    page_category = DEVICES_PAGE_CATEGORY
    page_name: str

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        """Add the sections to the context.

        Args:
            **kwargs: Keyword arguments are passed to super().get_context_data(**kwargs).

        Returns:
            The context data for the view.
        """
        context = super().get_context_data(**kwargs)
        context['next_url'] = _safe_next(self.request)

        domain = self.object.domain
        if not domain:
            err_msg = gettext_lazy('No domain is configured for this device.')
            raise ValueError(err_msg)

        allowed_app_profiles = list(
            domain.get_allowed_cert_profiles(credential_type=CertificateProfileModel.ProfileCredentialType.APPLICATION)
        )
        profile_list = DomainAllowedCertificateProfileModel.get_list_of_display_names(allowed_app_profiles)

        context['cert_profile_list'] = {}
        for profile_id, display_name, _unique_name in profile_list:
            context['cert_profile_list'][profile_id] = display_name

        context['profile_issuance_url'] = (
            f'{self.page_category}:{self.page_name}_certificate_lifecycle_management_choose_issuance_method'
        )

        return context


class AbstractChooseIssuanceMethodView(UserPermissionRequiredMixin, PageContextMixin, DetailView[DeviceModel]):
    """Choose between Trustpoint-generated and external-CSR issuance."""

    permission_required = AppPermissions.ISSUE_CERTIFICATES
    http_method_names = ('get',)
    model = DeviceModel
    context_object_name = 'device'
    template_name = 'devices/credentials/issuance_method_select.html'
    page_category = DEVICES_PAGE_CATEGORY
    page_name: str

    def get_certificate_profile(self) -> CertificateProfileModel:
        """Resolve the profile selected in the issuance URL."""
        return get_object_or_404(CertificateProfileModel, pk=self.kwargs['profile_id'])

    def dispatch(self, request: HttpRequest, *args: Any, **kwargs: Any) -> HttpResponse:
        """Dispatch the request, ensuring the selected profile exists."""
        self.profile = self.get_certificate_profile()
        return cast('HttpResponse', super().dispatch(request, *args, **kwargs))

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        """Add the selected profile and issuance-method URLs to the context."""
        context = super().get_context_data(**kwargs)
        context['next_url'] = _safe_next(self.request)
        context['profile'] = self.profile
        context['generated_url'] = (
            f'{self.page_category}:{self.page_name}_certificate_lifecycle_management_issue_profile_credential'
        )
        context['csr_url'] = (
            f'{self.page_category}:{self.page_name}_certificate_lifecycle_management_issue_csr_credential'
        )
        return context


class DeviceChooseIssuanceMethodView(AbstractChooseIssuanceMethodView):
    """Choose an issuance method within the devices section."""

    page_name = DEVICES_PAGE_DEVICES_SUBCATEGORY


class DeviceSelectCertificateProfileNewApplicationCredentialView(
    AbstractSelectCertificateProfileNewApplicationCredentialView
):
    """abc."""

    page_name = DEVICES_PAGE_DEVICES_SUBCATEGORY


class AbstractOnboardingIssueNewApplicationCredentialView(
    UserPermissionRequiredMixin, PageContextMixin, DetailView[DeviceModel]
):
    """abc."""

    permission_required = AppPermissions.ISSUE_CERTIFICATES
    http_method_names = ('get',)

    model = DeviceModel
    context_object_name = 'device'
    template_name = 'devices/credentials/issue_credential.html'

    page_category = DEVICES_PAGE_CATEGORY
    page_name: str

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        """Add the sections to the context.

        Args:
            **kwargs: Keyword arguments are passed to super().get_context_data(**kwargs).

        Returns:
            The context data for the view.
        """
        context = super().get_context_data(**kwargs)
        context['clm_url'] = f'{self.page_category}:{self.page_name}_certificate_lifecycle_management'
        context['next_url'] = _safe_next(self.request)
        context['heading'] = gettext_lazy('Issue New Application Credential')
        sections = []

        if not self.object.onboarding_config:
            err_msg = gettext_lazy('Device is not configured for onboarding')
            raise ValueError(err_msg)

        sections.append(
            {
                'heading': gettext_lazy('CMP with Domain Credential'),
                'description': gettext_lazy(
                    'This option will guide you through all steps and commands that are '
                    'required to issue a new application certificate using CMP '
                    'with OpenSSL using a shared-secret (HMAC).'
                ),
                'protocol': 'cmp',
                'enabled': self.object.onboarding_config.has_pki_protocol(OnboardingPkiProtocol.CMP),
                'url': (
                    f'{self.page_category}:{self.page_name}_onboarding_clm_issue_application_credential_cmp_domain_credential'
                ),
            }
        )

        sections.append(
            {
                'heading': gettext_lazy('EST with Domain Credential'),
                'description': gettext_lazy(
                    'This option will guide you through all steps and commands that are '
                    'required to issue a new application certificate using EST using OpenSSL and curL.'
                ),
                'protocol': 'est',
                'enabled': self.object.onboarding_config.has_pki_protocol(OnboardingPkiProtocol.EST),
                'url': (
                    f'{self.page_category}:{self.page_name}_onboarding_clm_issue_application_credential_est_domain_credential'
                ),
            }
        )

        sections.append(
            {
                'heading': gettext_lazy('REST with Domain Credential'),
                'description': gettext_lazy(
                    'This option will guide you through all steps and commands that are '
                    'required to issue a new application certificate using REST using curL.'
                ),
                'protocol': 'rest',
                'enabled': self.object.onboarding_config.has_pki_protocol(OnboardingPkiProtocol.REST),
                'url': (
                    f'{self.page_category}:{self.page_name}_onboarding_clm_issue_application_credential_rest_domain_credential'
                ),
            }
        )

        context['sections'] = sections if self.request.user.has_perm(AppPermissions.VIEW_HELP_PAGES) else []

        return context


class DeviceOnboardingIssueNewApplicationCredentialView(AbstractOnboardingIssueNewApplicationCredentialView):
    """abc."""

    page_name = DEVICES_PAGE_DEVICES_SUBCATEGORY


class OpcUaGdsPushOnboardingIssueNewApplicationCredentialView(AbstractOnboardingIssueNewApplicationCredentialView):
    """View for issuing application credentials for OPC UA GDS Push devices - redirects directly to help page."""

    page_name = DEVICES_PAGE_DEVICES_SUBCATEGORY

    def get(self, request: HttpRequest, *_args: Any, **_kwargs: Any) -> HttpResponse:
        """Redirect directly to the GDS Push application certificate help page if GDS Push is the only protocol."""
        self.object = self.get_object()

        if not self.object.onboarding_config:
            err_msg = gettext_lazy('Device is not configured for onboarding')
            messages.warning(request, err_msg)
            return redirect(
                f'{self.page_category}:{self.page_name}_certificate_lifecycle_management', pk=self.object.pk
            )

        if not self.object.onboarding_config.get_pki_protocols():
            err_msg = gettext_lazy(
                'All PKI protocols for this device to request application certificates are disabled.'
            )
            messages.warning(request, err_msg)
            return redirect(
                f'{self.page_category}:{self.page_name}_certificate_lifecycle_management', pk=self.object.pk
            )

        if not self.object.domain:
            err_msg = gettext_lazy('No domain is configured for this device.')
            messages.warning(request, err_msg)
            return redirect(
                f'{self.page_category}:{self.page_name}_certificate_lifecycle_management', pk=self.object.pk
            )

        # If CMP or EST are enabled, show the protocol selection page
        if self.object.onboarding_config.has_pki_protocol(
            OnboardingPkiProtocol.CMP
        ) or self.object.onboarding_config.has_pki_protocol(OnboardingPkiProtocol.EST):
            return super().get(request, *_args, **_kwargs)

        # Otherwise, redirect directly to the GDS Push application certificate help page
        return redirect(
            f'{self.page_category}:{self.page_name}_onboarding_clm_issue_application_credential_opc_ua_gds_push_domain_credential',
            pk=self.object.pk,
        )


class AbstractIssueCredentialView[FormClass: forms.Form](
    UserPermissionRequiredMixin, PageContextMixin, FormMixin[FormClass], DetailView[DeviceModel]
):
    """Base view for all credential issuance views."""

    http_method_names = ('get', 'post')
    permission_required = AppPermissions.ISSUE_CERTIFICATES

    model = DeviceModel
    context_object_name = 'device'
    template_name = 'devices/credentials/issue_application_credential.html'

    form_class: type[FormClass]
    friendly_name: str

    page_category = DEVICES_PAGE_CATEGORY
    page_name: str

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        """Add the form to the context.

        Args:
            **kwargs: Keyword arguments are passed to super().get_context_data(**kwargs).

        Returns:
            The context data for the view.
        """
        context = super().get_context_data(**kwargs)
        if 'form' not in kwargs:
            context['form'] = self.form_class(**self.get_form_kwargs())

        context['clm_url'] = f'devices:{self.page_name}_certificate_lifecycle_management'
        context['next_url'] = _safe_next(self.request)
        context['back_url'] = context['next_url'] or reverse(context['clm_url'], kwargs={'pk': self.object.pk})
        return context

    def get_success_url(self) -> str:
        """Return to the device after successful issuance."""
        return _safe_next(self.request) or reverse(
            f'devices:{self.page_name}_certificate_lifecycle_management', kwargs={'pk': self.object.pk}
        )

    def get_form_kwargs(self) -> dict[str, Any]:
        """This method adds the concerning device model to the form kwargs and returns them.

        Returns:
            The form kwargs including the concerning device model.
        """
        if self.object.domain is None:
            raise Http404(DeviceWithoutDomainErrorMsg)

        form_kwargs: dict[str, Any] = {}

        if self.request.method == 'POST':
            form_kwargs.update({'data': self.request.POST})

        return form_kwargs

    @abc.abstractmethod
    def issue_credential(self, device: DeviceModel, form: forms.Form) -> IssuedCredentialModel:
        """Abstract method to issue a credential.

        Args:
            device: The device to be associated with the new credential.
            form: The form instance containing the validated data.

        Returns:
            The IssuedCredentialModel object that was created and saved.
        """

    def post(self, request: HttpRequest, *_args: Any, **_kwargs: Any) -> HttpResponse:
        """Adds the object model to the instance and forwards to super().post().

        Args:
            request: The Django request object is only used implicitly through self.
            *_args: Positional arguments are discarded.
            **_kwargs: Keyword arguments are discarded.

        Returns:
            The HttpResponseBase object returned by super().post().
        """
        self.object = self.get_object()
        form = self.form_class(**self.get_form_kwargs())

        if form.is_valid():
            try:
                credential = self.issue_credential(device=self.object, form=form)
                del credential  # result unused beyond this point
                messages.success(
                    request, f'Successfully issued {self.friendly_name} for device {self.object.common_name}'
                )
            except Exception as e:  # noqa: BLE001
                messages.error(request, f'Failed to issue {self.friendly_name}: {e}')
                return HttpResponseRedirect(
                    _safe_next(request)
                    or reverse(
                        f'devices:{self.page_name}_certificate_lifecycle_management',
                        kwargs={'pk': self.object.pk},
                    )
                )
            return HttpResponseRedirect(self.get_success_url())

        return self.render_to_response(self.get_context_data(form=form))


class OpcUaGdsPushDiscoverServerView(
    UserPermissionRequiredMixin, PageContextMixin, LoggerMixin, DetailView[DeviceModel]
):
    """View to discover OPC UA server information without server-side authentication."""

    http_method_names = ('post',)
    permission_required = AppPermissions.MANAGE_DEVICES
    model = DeviceModel
    context_object_name = 'device'
    page_name = DEVICES_PAGE_DEVICES_SUBCATEGORY

    def post(self, request: HttpRequest, *_args: Any, **_kwargs: Any) -> HttpResponse:
        """Handle the POST request to discover server information."""
        self.object = self.get_object()

        try:
            from request.gds_push import GdsPushService  # noqa: PLC0415 - keep optional asyncua out of startup.

            service = GdsPushService(device=self.object, insecure=True)

            success, message, server_info = asyncio.run(
                asyncio.wait_for(service.discover_server(), timeout=DISCOVERY_TIMEOUT_SECONDS)
            )

            if success and server_info:
                messages.success(request, message)

                server_info['device_id'] = self.object.pk
                request.session['opc_ua_server_info'] = server_info

                if server_info.get('server_certificate_available'):
                    messages.info(
                        request, 'Server certificate found. You can update the truststore with this certificate.'
                    )
            else:
                messages.error(request, f'Failed to discover server: {message}')

        except TimeoutError:
            messages.error(request, 'Failed to discover server: the request timed out.')
        except Exception:
            self.logger.exception('Unexpected error during OPC UA discovery')
            messages.error(
                request,
                'Unexpected error during discovery. Check the server address, port and network connection.',
            )

        return HttpResponseRedirect(
            reverse_lazy(
                f'devices:{self.page_name}_onboarding_truststore_associated_help', kwargs={'pk': self.object.pk}
            )
        )


class OpcUaGdsPushDiscoveredCertificateView(UserPermissionRequiredMixin, PageContextMixin, DetailView[DeviceModel]):
    """Download the server certificate captured during discovery."""

    http_method_names = ('get',)
    permission_required = AppPermissions.MANAGE_DEVICES
    model = DeviceModel
    page_name = DEVICES_PAGE_DEVICES_SUBCATEGORY

    def get(self, request: HttpRequest, *_args: Any, **_kwargs: Any) -> HttpResponse:
        """Return the discovered DER certificate from the session."""
        self.object = self.get_object()
        server_info = request.session.get('opc_ua_server_info') or {}
        encoded = server_info.get('server_certificate')
        if server_info.get('device_id') != self.object.pk or not encoded:
            msg = 'No discovered server certificate is available. Run discovery again.'
            raise Http404(msg)
        try:
            certificate = base64.b64decode(encoded, validate=True)
        except (ValueError, TypeError) as e:
            msg = 'The discovered server certificate is invalid. Run discovery again.'
            raise Http404(msg) from e

        response = HttpResponse(certificate, content_type='application/pkix-cert')
        response['Content-Disposition'] = 'attachment; filename="opc-ua-server.der"'
        return response


class OpcUaGdsPushTruststoreAssociationView(
    UserPermissionRequiredMixin, LoggerMixin, PageContextMixin, FormView[OpcUaGdsPushTruststoreAssociationForm]
):
    """View for associating a truststore with an OPC UA GDS Push device's onboarding configuration."""

    form_class = OpcUaGdsPushTruststoreAssociationForm
    permission_required = AppPermissions.MANAGE_DEVICES
    template_name = 'devices/truststore_association.html'
    page_name = DEVICES_PAGE_DEVICES_SUBCATEGORY

    def get_form_kwargs(self) -> dict[str, Any]:
        """Add the device instance to the form kwargs."""
        kwargs = super().get_form_kwargs()
        kwargs['instance'] = self.get_device()
        truststore_id = self.request.GET.get('truststore_id')
        if truststore_id:
            try:
                truststore = TruststoreModel.objects.get(pk=truststore_id)
                kwargs['initial'] = kwargs.get('initial', {})
                kwargs['initial']['opc_trust_store'] = truststore
            except TruststoreModel.DoesNotExist:
                self.logger.warning(
                    'Truststore with id %s does not exist. Ignoring truststore_id parameter.', truststore_id
                )

        return kwargs

    def get_device(self) -> DeviceModel:
        """Get the device from the URL parameters."""
        pk = self.kwargs.get('pk')
        try:
            device = DeviceModel.objects.get(pk=pk)
        except DeviceModel.DoesNotExist as e:
            exc_msg = f'Device with pk {pk} does not exist.'
            raise Http404(exc_msg) from e
        if device.device_type != DeviceModel.DeviceType.OPC_UA_GDS_PUSH:
            raise Http404(gettext_lazy('Device is not configured for OPC UA GDS Push.'))
        return device

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        """Add the device and import form to the context."""
        context = super().get_context_data(**kwargs)
        context['device'] = self.get_device()
        context['import_form'] = TruststoreAddForm()
        context['can_manage_truststores'] = self.request.user.has_perm(AppPermissions.MANAGE_TRUSTSTORES)
        server_info = self.request.session.get('opc_ua_server_info') or {}
        context['discovered_certificate_available'] = bool(
            server_info.get('server_certificate') and server_info.get('device_id') == self.get_device().pk
        )
        details = None
        encoded = server_info.get('server_certificate')
        if encoded and server_info.get('device_id') == self.get_device().pk:
            try:
                certificate = x509.load_der_x509_certificate(base64.b64decode(encoded, validate=True))
            except (TypeError, ValueError):
                details = None
            else:
                details = {
                    'subject': certificate.subject.rfc4514_string(),
                    'sha256': certificate.fingerprint(hashes.SHA256()).hex().upper(),
                }
        context['discovered_certificate_details'] = details
        return context

    def post(self, request: HttpRequest, *args: Any, **kwargs: Any) -> HttpResponse:
        """Handle association, upload, and remote certificate retrieval."""
        if request.POST.get('action') == 'retrieve_server_certificate':
            return self._handle_retrieve(request)
        if 'trust_store_file' in request.FILES:
            return self._handle_import(request)

        return super().post(request, *args, **kwargs)

    def _handle_retrieve(self, request: HttpRequest) -> HttpResponse:
        """Create a truststore from fresh discovery and select it for association."""
        if not request.user.has_perm(AppPermissions.MANAGE_TRUSTSTORES):
            raise PermissionDenied
        device = self.get_device()
        association_url = reverse('devices:devices_truststore_association', kwargs={'pk': device.pk})
        try:
            from request.gds_push import GdsPushService  # noqa: PLC0415 - keep optional asyncua out of startup.

            service = GdsPushService(device=device, insecure=True)
            success, message, server_info = asyncio.run(
                asyncio.wait_for(service.discover_server(), timeout=DISCOVERY_TIMEOUT_SECONDS)
            )
            if not success:
                messages.error(request, f'Failed to retrieve server certificate: {message}')
                return HttpResponseRedirect(association_url)
            if not server_info or not server_info.get('server_certificate'):
                messages.error(request, 'The remote server did not provide a server certificate.')
                return HttpResponseRedirect(association_url)

            certificate = x509.load_der_x509_certificate(
                base64.b64decode(server_info['server_certificate'], validate=True)
            )
            fingerprint = certificate.fingerprint(hashes.SHA256()).hex().upper()
            existing_order = (
                TruststoreOrderModel.objects.filter(
                    certificate__sha256_fingerprint=fingerprint,
                    trust_store__intended_usage=TruststoreModel.IntendedUsage.OPC_UA_GDS_PUSH,
                )
                .select_related('trust_store')
                .order_by('order')
                .first()
            )
            existing = None
            if existing_order is not None and existing_order.order == 0:
                candidate = existing_order.trust_store
                if candidate.truststoreordermodel_set.count() == 1:
                    existing = candidate
            if existing is not None:
                server_info['device_id'] = device.pk
                request.session['opc_ua_server_info'] = server_info
                messages.success(
                    request,
                    f'Using the existing truststore {existing.unique_name}. Review it and associate it below.',
                )
                return HttpResponseRedirect(f'{association_url}?truststore_id={existing.pk}')
            with transaction.atomic():
                truststore = TruststoreAddForm.save_trust_store(
                    unique_name=f'opc-ua-server-{device.pk}-{uuid.uuid4().hex}',
                    intended_usage=TruststoreModel.IntendedUsage.OPC_UA_GDS_PUSH,
                    certificates=[certificate],
                )
        except TimeoutError:
            messages.error(request, 'Failed to retrieve server certificate: the request timed out.')
        except Exception:
            self.logger.exception('Failed to create truststore from remote server certificate')
            messages.error(
                request,
                'Failed to retrieve server certificate. Check the server address, port and certificate.',
            )
        else:
            server_info['device_id'] = device.pk
            request.session['opc_ua_server_info'] = server_info
            messages.success(request, 'Created an OPC UA GDS Push truststore. Review it and associate it below.')
            return HttpResponseRedirect(f'{association_url}?truststore_id={truststore.pk}')
        return HttpResponseRedirect(association_url)

    def _handle_import(self, request: HttpRequest) -> HttpResponse:
        """Handle truststore import from modal."""
        if not request.user.has_perm(AppPermissions.MANAGE_TRUSTSTORES):
            raise PermissionDenied
        import_form = TruststoreAddForm(request.POST, request.FILES)

        if import_form.is_valid():
            truststore = import_form.save(actor=request.user)
            n_certificates = truststore.number_of_certificates
            msg_str = ngettext(
                'Successfully created the Truststore %(name)s with %(count)i certificate.',
                'Successfully created the Truststore %(name)s with %(count)i certificates.',
                n_certificates,
            ) % {
                'name': truststore.unique_name,
                'count': n_certificates,
            }
            messages.success(request, msg_str)

            return HttpResponseRedirect(
                reverse('devices:devices_truststore_association', kwargs={'pk': self.get_device().pk})
                + f'?truststore_id={truststore.id}'
            )

        context = self.get_context_data()
        context['import_form'] = import_form
        return self.render_to_response(context)

    def form_valid(self, form: OpcUaGdsPushTruststoreAssociationForm) -> HttpResponseRedirect:
        """Handle successful form submission."""
        form.save()
        messages.success(
            self.request, f'Successfully associated truststore with device {self.get_device().common_name}'
        )
        return HttpResponseRedirect(
            reverse_lazy(
                f'devices:{DEVICES_PAGE_DEVICES_SUBCATEGORY}_onboarding_truststore_associated_help',
                kwargs={'pk': self.get_device().pk},
            )
        )


class AbstractIssueProfileCredentialView(FormErrorMessageMixin, AbstractIssueCredentialView[CertificateIssuanceForm]):
    """View to issue a new certificate profile credential."""

    friendly_name = 'Certificate Profile Credential'

    page_name: str

    template_name = 'pki/cert_profiles/issuance.html'
    form_class = CertificateIssuanceForm

    def dispatch(self, request: HttpRequest, *args: Any, **kwargs: Any) -> HttpResponse:
        """Dispatch the request, ensuring the profile exists."""
        self.profile = self.get_certificate_profile()
        return cast('HttpResponse', super().dispatch(request, *args, **kwargs))

    def get_certificate_profile(self) -> CertificateProfileModel:
        """Resolve the profile selected in the issuance URL."""
        return get_object_or_404(CertificateProfileModel, pk=self.kwargs['profile_id'])

    def get_form_kwargs(self) -> dict[str, Any]:
        """Get form kwargs, including the profile and device/domain for template resolution."""
        kwargs = super().get_form_kwargs()
        raw_profile = self.profile.profile
        kwargs['profile'] = raw_profile
        kwargs['device'] = self.object
        kwargs['domain'] = self.object.domain
        return kwargs

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        """Add additional context data."""
        context = super().get_context_data(**kwargs)
        context['profile'] = self.profile
        context['profile_dict'] = self.get_form_kwargs()['profile']
        return context

    def form_valid(self, form: forms.Form) -> HttpResponse:
        """Handle the case where the form is valid."""
        if not isinstance(form, CertificateIssuanceForm):
            err_msg = 'Invalid form type. Expected CertificateIssuanceForm.'
            messages.error(self.request, err_msg)
            return self.form_invalid(form)
        try:
            self.cert_builder = form.get_certificate_builder()
        except ValueError as e:
            messages.error(
                self.request, gettext_lazy('Error generating certificate builder: {error}').format(error=str(e))
            )
            return self.form_invalid(form)

        messages.success(
            self.request,
            gettext_lazy('Certificate builder generated successfully.'),
        )
        return HttpResponseRedirect(reverse_lazy('pki:cert_profiles'))

    def issue_credential(self, device: DeviceModel, form: forms.Form) -> IssuedCredentialModel:
        """Issues a credential based on the selected certificate profile.

        Args:
            device: The device to be associated with the new credential.
            form: The form instance containing the validated data.

        Returns:
            The IssuedCredentialModel object that was created and saved.
        """
        if not isinstance(form, CertificateIssuanceForm):
            err_msg = 'Invalid form type. Expected CertificateIssuanceForm.'
            raise TypeError(err_msg)
        if not device.domain:
            raise Http404(DeviceWithoutDomainErrorMsg)

        ctx = ManualCredentialRequestContext(
            device=device,
            domain=device.domain,
            cert_profile_str=self.profile.unique_name,
            actor=self.request.user if self.request.user.is_authenticated else None,
            manual_issuance_method=ManualIssuanceMethod.TRUSTPOINT_GENERATED,
        )

        ctx.cert_requested = form.get_certificate_builder(request_context=ctx)
        ManualAuthorization().authorize(ctx)
        CredentialIssueProcessor().process_operation(ctx)
        if not ctx.issued_credential:
            err_msg = 'Issued credential not in context.'
            raise ValueError(err_msg)
        return ctx.issued_credential


class OpcUaGdsPushIssueDomainCredentialView(AbstractIssueProfileCredentialView):
    """Issue a profile-based domain credential for OPC UA GDS Push onboarding."""

    page_name = DEVICES_PAGE_DEVICES_SUBCATEGORY
    friendly_name = 'Domain Credential'

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        """Warn when the domain is using a different credential profile."""
        context = super().get_context_data(**kwargs)
        if self.profile.unique_name != 'opc_ua_domain_credential':
            messages.warning(
                self.request,
                format_html(
                    str(
                        gettext_lazy(
                            'This domain is not using the OPC UA Domain Credential profile. '
                            'Select it in the <a href="{url}">domain settings</a> before issuing '
                            'an OPC UA domain credential.'
                        )
                    ),
                    url=reverse('pki:domains-config', kwargs={'pk': self.object.domain_id}),
                ),
            )
        return context

    def get_certificate_profile(self) -> CertificateProfileModel:
        """Resolve the device's domain profile without requiring a profile URL parameter."""
        device = self.get_object()
        if (
            device.device_type != DeviceModel.DeviceType.OPC_UA_GDS_PUSH
            or not device.onboarding_config
            or device.onboarding_config.onboarding_protocol != OnboardingProtocol.OPC_GDS_PUSH
        ):
            raise Http404(gettext_lazy('Device is not configured for OPC UA GDS Push onboarding.'))
        if device.domain is None:
            raise Http404(DeviceWithoutDomainErrorMsg)
        return device.domain.get_domain_credential_profile()

    def get_success_url(self) -> str:
        """Continue onboarding with truststore association."""
        return reverse('devices:devices_truststore_association', kwargs={'pk': self.object.pk})


class AbstractIssueCsrCredentialView(AbstractIssueCredentialView[CsrIssuanceForm]):
    """Issue an application credential from an externally generated CSR."""

    form_class = CsrIssuanceForm
    template_name = 'devices/credentials/csr_issuance.html'
    friendly_name = 'Certificate Profile Credential'
    page_name: str

    def get_certificate_profile(self) -> CertificateProfileModel:
        """Resolve the profile selected in the issuance URL."""
        return get_object_or_404(CertificateProfileModel, pk=self.kwargs['profile_id'])

    def dispatch(self, request: HttpRequest, *args: Any, **kwargs: Any) -> HttpResponse:
        """Dispatch the request, ensuring the selected profile exists."""
        self.profile = self.get_certificate_profile()
        return cast('HttpResponse', super().dispatch(request, *args, **kwargs))

    def get_form_kwargs(self) -> dict[str, Any]:
        """Add uploaded files to the CSR form arguments."""
        kwargs: dict[str, Any] = {}
        if self.request.method == 'POST':
            kwargs['data'] = self.request.POST
            kwargs['files'] = self.request.FILES
        return kwargs

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        """Add the selected profile and method-navigation URL to the context."""
        context = super().get_context_data(**kwargs)
        context['profile'] = self.profile
        context['method_url'] = (
            f'{self.page_category}:{self.page_name}_certificate_lifecycle_management_choose_issuance_method'
        )
        return context

    def issue_credential(self, device: DeviceModel, form: forms.Form) -> IssuedCredentialModel:
        """Issue a keyless application credential from the validated CSR."""
        if not isinstance(form, CsrIssuanceForm):
            err_msg = 'Invalid form type. Expected CsrIssuanceForm.'
            raise TypeError(err_msg)
        if not device.domain:
            raise Http404(DeviceWithoutDomainErrorMsg)
        csr = form.cleaned_data['csr']
        ctx = ManualCredentialRequestContext(
            device=device,
            domain=device.domain,
            cert_profile_str=self.profile.unique_name,
            actor=self.request.user if self.request.user.is_authenticated else None,
            cert_requested=csr,
            csr_strict=True,
            manual_issuance_method=ManualIssuanceMethod.EXTERNAL_CSR,
        )
        csr_to_request(csr)
        ManualAuthorization().authorize(ctx)
        CredentialIssueProcessor().process_operation(ctx)
        if not ctx.issued_credential:
            err_msg = 'Issued credential not in context.'
            raise ValueError(err_msg)
        return ctx.issued_credential


class DeviceIssueCsrCredentialView(AbstractIssueCsrCredentialView):
    """Issue a CSR-backed credential within the devices section."""

    page_name = DEVICES_PAGE_DEVICES_SUBCATEGORY


class DeviceIssueProfileCredentialView(AbstractIssueProfileCredentialView):
    """Issue a new certificate profile credential within the devices section."""

    page_name = DEVICES_PAGE_DEVICES_SUBCATEGORY


class DeviceChooseDomainCredentialIssuanceMethodView(AbstractChooseIssuanceMethodView):
    """Choose how to issue an onboarding device's domain credential."""

    page_name = DEVICES_PAGE_DEVICES_SUBCATEGORY

    def get_certificate_profile(self) -> CertificateProfileModel:
        """Always use the domain credential profile configured for the device."""
        return _get_domain_credential_profile(self.get_object())

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        """Point the method links at domain credential issuance views."""
        context = super().get_context_data(**kwargs)
        context['generated_url'] = (
            f'{self.page_category}:{self.page_name}_certificate_lifecycle_management_issue_domain_credential'
        )
        context['csr_url'] = (
            f'{self.page_category}:{self.page_name}_certificate_lifecycle_management_issue_domain_credential_csr'
        )
        return context


class DeviceIssueDomainCredentialView(AbstractIssueProfileCredentialView):
    """Issue a Trustpoint-generated domain credential for an onboarding device."""

    page_name = DEVICES_PAGE_DEVICES_SUBCATEGORY
    friendly_name = 'Domain Credential'

    def get_certificate_profile(self) -> CertificateProfileModel:
        """Always use the domain credential profile configured for the device."""
        return _get_domain_credential_profile(self.get_object())

    def issue_credential(self, device: DeviceModel, form: forms.Form) -> IssuedCredentialModel:
        """Issue the domain credential and complete manual onboarding."""
        return _issue_manual_domain_credential(
            device,
            form,
            super().issue_credential,
        )


class DeviceIssueDomainCredentialCsrView(AbstractIssueCsrCredentialView):
    """Issue a domain credential from an uploaded CSR."""

    page_name = DEVICES_PAGE_DEVICES_SUBCATEGORY
    friendly_name = 'Domain Credential'

    def get_certificate_profile(self) -> CertificateProfileModel:
        """Always use the domain credential profile configured for the device."""
        return _get_domain_credential_profile(self.get_object())

    def issue_credential(self, device: DeviceModel, form: forms.Form) -> IssuedCredentialModel:
        """Issue the domain credential and complete manual onboarding."""
        return _issue_manual_domain_credential(
            device,
            form,
            super().issue_credential,
        )

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        """Point the back link at the domain credential method selection."""
        context = super().get_context_data(**kwargs)
        context['method_url'] = (
            f'{self.page_category}:{self.page_name}'
            '_certificate_lifecycle_management_choose_domain_credential_issuance_method'
        )
        return context
