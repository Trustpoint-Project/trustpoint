# Copyright (c) 2025 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""This module contains all views concerning the help pages used within the devices app."""

from __future__ import annotations

import ipaddress
import json
from datetime import datetime
from functools import partial
from pathlib import Path
from typing import TYPE_CHECKING, Any, ClassVar, cast, override

from cryptography import x509
from django.conf import settings
from django.contrib import messages
from django.core.exceptions import PermissionDenied, ValidationError
from django.core.management import call_command
from django.db import transaction
from django.http import FileResponse, Http404, HttpResponse, HttpResponseRedirect
from django.urls import reverse
from django.utils import timezone
from django.utils.html import escape, format_html, format_html_join, strip_tags
from django.utils.safestring import SafeString, mark_safe
from django.utils.translation import gettext as _non_lazy
from django.utils.translation import gettext_lazy as _
from django.views.generic.base import TemplateView, View
from django.views.generic.detail import DetailView
from pydantic import ValidationError as PydanticValidationError

from devices.models import DeviceModel
from devices.secrets import assign_secret
from devices.views import PublicKeyInfoMissingErrorMsg
from help_pages.base import (
    HelpContext,
    HelpPageStrategy,
    build_cmp_signer_trust_store_section,
    build_keygen_section,
    build_profile_select_section,
    build_tls_trust_store_section,
)
from help_pages.cert_parameters import CertParameterTemplate, build_cert_parameter_rows
from help_pages.commands import (
    AokiCmpIDevIDCommandBuilder,
    AokiEstIDevIDCommandBuilder,
    CmpClientCertificateCommandBuilder,
    CmpSharedSecretCommandBuilder,
    EstClientCertificateCommandBuilder,
    EstUsernamePasswordCommandBuilder,
    RestClientCertificateCommandBuilder,
    RestUsernamePasswordCommandBuilder,
    escape_shell_double_quotes,
)
from help_pages.forms import IpAddressForm
from help_pages.help_section import HelpPage, HelpRow, HelpSection, ValueRenderType
from onboarding.models import (
    NoOnboardingConfigModel,
    NoOnboardingPkiProtocol,
    OnboardingConfigModel,
    OnboardingProtocol,
    OnboardingStatus,
)
from pki.forms.cert_profiles import CertificateIssuanceForm, ProfileBasedFormFieldBuilder
from pki.models import IssuedCredentialModel, TruststoreModel
from pki.models.certificate import RevokedCertificateModel
from pki.models.truststore import ActiveTrustpointTlsServerCredentialModel
from pki.util.cert_profile import JSONProfileVerifier, ProfileValidationError
from request.request_context import BaseRequestContext
from request.template_vars import resolve_template_variables
from trustpoint.page_context import (
    DEVICES_PAGE_AGENTS_SUBCATEGORY,
    DEVICES_PAGE_CATEGORY,
    DEVICES_PAGE_DEVICES_SUBCATEGORY,
    DEVICES_PAGE_ZERO_TOUCH_SUBCATEGORY,
    PageContextMixin,
)
from trustpoint.views.base import SuperuserRequiredMixin, UserPermissionRequiredMixin
from users.permissions import AppPermissions

if TYPE_CHECKING:
    from collections.abc import Callable
    from typing import Any

    from django.http import HttpRequest

    from pki.models import CaModel, CredentialModel


# --------------------------------------------------- Base Classes ----------------------------------------------------


class BaseHelpView(UserPermissionRequiredMixin, PageContextMixin, DetailView[DeviceModel]):
    """Base help view that constructs the context."""

    template_name = 'help/help_page.html'
    http_method_names = ('get', 'post')
    model = DeviceModel
    context_object_name = 'device'
    permission_required = AppPermissions.VIEW_HELP_PAGES

    page_category = DEVICES_PAGE_CATEGORY
    page_name: str
    strategy: HelpPageStrategy
    manual_webui = False

    def has_permission(self) -> bool:
        """Secret-bearing pages also require the credential-download permission."""
        if not super().has_permission():
            return False
        if self.strategy.shows_enrollment_secret:
            return bool(self.request.user.has_perm(AppPermissions.DOWNLOAD_CREDENTIALS))
        return True

    def uses_onboarding_credential(self) -> bool:
        """Return whether this help page uses an onboarding password or shared secret."""
        return isinstance(
            self.strategy,
            (
                OnboardingDomainCredentialCmpSharedSecretStrategy,
                OnboardingDomainCredentialEstUsernamePasswordStrategy,
                OnboardingDomainCredentialRestUsernamePasswordStrategy,
                AgentSetupProfileStrategy,
            ),
        )

    def post(self, request: HttpRequest, *args: Any, **kwargs: Any) -> HttpResponseRedirect:
        """Rotate an expired onboarding credential and restart its configured lifetime."""
        del args, kwargs
        if not request.user.has_perm(AppPermissions.MANAGE_DEVICES):
            raise PermissionDenied
        self.object = self.get_object()
        if isinstance(self.strategy, NoOnboardingScepStrategy):
            return self._reset_scep_challenge(request)
        if not self.uses_onboarding_credential() or not self.object.onboarding_config_id:
            raise Http404(_('No renewable onboarding credential is configured for this device.'))
        with transaction.atomic():
            config = OnboardingConfigModel.objects.get(pk=self.object.onboarding_config_id)
            if config.onboarding_protocol == OnboardingProtocol.CMP_SHARED_SECRET:
                credential_field = 'cmp_shared_secret'
            elif config.onboarding_protocol in (
                OnboardingProtocol.EST_USERNAME_PASSWORD,
                OnboardingProtocol.REST_USERNAME_PASSWORD,
                OnboardingProtocol.AGENT,
            ):
                credential_field = 'est_password'
            else:
                raise Http404(_('No renewable onboarding credential is configured for this device.'))
            if (
                config.onboarding_status != OnboardingStatus.ONBOARDED
                and config.is_credential_expired()
                and getattr(config, credential_field)
            ):
                try:
                    assign_secret(config, credential_field, device=self.object, actor=request.user)
                except ValidationError:
                    messages.error(request, _('This onboarding credential cannot currently be renewed.'))
                    return HttpResponseRedirect(request.get_full_path())
                messages.success(request, _('The onboarding credential was renewed.'))
            else:
                messages.warning(request, _('The onboarding credential is not expired or is no longer available.'))
        return HttpResponseRedirect(request.get_full_path())

    def _reset_scep_challenge(self, request: HttpRequest) -> HttpResponseRedirect:
        """Create a fresh per-device SCEP challengePassword."""
        config_id = self.object.no_onboarding_config_id
        if config_id is None:
            raise Http404(_('SCEP is not enabled for this device.'))

        config = NoOnboardingConfigModel.objects.filter(pk=config_id).first()
        if config is None or not config.has_pki_protocol(NoOnboardingPkiProtocol.SCEP):
            raise Http404(_('SCEP is not enabled for this device.'))

        try:
            assign_secret(config, 'scep_challenge', device=self.object, actor=request.user)
        except ValidationError:
            messages.error(request, _('This SCEP authorization cannot be replaced.'))
            return HttpResponseRedirect(request.get_full_path())
        messages.success(request, _('The SCEP challengePassword was replaced.'))
        return HttpResponseRedirect(request.get_full_path())

    def _make_context(self, host_ip: str = '127.0.0.1') -> HelpContext:
        device = self.object
        domain = getattr(device, 'domain', None)
        if not domain:
            raise Http404(_('No domain is configured for this device.'))

        https_port = self.request.META.get('HTTP_X_FORWARDED_PORT', getattr(settings, 'TP_HTTPS_PORT', '443'))
        host_base = f'https://{host_ip}:{https_port}' if str(https_port) != '443' else f'https://{host_ip}'
        cred_count = IssuedCredentialModel.objects.filter(device=device).count()

        public_key_info = domain.public_key_info
        if not public_key_info:
            raise Http404(PublicKeyInfoMissingErrorMsg)

        allowed_app_profiles = list(
            domain.get_allowed_cert_profiles().exclude(
                certificate_profile__unique_name=domain.get_domain_credential_profile_name()
            )
        )

        return HelpContext(
            device=device,
            domain=domain,
            domain_unique_name=domain.unique_name,
            allowed_app_profiles=allowed_app_profiles,
            public_key_info=public_key_info,
            host_base=host_base,
            host_cmp_path=f'{host_base}/.well-known/cmp/p/{domain.unique_name}',
            host_est_path=f'{host_base}/.well-known/est/{domain.unique_name}',
            cred_count=cred_count,
            request=self.request,
        )

    @override
    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        """Gets the context data and builds the HelpPage.

        Args:
            kwargs: Passed to super().get_context_data().

        Returns:
            The django context for the detail view.
        """
        context = super().get_context_data(**kwargs)
        if not self.strategy:
            err_msg = _('No strategy configured.')
            raise RuntimeError(err_msg)
        ips = []
        try:
            active_tls = ActiveTrustpointTlsServerCredentialModel.objects.get(id=1)
            credential_model: CredentialModel | None = active_tls.credential

            if not credential_model:
                messages.error(self.request, 'Active TLS has no credential')
            else:
                cert = credential_model.get_certificate_serializer().as_crypto()
                san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
                ips = [
                    str(entry.value)
                    for entry in san.value
                    if isinstance(entry, x509.IPAddress) and isinstance(entry.value, ipaddress.IPv4Address)
                ]
        except ActiveTrustpointTlsServerCredentialModel.DoesNotExist:
            messages.error(self.request, 'Active TLS record not found')
        except AttributeError as e:
            messages.error(self.request, f'Invalid credential or certificate: {e}')
        except ValueError as e:
            messages.error(self.request, f'Certificate parsing error: {e}')
        host_ip = '127.0.0.1'
        if not ips:
            ips.append(host_ip)
        data = self.request.GET.dict()
        form = IpAddressForm(ip_choices=ips, data=data or None, initial={'host_ip': host_ip})
        if form.is_bound and form.is_valid():
            host_ip = form.cleaned_data['host_ip']
        elif form.is_bound:
            messages.error(self.request, 'Given IP address is not valid. Setting to 127.0.0.1')

        help_context = self._make_context(host_ip)

        sections, heading = self.strategy.build_sections(help_context=help_context)

        onboarding_config = self.object.onboarding_config
        context['credential_expired'] = bool(
            self.uses_onboarding_credential() and onboarding_config and onboarding_config.is_credential_expired()
        )
        context['can_renew_credential'] = self.request.user.has_perm(AppPermissions.MANAGE_DEVICES)
        context['help_page'] = HelpPage(heading=heading, sections=sections)
        context['manual_webui'] = self.manual_webui
        context['ValueRenderType_CODE'] = ValueRenderType.CODE.value
        context['ValueRenderType_PLAIN'] = ValueRenderType.PLAIN.value
        context['ValueRenderType_HTML'] = ValueRenderType.HTML.value
        context['clm_url'] = self.get_clm_url()
        context['form'] = form
        return context

    def get_clm_url(self) -> str:
        """Return the CLM page URL name for this help view."""
        return f'{self.page_category}:{self.page_name}_certificate_lifecycle_management'


# ------------------------------------- No Onboarding - Help Page Implementations -------------------------------------


def _build_cert_profile_sections(
    help_context: HelpContext,
    command_row_key: str,
    build_command: Callable[[str, dict[str, Any]], str],
    build_section: Callable[[str, str, HelpRow], HelpSection],
) -> list[HelpSection]:
    """Build the Certificate Parameters section followed by one command section per allowed profile.

    Args:
        help_context: The help context.
        command_row_key: The key of the row containing the profile-dependent command.
        build_command: Builds the command from the profile name and a sample request.
        build_section: Builds the profile section from title, profile name and command row.

    Returns:
        The Certificate Parameters section (if any profile is allowed) and the profile sections.
    """
    parameter_rows: list[HelpRow] = []
    profile_sections: list[HelpSection] = []
    for i, profile in enumerate(help_context.allowed_app_profiles):
        name = profile.alias or profile.certificate_profile.unique_name
        title = _non_lazy(f'Certificate Request for a {profile.certificate_profile.display_name or name} Certificate')
        hidden = i > 0
        try:
            profile_data = resolve_template_variables(
                profile.certificate_profile.profile,
                BaseRequestContext(device=help_context.device, domain=help_context.domain),
            )
            verifier = JSONProfileVerifier(profile_data)
            template = CertParameterTemplate.build(
                verifier.get_sample_request(), verifier.get_editable_fields(), partial(build_command, name)
            )
        except (
            json.JSONDecodeError,
            PydanticValidationError,
            ProfileValidationError,
            ValueError,
            AttributeError,
            TypeError,
        ) as e:
            err_msg = f'The command cannot be generated because the Certificate Profile is malformed: {e}'
            parameter_rows.extend(build_cert_parameter_rows(name, None, hidden=hidden))
            profile_sections.append(
                HelpSection(
                    title, [HelpRow(command_row_key, err_msg, ValueRenderType.PLAIN)], css_id=name, hidden=hidden
                )
            )
            continue

        parameter_rows.extend(build_cert_parameter_rows(name, template, hidden=hidden))
        command_row = HelpRow(
            command_row_key, template.initial_command, ValueRenderType.CODE, css_id=f'cert-params-command-{name}'
        )
        section = build_section(title, name, command_row)
        section.hidden = hidden
        profile_sections.append(section)

    if not parameter_rows:
        return profile_sections
    return [HelpSection(_non_lazy('Certificate Parameters'), parameter_rows), *profile_sections]


class NoOnboardingCmpSharedSecretStrategy(HelpPageStrategy):
    """Strategy for building the no-onboarding CMP shared-secret help page."""

    shows_enrollment_secret = True

    @override
    def build_sections(self, help_context: HelpContext) -> tuple[list[HelpSection], str]:
        device = help_context.get_device_or_http_404()
        domain = help_context.domain
        if domain is None:
            err_msg = 'Domain is required'
            raise Http404(err_msg)
        no_onboarding_config = getattr(device, 'no_onboarding_config', None)
        if not no_onboarding_config:
            raise Http404(_('Onboarding is configured for this device.'))
        cmp_shared_secret = no_onboarding_config.cmp_shared_secret
        operation = 'certification'
        base = help_context.host_cmp_path

        summary = HelpSection(
            _non_lazy('Summary'),
            [
                HelpRow(
                    _non_lazy('Certificate Request URL'),
                    f'{base}/<certificate_profile>/{operation}',
                    ValueRenderType.CODE,
                ),
                HelpRow(_non_lazy('Key Identifier (KID)'), str(device.pk), ValueRenderType.CODE),
                HelpRow(
                    _non_lazy('Required Public Key Type'),
                    str(domain.public_key_info),
                    ValueRenderType.CODE,
                ),
                HelpRow(_non_lazy('Shared-Secret'), cmp_shared_secret, ValueRenderType.CODE),
            ],
        )

        cred = help_context.cred_count

        def _build_section(title: str, profile_name: str, command_row: HelpRow) -> HelpSection:
            return HelpSection(title, [command_row], css_id=profile_name)

        def _build_command(profile_name: str, sample_request: dict[str, Any]) -> str:
            return CmpSharedSecretCommandBuilder.get_dynamic_cert_profile_command(
                sample_request=sample_request,
                host=f'{base}/{profile_name}/{operation}',
                pk=device.pk,
                shared_secret=cmp_shared_secret,
                cred_number=cred,
            )

        sections = [
            summary,
            build_keygen_section(help_context, file_name=''),
            build_profile_select_section(app_cert_profiles=help_context.allowed_app_profiles),
            *_build_cert_profile_sections(help_context, _non_lazy('OpenSSL Command'), _build_command, _build_section),
        ]

        return sections, _non_lazy('Help - Issue Application Certificates using CMP with a shared-secret (HMAC)')


class CmpRevocationStrategy(HelpPageStrategy):
    """Strategy for building the no-onboarding CMP shared-secret help page."""

    REASON_CODE_MAPPING: ClassVar[dict[str, int]] = {
        'unspecified': 0,
        'keyCompromise': 1,
        'cACompromise': 2,
        'affiliationChanged': 3,
        'superseded': 4,
        'cessationOfOperation': 5,
        'certificateHold': 6,
        # value 7 is not used
        'removeFromCRL': 8,
        'privilegeWithdrawn': 9,
        'aACompromise': 10,
    }

    @override
    def build_sections(self, help_context: HelpContext) -> tuple[list[HelpSection], str]:
        device = help_context.get_device_or_http_404()
        no_onboarding_config = getattr(device, 'no_onboarding_config', None)
        if not no_onboarding_config:
            raise Http404(_('Onboarding is configured for this device.'))
        operation = 'revocation'
        base = help_context.host_cmp_path

        app_credentials = IssuedCredentialModel.objects.filter(
            device=device, issued_credential_type=IssuedCredentialModel.IssuedCredentialType.APPLICATION_CREDENTIAL
        ).select_related('credential__certificate', 'domain')

        credential_rows = []
        for app_cred in app_credentials:
            cert = app_cred.credential.certificate_or_error
            cert_url = reverse('pki:certificate-detail', kwargs={'pk': cert.pk})
            credential_link = format_html('<a href="{}" target="_blank">{}</a>', cert_url, app_cred.common_name)
            credential_rows.append(
                HelpRow(
                    _non_lazy(f'Credential #{app_cred.id}'),
                    credential_link,
                    ValueRenderType.HTML,
                )
            )

        if not credential_rows:
            credential_rows.append(
                HelpRow(
                    _non_lazy('No Credentials'),
                    _non_lazy('No application credentials found for this device'),
                    ValueRenderType.PLAIN,
                )
            )

        summary = HelpSection(
            _non_lazy('Summary'),
            [
                HelpRow(
                    _non_lazy('Certificate Revocation URL'),
                    f'{base}/{operation}',
                    ValueRenderType.CODE,
                ),
                *credential_rows,
            ],
        )

        cred = help_context.cred_count

        cred_number_input_html = (
            '<div class="alert alert-info" role="alert">'
            '<strong>Note:</strong> Trustpoint cannot automatically determine which credential files '
            'you are using locally. Please specify the credential number that matches your local file names '
            '(e.g., certificate-<strong>1</strong>.pem, key-<strong>1</strong>.pem).'
            '</div>'
            '<label for="cred-number-input" class="form-label">Credential Number</label>'
            '<input type="number" id="cred-number-input" class="form-control mb-3 tp-credential-number" '
            f'value="{cred}" min="1" '
            'data-tp-change="revocation-command">\n'
            '<p class="text-muted">This number will be used in the file names: '
            'certificate-<span id="cred-display-1">' + str(cred) + '</span>.pem, '
            'key-<span id="cred-display-2">' + str(cred) + '</span>.pem, '
            'full-chain-<span id="cred-display-3">' + str(cred) + '</span>.pem</p>'
        )

        credential_number_section = HelpSection(
            _non_lazy('Credential Files'),
            [
                HelpRow(
                    _non_lazy('Configure File Names'),
                    mark_safe(cred_number_input_html),  # noqa: S308
                    ValueRenderType.HTML,
                ),
            ],
        )

        reason_options_html = (
            '<select id="revreason-select" class="form-select mb-3" data-tp-change="revocation-command">\n'
        )
        for reason_code in RevokedCertificateModel.ReasonCode:
            reason_options_html += f'  <option value="{reason_code.name.lower()}">{reason_code.label}</option>\n'
        reason_options_html += '</select>\n'
        reason_options_html += (
            '<p class="text-muted">Select the revocation reason and the OpenSSL command below '
            'will update automatically.</p>'
        )

        revocation_reason_section = HelpSection(
            _non_lazy('Revocation Reason'),
            [
                HelpRow(
                    _non_lazy('Select Reason'),
                    mark_safe(reason_options_html),  # noqa: S308
                    ValueRenderType.HTML,
                ),
            ],
        )

        sections = [summary, credential_number_section, revocation_reason_section]

        try:
            base_cmd = CmpSharedSecretCommandBuilder.get_app_cert_self_revoke_command(
                host=f'{base}/{operation}',
                cred_number=cred,
            )
        except (json.JSONDecodeError, PydanticValidationError, ProfileValidationError, ValueError) as e:
            err_msg = f'The command cannot be generated because the Certificate Profile is malformed: {e}'
            err_sect = HelpSection(
                _non_lazy('Revocation Request for an application Certificate'),
                [
                    HelpRow(_non_lazy('OpenSSL Command'), err_msg, ValueRenderType.PLAIN),
                ],
                css_id='error',
            )
            sections.append(err_sect)
            return sections, _non_lazy('Help - Revoke CMP Application Credential Certificate')

        for idx, reason_code in enumerate(RevokedCertificateModel.ReasonCode):
            numeric_code = self.REASON_CODE_MAPPING.get(reason_code.value, 0)
            cmd_with_reason = base_cmd.replace('-revreason 0', f'-revreason {numeric_code}')

            sect = HelpSection(
                _non_lazy('Revocation Request for an application Certificate'),
                [
                    HelpRow(_non_lazy('OpenSSL Command'), cmd_with_reason, ValueRenderType.CODE),
                ],
                css_id=f'rr-{reason_code.name.lower()}',
                hidden=(idx != 0),  # Hide all except the first one initially
            )
            sections.append(sect)

        return sections, _non_lazy('Help - Revoke CMP Application Credential Certificate')


class DeviceNoOnboardingCmpSharedSecretHelpView(BaseHelpView):
    """Help view for the case of no onboarding using CMP shared-secret for generic device abstractions."""

    page_name = DEVICES_PAGE_DEVICES_SUBCATEGORY
    strategy = NoOnboardingCmpSharedSecretStrategy()


class DeviceCmpRevokeHelpView(BaseHelpView):
    """Help view for the case of revocation of CMP Application Credential for generic device abstractions."""

    page_name = DEVICES_PAGE_DEVICES_SUBCATEGORY
    strategy = CmpRevocationStrategy()


class NoOnboardingEstUsernamePasswordStrategy(HelpPageStrategy):
    """Strategy for building the no-onboarding EST username and password help page."""

    shows_enrollment_secret = True

    @override
    def build_sections(self, help_context: HelpContext) -> tuple[list[HelpSection], str]:
        device = help_context.get_device_or_http_404()
        domain = help_context.domain
        if domain is None:
            err_msg = 'Domain is required'
            raise Http404(err_msg)
        no_onboarding_config = getattr(device, 'no_onboarding_config', None)
        if not no_onboarding_config:
            raise Http404(_('Onboarding is configured for this device.'))
        est_password = no_onboarding_config.est_password
        operation = 'simpleenroll'
        base = help_context.host_est_path

        def _get_enroll_path(cert_profile_name: str) -> str:
            return f'{base}/{cert_profile_name}/{operation}'

        summary = HelpSection(
            _non_lazy('Summary'),
            [
                HelpRow(
                    _non_lazy('Certificate Request URL'),
                    f'{base}/<certificate_profile>/{operation}',
                    ValueRenderType.CODE,
                ),
                HelpRow(
                    _non_lazy('Required Public Key Type'),
                    str(domain.public_key_info),
                    ValueRenderType.CODE,
                ),
                HelpRow(
                    key=('EST-Username'),
                    value=device.common_name,
                    value_render_type=ValueRenderType.CODE,
                ),
                HelpRow(
                    key=('EST-Password'),
                    value=est_password,
                    value_render_type=ValueRenderType.CODE,
                ),
            ],
        )

        cred = help_context.cred_count

        def _build_section(title: str, cert_profile_name: str, csr_row: HelpRow) -> HelpSection:
            """Build per-profile help section with Linux *and* Windows commands.

            The order is:
            - CSR generation with OpenSSL (common Linux/Windows)
            - EST enrollment with curl (common Linux/Windows)
            - Linux: convert base64 PKCS#7 to PEM with OpenSSL
            - Windows: decode base64 PKCS#7 with certutil
            - Windows: install certificate with certreq
            """
            # Cross-platform single-line curl command suitable for both
            # Linux shells and Windows cmd.exe.
            curl_cmd = EstUsernamePasswordCommandBuilder.get_curl_enroll_command(
                est_username=device.common_name,
                est_password=est_password,
                host=_get_enroll_path(cert_profile_name=cert_profile_name),
                cred_number=cred,
            )

            # Linux/OpenSSL conversion: base64 text -> DER PKCS#7 -> PEM
            linux_convert_cmd = EstUsernamePasswordCommandBuilder.get_conversion_p7_pem_command(cred_number=cred)

            # Windows: decode base64 PKCS#7 and convert to PEM using certutil + openssl.
            windows_convert_cmd = EstUsernamePasswordCommandBuilder.get_conversion_p7_pem_windows_command(
                cred_number=cred,
            )

            windows_install_cmd = f'certutil -addstore -f "MY" certificate-{cred}.pem'

            return HelpSection(
                title,
                [
                    csr_row,
                    HelpRow(
                        _non_lazy('Enroll certificate with curl'),
                        value=curl_cmd,
                        value_render_type=ValueRenderType.CODE,
                    ),
                    # Linux-specific post-processing
                    HelpRow(
                        _non_lazy('Convert certificate to PEM (Linux/OpenSSL)'),
                        value=linux_convert_cmd,
                        value_render_type=ValueRenderType.CODE,
                        css_class='platform-linux',
                    ),
                    # Windows-specific post-processing
                    HelpRow(
                        _non_lazy('Convert certificate to PEM (Windows, certutil & OpenSSL)'),
                        value=windows_convert_cmd,
                        value_render_type=ValueRenderType.CODE,
                        css_class='platform-windows',
                    ),
                    HelpRow(
                        _non_lazy('Install certificate into Windows store (certutil)'),
                        value=windows_install_cmd,
                        value_render_type=ValueRenderType.CODE,
                        css_class='platform-windows',
                    ),
                ],
                css_id=cert_profile_name,
            )

        def _build_command(_profile_name: str, sample_request: dict[str, Any]) -> str:
            return EstUsernamePasswordCommandBuilder.get_dynamic_cert_profile_command(
                sample_request=sample_request,
                cred_number=cred,
            )

        sections = [
            summary,
            build_tls_trust_store_section(),
            build_keygen_section(help_context, file_name=''),
            build_profile_select_section(app_cert_profiles=help_context.allowed_app_profiles),
            *_build_cert_profile_sections(
                help_context, _non_lazy('Generate CSR with OpenSSL'), _build_command, _build_section
            ),
        ]
        sections.append(
            HelpSection(
                heading=_non_lazy('Convert the certificate from PKCS#7 to PEM format (Optional, Linux/OpenSSL)'),
                rows=[
                    HelpRow(
                        key=_non_lazy('OpenSSL Command'),
                        value=EstUsernamePasswordCommandBuilder.get_conversion_p7_pem_command(cred_number=cred),
                        value_render_type=ValueRenderType.CODE,
                        css_class='platform-linux',
                    )
                ],
                css_class='platform-linux',
            )
        )
        return sections, _non_lazy('Help - Issue Application Certificates using EST with username and password')


def _build_webui_attribute_rows(profile: dict[str, Any], help_context: HelpContext) -> list[HelpRow]:
    """Describe Subject and SAN using the manual issuance form's profile rules."""
    form = CertificateIssuanceForm(profile, device=help_context.device, domain=help_context.domain)
    rows = []
    for heading, labels in (
        (_non_lazy('Subject'), ProfileBasedFormFieldBuilder.SUBJECT_LABELS),
        (_non_lazy('Subject Alternative Name (SAN)'), ProfileBasedFormFieldBuilder.SAN_LABELS),
    ):
        attributes = []
        for name, field in form.fields.items():
            if name not in labels:
                continue
            requirement = _non_lazy('Required') if field.required else _non_lazy('Optional')
            value = field.initial
            if value is None or value == '':
                value = _non_lazy('Not specified')
            elif field.disabled:
                requirement = _non_lazy('Fixed by profile')
            if isinstance(value, (list, tuple)):
                value = ', '.join(str(entry) for entry in value)
            attributes.append((strip_tags(str(field.label)), requirement, str(value)))
        if not attributes:
            rows.append(HelpRow(heading, _non_lazy('No attributes specified by this profile.'), ValueRenderType.PLAIN))
            continue
        table_rows = format_html_join('', '<tr><td>{}</td><td>{}</td><td>{}</td></tr>', attributes)
        table = format_html(
            '<div class="table-responsive"><table class="table table-sm mb-0">'
            '<thead><tr><th scope="col">{}</th><th scope="col">{}</th><th scope="col">{}</th></tr></thead>'
            '<tbody>{}</tbody></table></div>',
            _non_lazy('Attribute'),
            _non_lazy('Requirement'),
            _non_lazy('Profile Value / Default'),
            table_rows,
        )
        rows.append(HelpRow(heading, table, ValueRenderType.HTML))
    return rows


def _build_webui_profile_sections(
    help_context: HelpContext, base: str, operation: str, authentication_rows: list[HelpRow]
) -> list[HelpSection]:
    """Build exact enrollment values for each allowed application profile."""
    sections = []
    if not help_context.allowed_app_profiles:
        return [
            HelpSection(
                _non_lazy('Device WebUI Configuration'),
                build_profile_select_section(app_cert_profiles=[]).rows,
            )
        ]
    for index, profile in enumerate(help_context.allowed_app_profiles):
        name = profile.alias or profile.certificate_profile.unique_name
        try:
            attribute_rows = _build_webui_attribute_rows(profile.certificate_profile.profile, help_context)
        except (json.JSONDecodeError, PydanticValidationError, ProfileValidationError, ValueError) as error:
            attribute_rows = [
                HelpRow(
                    _non_lazy('Certificate Profile Requirements'),
                    _non_lazy('The certificate profile requirements could not be displayed: ') + str(error),
                    ValueRenderType.PLAIN,
                )
            ]
        sections.append(
            HelpSection(
                _non_lazy('Device WebUI Configuration'),
                [
                    *build_profile_select_section(
                        app_cert_profiles=help_context.allowed_app_profiles,
                        select_id=f'cert-profile-select-{index}',
                        selected_profile=name,
                    ).rows,
                    HelpRow(_non_lazy('Certificate Request URL'), f'{base}/{name}/{operation}', ValueRenderType.CODE),
                    HelpRow(
                        _non_lazy('Required Public Key Type'), str(help_context.public_key_info), ValueRenderType.CODE
                    ),
                    *authentication_rows,
                    *attribute_rows,
                ],
                css_id=name,
                hidden=index > 0,
            )
        )
    return sections


def _build_webui_ca_trust_store_section(help_context: HelpContext) -> HelpSection:
    """Download the domain CA trust anchor through the existing certificate export."""
    domain = help_context.domain
    if domain is None:
        raise Http404(_('No domain is configured for this device.'))
    heading = _non_lazy('Download CA Trust-Store')
    if not domain.issuing_ca:
        return HelpSection(
            heading,
            [
                HelpRow(
                    heading,
                    _non_lazy('No issuing CA is configured for this domain.'),
                    ValueRenderType.PLAIN,
                )
            ],
        )
    credential = domain.issuing_ca.credential
    root = credential.get_last_in_chain() if credential else None
    if root is None:
        return HelpSection(
            heading,
            [
                HelpRow(
                    heading,
                    _non_lazy('The CA trust-store is unavailable.'),
                    ValueRenderType.PLAIN,
                )
            ],
        )
    url = reverse(
        'pki:certificate-file-download-file-name',
        kwargs={
            'file_format': 'pem',
            'pk': root.pk,
            'file_name': 'ca-trust-store.pem',
        },
    )
    return HelpSection(
        heading,
        [
            HelpRow(
                heading,
                format_html('<a href="{}" class="btn btn-primary w-100">{}</a>', url, heading),
                ValueRenderType.HTML,
            )
        ],
    )


class NoOnboardingEstWebUiStrategy(HelpPageStrategy):
    """Manual device WebUI configuration for existing EST enrollment."""

    shows_enrollment_secret = True

    @override
    def build_sections(self, help_context: HelpContext) -> tuple[list[HelpSection], str]:
        device = help_context.get_device_or_http_404()
        config = device.no_onboarding_config
        if not config or not config.has_pki_protocol(NoOnboardingPkiProtocol.EST_USERNAME_PASSWORD):
            raise Http404(_('EST username and password is not enabled for this no-onboarding device.'))
        sections = [
            *_build_webui_profile_sections(
                help_context,
                help_context.host_est_path,
                'simpleenroll',
                [
                    HelpRow(_non_lazy('EST Username'), device.common_name, ValueRenderType.CODE),
                    HelpRow(_non_lazy('EST Password'), config.est_password, ValueRenderType.CODE),
                ],
            ),
            _build_webui_ca_trust_store_section(help_context),
            build_tls_trust_store_section(),
        ]
        return sections, _non_lazy('Help - Issue Application Certificates using EST with WebUI')


class NoOnboardingCmpWebUiStrategy(HelpPageStrategy):
    """Manual device WebUI configuration for existing CMP enrollment."""

    shows_enrollment_secret = True

    @override
    def build_sections(self, help_context: HelpContext) -> tuple[list[HelpSection], str]:
        device = help_context.get_device_or_http_404()
        config = device.no_onboarding_config
        if not config or not config.has_pki_protocol(NoOnboardingPkiProtocol.CMP_SHARED_SECRET):
            raise Http404(_('CMP shared secret is not enabled for this no-onboarding device.'))
        sections = [
            *_build_webui_profile_sections(
                help_context,
                help_context.host_cmp_path,
                'certification',
                [
                    HelpRow(_non_lazy('Key Identifier (KID)'), str(device.pk), ValueRenderType.CODE),
                    HelpRow(_non_lazy('CMP Shared Secret'), config.cmp_shared_secret, ValueRenderType.CODE),
                ],
            ),
            _build_webui_ca_trust_store_section(help_context),
        ]
        return sections, _non_lazy('Help - Issue Application Certificates using CMP with WebUI')


class DeviceNoOnboardingEstWebUiHelpView(BaseHelpView):
    """EST WebUI guidance for no-onboarding devices."""

    page_name = DEVICES_PAGE_DEVICES_SUBCATEGORY
    strategy = NoOnboardingEstWebUiStrategy()
    manual_webui = True


class DeviceNoOnboardingCmpWebUiHelpView(BaseHelpView):
    """CMP WebUI guidance for no-onboarding devices."""

    page_name = DEVICES_PAGE_DEVICES_SUBCATEGORY
    strategy = NoOnboardingCmpWebUiStrategy()
    manual_webui = True


class NoOnboardingScepStrategy(HelpPageStrategy):
    """Strategy for building the no-onboarding SCEP (RFC 8894) help page."""

    shows_enrollment_secret = True

    @override
    def build_sections(self, help_context: HelpContext) -> tuple[list[HelpSection], str]:
        device = help_context.get_device_or_http_404()
        domain = help_context.domain
        if domain is None:
            err_msg = 'Domain is required'
            raise Http404(err_msg)
        config = device.no_onboarding_config
        if not config or not config.has_pki_protocol(NoOnboardingPkiProtocol.SCEP):
            raise Http404(_('SCEP is not enabled for this no-onboarding device.'))

        # SCEP is secured at the message level and served over plain HTTP (RFC 8894 section 7.10).
        http_port = str(getattr(settings, 'TP_HTTP_PORT', '80'))
        host_ip = help_context.host_base.split('://', 1)[-1].rsplit(':', 1)[0]
        http_base = f'http://{host_ip}' if http_port == '80' else f'http://{host_ip}:{http_port}'
        scep_base = f'{http_base}/.well-known/scep/{domain.unique_name}'
        scep_url = f'{scep_base}/<certificate_profile>/'
        key_type = str(domain.public_key_info)
        state = config.scep_challenge_state()
        state_labels = {
            'active': _non_lazy('Active - authorizes one initial enrollment'),
            'consumed': _non_lazy('Consumed - only used for response encryption (ECC clients)'),
            'expired': _non_lazy('Expired - replace it to enroll'),
            'none': _non_lazy('Not set - generate a challenge'),
        }
        reset_label = (
            _non_lazy('Generate challengePassword') if state == 'none' else _non_lazy('Replace challengePassword')
        )
        reset_html = (
            '<form method="post" action="" id="replace-scep-challenge-form">CSRF_TOKEN_PLACEHOLDER'
            '<button type="submit" class="btn btn-outline-secondary w-100">'
            f'{reset_label}</button>'
            '</form>'
        )

        if state == 'consumed':
            reset_html = ''

        summary = HelpSection(
            _non_lazy('Summary'),
            [
                HelpRow(_non_lazy('SCEP URL'), scep_url, ValueRenderType.CODE),
                HelpRow(_non_lazy('Required Public Key Type'), key_type, ValueRenderType.CODE),
                HelpRow(_non_lazy('challengePassword'), config.scep_challenge, ValueRenderType.CODE),
                HelpRow(_non_lazy('challengePassword State'), state_labels[state], ValueRenderType.PLAIN),
                HelpRow(
                    _non_lazy('challengePassword Expires'),
                    str(config.scep_challenge_expires_at or '—'),
                    ValueRenderType.PLAIN,
                ),
                HelpRow(_non_lazy('Replace'), mark_safe(reset_html), ValueRenderType.HTML),  # noqa: S308
                HelpRow(
                    _non_lazy('Notes'),
                    _non_lazy(
                        'The challengePassword is per device and authorizes exactly one initial enrollment; the '
                        'certificate profile is the one in the URL. ECC clients must retain it: it encrypts the '
                        'responses (CMS PasswordRecipientInfo) but never authorizes another enrollment. Renewal '
                        '(RenewalReq) is signed with the issued certificate and keeps its profile. Supported: '
                        'RSA >= 2048, ECDSA P-256 / P-384, SHA-256, AES-128-CBC.'
                    ),
                    ValueRenderType.PLAIN,
                ),
            ],
        )

        profile_sections = []
        for index, profile in enumerate(help_context.allowed_app_profiles):
            name = profile.alias or profile.certificate_profile.unique_name
            profile_url = f'{scep_base}/{name}/'
            profile_sections.append(
                self._build_profile_section(
                    device=device,
                    profile_url=profile_url,
                    name=name,
                    index=index,
                    challenge_state=state,
                )
            )
        sections_tail = [
            build_profile_select_section(app_cert_profiles=help_context.allowed_app_profiles),
            *profile_sections,
        ]
        scep_url_for_discovery = scep_base + '/'
        discovery = HelpSection(
            _non_lazy('Discovery'),
            [
                HelpRow(
                    _non_lazy('GetCACaps'),
                    f'curl -s "{scep_url_for_discovery}?operation=GetCACaps"',
                    ValueRenderType.CODE,
                ),
                HelpRow(
                    _non_lazy('GetCACert (SCEP server and CA certificates)'),
                    f'curl -s "{scep_url_for_discovery}?operation=GetCACert" -o ca-certs.p7b',
                    ValueRenderType.CODE,
                ),
                HelpRow(
                    _non_lazy('Extract the certificates'),
                    'openssl pkcs7 -inform DER -in ca-certs.p7b -print_certs -out ca-certs.pem',
                    ValueRenderType.CODE,
                ),
            ],
        )

        return [summary, discovery, *sections_tail], _non_lazy(
            'Help - Issue Application Certificates using SCEP with a challengePassword'
        )

    @staticmethod
    def _build_profile_section(
        device: DeviceModel,
        profile_url: str,
        name: str,
        index: int,
        *,
        challenge_state: str,
    ) -> HelpSection:
        """Enrollment and renewal commands for one certificate profile."""
        if challenge_state == 'active':
            config_row = HelpRow(
                _non_lazy('OpenSSL Configuration'),
                format_html(
                    '<a href="{}" class="btn btn-primary">{}</a>',
                    reverse('devices:scep_config_download', kwargs={'pk': device.pk}),
                    _non_lazy('Download scep.cnf'),
                ),
                ValueRenderType.HTML,
            )
        else:
            guidance = {
                'none': _non_lazy('Generate a challengePassword above before downloading scep.cnf.'),
                'expired': _non_lazy('Replace the expired challengePassword above before downloading scep.cnf.'),
                'consumed': _non_lazy(
                    'Initial enrollment is complete. Use the renewal commands with the issued certificate.'
                ),
            }
            config_row = HelpRow(
                _non_lazy('OpenSSL Configuration'),
                guidance[challenge_state],
                ValueRenderType.PLAIN,
            )
        return HelpSection(
            _non_lazy(f'Certificate Request for the {name} profile'),
            [
                config_row,
                HelpRow(
                    _non_lazy('Generate key and CSR'),
                    ('openssl req -new -newkey rsa:2048 -noenc -keyout key.pem -out req.pem -config scep.cnf -sha256'),
                    ValueRenderType.CODE,
                ),
                HelpRow(
                    _non_lazy('Enroll (sscep)'),
                    (
                        f'sscep enroll -u {profile_url} '
                        '-c ca-certs.pem -e ca-certs.pem '
                        '-k key.pem -r req.pem -l cert.pem '
                        '-S sha256 -E aes'
                    ),
                    ValueRenderType.CODE,
                ),
                HelpRow(
                    _non_lazy('Generate renewal key and CSR'),
                    (
                        'openssl req -new -newkey rsa:2048 -noenc '
                        '-keyout newkey.pem -out newreq.pem '
                        f'-subj "/CN={escape_shell_double_quotes(device.common_name)}" -sha256'
                    ),
                    ValueRenderType.CODE,
                ),
                HelpRow(
                    _non_lazy('Renew (sscep)'),
                    (
                        f'sscep enroll -u {profile_url} '
                        '-c ca-certs.pem -e ca-certs.pem '
                        '-k newkey.pem -r newreq.pem '
                        '-K key.pem -O cert.pem '
                        '-l cert-renewed.pem -S sha256 -E aes'
                    ),
                    ValueRenderType.CODE,
                ),
            ],
            css_id=name,
            hidden=index > 0,
        )


class DeviceNoOnboardingScepHelpView(BaseHelpView):
    """Help view for no-onboarding SCEP for generic device abstractions."""

    page_name = DEVICES_PAGE_DEVICES_SUBCATEGORY
    strategy = NoOnboardingScepStrategy()


class DownloadScepConfigView(
    UserPermissionRequiredMixin,
    DetailView[DeviceModel],
):
    """Download an OpenSSL configuration for SCEP enrollment."""

    model = DeviceModel
    http_method_names = ('get',)
    permission_required = AppPermissions.MANAGE_DEVICES

    def has_permission(self) -> bool:
        """Require both device management and credential-download permission."""
        return super().has_permission() and self.request.user.has_perm(AppPermissions.DOWNLOAD_CREDENTIALS)

    @staticmethod
    def _validate_config_value(value: str) -> str:
        """Reject values that could inject OpenSSL configuration directives."""
        if not value or any(char in value for char in '\r\n\x00'):
            raise Http404(_('Invalid SCEP configuration value.'))
        return value

    def get(
        self,
        request: HttpRequest,
        *args: Any,
        **kwargs: Any,
    ) -> HttpResponse:
        """Generate and download scep.cnf for the selected device."""
        del request, args, kwargs
        device = self.get_object()

        config = device.no_onboarding_config

        if config is None or not config.has_pki_protocol(NoOnboardingPkiProtocol.SCEP):
            raise Http404(_('SCEP is not enabled for this device.'))

        if not config.can_authorize_scep_enrollment():
            raise Http404(_('No active SCEP challengePassword available.'))

        common_name = self._validate_config_value(device.common_name)
        challenge = self._validate_config_value(config.scep_challenge)

        content = (
            '[req]\n'
            'distinguished_name = dn\n'
            'attributes = attrs\n'
            'prompt = no\n'
            '\n'
            '[dn]\n'
            f'CN = {common_name}\n'
            '\n'
            '[attrs]\n'
            f'challengePassword = {challenge}\n'
        )

        response = HttpResponse(
            content,
            content_type='application/octet-stream',
        )
        response['Content-Disposition'] = 'attachment; filename="scep.cnf"'
        response['Cache-Control'] = 'no-store, no-cache, private, max-age=0'
        response['Pragma'] = 'no-cache'
        response['X-Content-Type-Options'] = 'nosniff'

        return response


class DeviceNoOnboardingEstUsernamePasswordHelpView(BaseHelpView):
    """Help view for the case of no onboarding using EST username and password generic device abstractions."""

    page_name = DEVICES_PAGE_DEVICES_SUBCATEGORY
    strategy = NoOnboardingEstUsernamePasswordStrategy()


# --------------------- Onboarding - Domain Credential - Shared Secrets - Help Page Implementations --------------------


class OnboardingDomainCredentialCmpSharedSecretStrategy(HelpPageStrategy):
    """Strategy for building the onboarding CMP shared-secret help page."""

    shows_enrollment_secret = True

    @override
    def build_sections(self, help_context: HelpContext) -> tuple[list[HelpSection], str]:
        device = help_context.get_device_or_http_404()
        domain = help_context.domain
        if domain is None:
            err_msg = 'Domain is required'
            raise Http404(err_msg)
        onboarding_config = getattr(device, 'onboarding_config', None)
        if not onboarding_config:
            raise Http404(_('Onboarding is not configured for this device.'))
        cmp_shared_secret = onboarding_config.cmp_shared_secret
        operation = 'initialization'
        base = help_context.host_cmp_path

        summary = HelpSection(
            _non_lazy('Summary'),
            [
                HelpRow(
                    _non_lazy('Certificate Request URL'),
                    f'{base}/{operation}',
                    ValueRenderType.CODE,
                ),
                HelpRow(_non_lazy('Key Identifier (KID)'), str(device.pk), ValueRenderType.CODE),
                HelpRow(
                    _non_lazy('Required Public Key Type'),
                    str(domain.public_key_info),
                    ValueRenderType.CODE,
                ),
                HelpRow(_non_lazy('Shared-Secret'), cmp_shared_secret, ValueRenderType.CODE),
            ],
        )

        cmp_ir_cmd = CmpSharedSecretCommandBuilder.get_domain_credential_profile_command(
            host=f'{base}/{operation}', pk=device.pk, shared_secret=cmp_shared_secret
        )

        openssl_cmp_ir_cmd_row = HelpRow(
            key=_non_lazy('OpenSSL Command'),
            value=cmp_ir_cmd,
            value_render_type=ValueRenderType.CODE,
        )

        sections = [
            summary,
            build_keygen_section(help_context, file_name='domain-credential-key.pem'),
            HelpSection(
                heading=_non_lazy('Certificate Request for TLS Client Certificates'),
                rows=[openssl_cmp_ir_cmd_row],
                hidden=False,
                css_id='domain_credential',
            ),
        ]
        return sections, _non_lazy('Help - Issue a Domain Credential using CMP with a shared-secret (HMAC)')


class DeviceOnboardingDomainCredentialCmpSharedSecretHelpView(BaseHelpView):
    """Help view for the case of onboarding using CMP with a domain credential for generic device abstractions."""

    page_name = DEVICES_PAGE_DEVICES_SUBCATEGORY
    strategy = OnboardingDomainCredentialCmpSharedSecretStrategy()


class OnboardingDomainCredentialEstUsernamePasswordStrategy(HelpPageStrategy):
    """Strategy for building the onboarding est username and password help page."""

    shows_enrollment_secret = True

    @override
    def build_sections(self, help_context: HelpContext) -> tuple[list[HelpSection], str]:
        device = help_context.get_device_or_http_404()
        domain = help_context.domain
        if domain is None:
            err_msg = 'Domain is required'
            raise Http404(err_msg)
        onboarding_config = getattr(device, 'onboarding_config', None)
        if not onboarding_config:
            raise Http404(_('Onboarding is not configured for this device.'))
        est_password = onboarding_config.est_password
        operation = 'simpleenroll'
        base = help_context.host_est_path

        summary = HelpSection(
            _non_lazy('Summary'),
            [
                HelpRow(
                    _non_lazy('Certificate Request URL'),
                    f'{base}/{operation}',
                    ValueRenderType.CODE,
                ),
                HelpRow(
                    _non_lazy('Required Public Key Type'),
                    str(domain.public_key_info),
                    ValueRenderType.CODE,
                ),
                HelpRow(
                    key=('EST-Username'),
                    value=device.common_name,
                    value_render_type=ValueRenderType.CODE,
                ),
                HelpRow(
                    key=('EST-Password'),
                    value=est_password,
                    value_render_type=ValueRenderType.CODE,
                ),
            ],
        )

        openssl_req_cmd = EstUsernamePasswordCommandBuilder.get_domain_credential_profile_command()

        openssl_req_cmd_row = HelpRow(
            key=_non_lazy('OpenSSL Command'),
            value=openssl_req_cmd,
            value_render_type=ValueRenderType.CODE,
        )

        enroll_cmd = EstUsernamePasswordCommandBuilder.get_curl_enroll_domain_credential_command(
            est_username=device.common_name,
            est_password=est_password,
            host=f'{base}/{domain.get_domain_credential_profile_name()}/simpleenroll/',
        )

        enroll_cmd_row = HelpRow(
            key=_non_lazy('Enroll domain credential with curl'),
            value=enroll_cmd,
            value_render_type=ValueRenderType.CODE,
        )

        openssl_req_cmd_section = HelpSection(
            heading=_non_lazy('Generate PKCS#10 CSR for the domain credential'),
            rows=[openssl_req_cmd_row, enroll_cmd_row],
            hidden=False,
            css_id='domain_credential',
        )

        der_to_pem_convertion_section = HelpSection(
            heading=_non_lazy('Convert the certificate from PKCS#7 to PEM format (Optional)'),
            rows=[
                HelpRow(
                    key=_non_lazy('OpenSSL Command'),
                    value=EstUsernamePasswordCommandBuilder.get_domain_credential_conversion_p7_pem_command(),
                    value_render_type=ValueRenderType.CODE,
                )
            ],
        )

        sections = [
            summary,
            build_tls_trust_store_section(),
            build_keygen_section(help_context, file_name='domain-credential-key.pem'),
            openssl_req_cmd_section,
            der_to_pem_convertion_section,
        ]
        return sections, _non_lazy('Help - Issue a Domain Credential using EST with username and password')


class DeviceOnboardingDomainCredentialEstUsernamePasswordHelpView(BaseHelpView):
    """Help view for the case of onboarding using EST username & password for generic device abstractions."""

    page_name = DEVICES_PAGE_DEVICES_SUBCATEGORY
    strategy = OnboardingDomainCredentialEstUsernamePasswordStrategy()


# ------------------------- Onboarding - Application Certificates - Help Page Implementations -------------------------


class ApplicationCertificateWithCmpDomainCredentialStrategy(HelpPageStrategy):
    """Strategy for building the onboarding cmp app certificate help page."""

    @override
    def build_sections(self, help_context: HelpContext) -> tuple[list[HelpSection], str]:
        device = help_context.get_device_or_http_404()
        domain = help_context.domain
        if domain is None:
            err_msg = 'Domain is required'
            raise Http404(err_msg)
        onboarding_config = getattr(device, 'onboarding_config', None)
        if not onboarding_config:
            raise Http404(_('Onboarding is not configured for this device.'))
        operation = 'certification'
        base = help_context.host_cmp_path

        summary = HelpSection(
            _non_lazy('Summary'),
            [
                HelpRow(
                    _non_lazy('Certificate Request URL'),
                    f'{base}/<certificate-profile>/{operation}',
                    ValueRenderType.CODE,
                ),
                HelpRow(
                    _non_lazy('Required Public Key Type'),
                    str(domain.public_key_info),
                    ValueRenderType.CODE,
                ),
            ],
        )

        cred = help_context.cred_count

        def _build_section(title: str, profile_name: str, command_row: HelpRow) -> HelpSection:
            return HelpSection(title, [command_row], css_id=profile_name)

        def _build_command(profile_name: str, sample_request: dict[str, Any]) -> str:
            return CmpClientCertificateCommandBuilder.get_dynamic_cert_profile_command(
                sample_request=sample_request,
                host=f'{base}/{profile_name}/{operation}',
                cred_number=cred,
            )

        sections = [
            summary,
            build_cmp_signer_trust_store_section(domain=domain),
            build_keygen_section(help_context, file_name=''),
            build_profile_select_section(app_cert_profiles=help_context.allowed_app_profiles),
            *_build_cert_profile_sections(help_context, _non_lazy('OpenSSL Command'), _build_command, _build_section),
        ]
        return sections, _non_lazy('Help - Issue Application Certificates using CMP with a Domain Credential')


class DeviceApplicationCertificateWithCmpDomainCredentialHelpView(BaseHelpView):
    """Help view for the case of onboarding using CMP with client cert for generic device abstractions."""

    page_name = DEVICES_PAGE_DEVICES_SUBCATEGORY
    strategy = ApplicationCertificateWithCmpDomainCredentialStrategy()


class ApplicationCertificateWithEstDomainCredentialStrategy(HelpPageStrategy):
    """Strategy for building the onboarding EST username and password help page."""

    @override
    def build_sections(self, help_context: HelpContext) -> tuple[list[HelpSection], str]:
        device = help_context.get_device_or_http_404()
        domain = help_context.domain
        if domain is None:
            err_msg = 'Domain is required'
            raise Http404(err_msg)
        onboarding_config = getattr(device, 'onboarding_config', None)
        if not onboarding_config:
            raise Http404(_('Onboarding is not configured for this device.'))
        operation = 'simpleenroll'
        base = help_context.host_est_path

        def _get_enroll_path(cert_profile_name: str) -> str:
            return f'{base}/{cert_profile_name}/{operation}'

        summary = HelpSection(
            _non_lazy('Summary'),
            [
                HelpRow(
                    _non_lazy('Certificate Request URL'),
                    f'{base}/<certificate_profile>/{operation}',
                    ValueRenderType.CODE,
                ),
                HelpRow(
                    _non_lazy('Required Public Key Type'),
                    str(domain.public_key_info),
                    ValueRenderType.CODE,
                ),
            ],
        )

        cred = help_context.cred_count

        def _build_section(title: str, cert_profile_name: str, command_row: HelpRow) -> HelpSection:
            return HelpSection(
                title,
                [
                    command_row,
                    HelpRow(
                        _non_lazy('Enroll certificate with curl'),
                        value=EstClientCertificateCommandBuilder.get_curl_enroll_application_credential(
                            host=_get_enroll_path(cert_profile_name=cert_profile_name),
                            cred_number=cred,
                        ),
                        value_render_type=ValueRenderType.CODE,
                    ),
                ],
                css_id=cert_profile_name,
            )

        def _build_command(_profile_name: str, sample_request: dict[str, Any]) -> str:
            return EstUsernamePasswordCommandBuilder.get_dynamic_cert_profile_command(
                sample_request=sample_request,
                cred_number=cred,
            )

        sections = [
            summary,
            build_tls_trust_store_section(),
            build_keygen_section(help_context, file_name=''),
            build_profile_select_section(app_cert_profiles=help_context.allowed_app_profiles),
            *_build_cert_profile_sections(help_context, _non_lazy('OpenSSL Command'), _build_command, _build_section),
        ]
        sections.append(
            HelpSection(
                heading=_non_lazy('Convert the certificate from PKCS#7 to PEM format (Optional)'),
                rows=[
                    HelpRow(
                        key=_non_lazy('OpenSSL Command'),
                        value=EstUsernamePasswordCommandBuilder.get_conversion_p7_pem_command(cred_number=cred),
                        value_render_type=ValueRenderType.CODE,
                    )
                ],
            )
        )
        return sections, _non_lazy('Help - Issue Application Certificates using EST with a Domain Credential')


class DeviceApplicationCertificateWithEstDomainCredentialHelpView(BaseHelpView):
    """Help view for the case of onboarding using EST with client cert for generic device abstractions."""

    page_name = DEVICES_PAGE_DEVICES_SUBCATEGORY
    strategy = ApplicationCertificateWithEstDomainCredentialStrategy()


# ----------------------------- No Onboarding - REST Username/Password Help Page Implementations ---------------------


class NoOnboardingRestUsernamePasswordStrategy(HelpPageStrategy):
    """Strategy for building the no-onboarding REST username/password help page."""

    shows_enrollment_secret = True

    @override
    def build_sections(self, help_context: HelpContext) -> tuple[list[HelpSection], str]:
        device = help_context.get_device_or_http_404()
        domain = help_context.domain
        if domain is None:
            err_msg = 'Domain is required'
            raise Http404(err_msg)
        no_onboarding_config = getattr(device, 'no_onboarding_config', None)
        if not no_onboarding_config:
            raise Http404(_('Onboarding is configured for this device.'))
        est_password = no_onboarding_config.est_password
        host_base = help_context.host_base
        domain_name = help_context.domain_unique_name

        def _get_enroll_path(cert_profile_name: str) -> str:
            return f'{host_base}/rest/{domain_name}/{cert_profile_name}/enroll/'

        summary = HelpSection(
            _non_lazy('Summary'),
            [
                HelpRow(
                    _non_lazy('Certificate Enrollment URL'),
                    f'{host_base}/rest/{domain_name}/<certificate_profile>/enroll/',
                    ValueRenderType.CODE,
                ),
                HelpRow(
                    _non_lazy('Required Public Key Type'),
                    str(domain.public_key_info),
                    ValueRenderType.CODE,
                ),
                HelpRow(
                    key=_non_lazy('REST-Username'),
                    value=device.common_name,
                    value_render_type=ValueRenderType.CODE,
                ),
                HelpRow(
                    key=_non_lazy('REST-Password'),
                    value=est_password,
                    value_render_type=ValueRenderType.CODE,
                ),
            ],
        )

        cred = help_context.cred_count

        def _build_section(title: str, cert_profile_name: str, csr_row: HelpRow) -> HelpSection:
            return HelpSection(
                title,
                [
                    csr_row,
                    HelpRow(
                        _non_lazy('Enroll certificate with curl'),
                        value=RestUsernamePasswordCommandBuilder.get_curl_enroll_command(
                            rest_username=device.common_name,
                            rest_password=est_password,
                            host=_get_enroll_path(cert_profile_name=cert_profile_name),
                            cred_number=cred,
                        ),
                        value_render_type=ValueRenderType.CODE,
                    ),
                    HelpRow(
                        _non_lazy('Extract certificate from JSON response'),
                        value=RestUsernamePasswordCommandBuilder.get_extract_cert_command(cred_number=cred),
                        value_render_type=ValueRenderType.CODE,
                    ),
                ],
                css_id=cert_profile_name,
            )

        def _build_command(_profile_name: str, sample_request: dict[str, Any]) -> str:
            return RestUsernamePasswordCommandBuilder.get_dynamic_cert_profile_command(
                cred_number=cred,
                sample_request=sample_request,
            )

        sections = [
            summary,
            build_tls_trust_store_section(),
            build_keygen_section(help_context, file_name=''),
            build_profile_select_section(app_cert_profiles=help_context.allowed_app_profiles),
            *_build_cert_profile_sections(help_context, _non_lazy('Generate CSR'), _build_command, _build_section),
        ]

        return sections, _non_lazy('Help - Issue Application Certificates using REST with username and password')


class DeviceNoOnboardingRestUsernamePasswordHelpView(BaseHelpView):
    """Help view for no-onboarding REST username/password for generic device abstractions."""

    page_name = DEVICES_PAGE_DEVICES_SUBCATEGORY
    strategy = NoOnboardingRestUsernamePasswordStrategy()


# -------------------- Onboarding - Domain Credential - REST Username/Password - Help Page Implementations ----------


class OnboardingDomainCredentialRestUsernamePasswordStrategy(HelpPageStrategy):
    """Strategy for building the onboarding REST username/password domain-credential help page."""

    shows_enrollment_secret = True

    @override
    def build_sections(self, help_context: HelpContext) -> tuple[list[HelpSection], str]:
        device = help_context.get_device_or_http_404()
        domain = help_context.domain
        if domain is None:
            err_msg = 'Domain is required'
            raise Http404(err_msg)
        onboarding_config = getattr(device, 'onboarding_config', None)
        if not onboarding_config:
            raise Http404(_('Onboarding is not configured for this device.'))
        est_password = onboarding_config.est_password
        host_base = help_context.host_base
        domain_name = help_context.domain_unique_name
        domain_cred_profile = domain.get_domain_credential_profile_name()
        enroll_url = f'{host_base}/rest/{domain_name}/{domain_cred_profile}/enroll/'

        summary = HelpSection(
            _non_lazy('Summary'),
            [
                HelpRow(
                    _non_lazy('Domain Credential Enrollment URL'),
                    enroll_url,
                    ValueRenderType.CODE,
                ),
                HelpRow(
                    _non_lazy('Required Public Key Type'),
                    str(domain.public_key_info),
                    ValueRenderType.CODE,
                ),
                HelpRow(
                    key=_non_lazy('REST-Username'),
                    value=device.common_name,
                    value_render_type=ValueRenderType.CODE,
                ),
                HelpRow(
                    key=_non_lazy('REST-Password'),
                    value=est_password,
                    value_render_type=ValueRenderType.CODE,
                ),
            ],
        )

        csr_cmd = RestUsernamePasswordCommandBuilder.get_domain_credential_csr_command()
        curl_cmd = RestUsernamePasswordCommandBuilder.get_curl_enroll_domain_credential_command(
            rest_username=device.common_name,
            rest_password=est_password,
            host=enroll_url,
        )
        extract_cmd = RestUsernamePasswordCommandBuilder.get_extract_domain_credential_command()

        sections = [
            summary,
            build_tls_trust_store_section(),
            build_keygen_section(help_context, file_name='domain-credential-key.pem'),
            HelpSection(
                heading=_non_lazy('Domain Credential Certificate Request'),
                rows=[
                    HelpRow(_non_lazy('Generate CSR'), csr_cmd, ValueRenderType.CODE),
                    HelpRow(_non_lazy('Enroll with curl'), curl_cmd, ValueRenderType.CODE),
                    HelpRow(_non_lazy('Extract certificate from JSON response'), extract_cmd, ValueRenderType.CODE),
                ],
                css_id='domain_credential',
            ),
        ]
        return sections, _non_lazy('Help - Issue a Domain Credential using REST with username and password')


class DeviceOnboardingDomainCredentialRestUsernamePasswordHelpView(BaseHelpView):
    """Help view for onboarding using REST username/password domain credential for generic device abstractions."""

    page_name = DEVICES_PAGE_DEVICES_SUBCATEGORY
    strategy = OnboardingDomainCredentialRestUsernamePasswordStrategy()


# --------------------- Application Certificates - REST mTLS Domain Credential - Help Page Implementations -----------


class ApplicationCertificateWithRestDomainCredentialStrategy(HelpPageStrategy):
    """Strategy for building the onboarding REST app-cert help page."""

    @override
    def build_sections(self, help_context: HelpContext) -> tuple[list[HelpSection], str]:
        device = help_context.get_device_or_http_404()
        domain = help_context.domain
        if domain is None:
            err_msg = 'Domain is required'
            raise Http404(err_msg)
        onboarding_config = getattr(device, 'onboarding_config', None)
        if not onboarding_config:
            raise Http404(_('Onboarding is not configured for this device.'))
        host_base = help_context.host_base
        domain_name = help_context.domain_unique_name

        def _get_enroll_path(cert_profile_name: str) -> str:
            return f'{host_base}/rest/{domain_name}/{cert_profile_name}/enroll/'

        def _get_reenroll_path(cert_profile_name: str) -> str:
            return f'{host_base}/rest/{domain_name}/{cert_profile_name}/reenroll/'

        summary = HelpSection(
            _non_lazy('Summary'),
            [
                HelpRow(
                    _non_lazy('Initial Enrollment URL'),
                    f'{host_base}/rest/{domain_name}/<certificate_profile>/enroll/',
                    ValueRenderType.CODE,
                ),
                HelpRow(
                    _non_lazy('Renewal URL'),
                    f'{host_base}/rest/{domain_name}/<certificate_profile>/reenroll/',
                    ValueRenderType.CODE,
                ),
                HelpRow(
                    _non_lazy('Required Public Key Type'),
                    str(domain.public_key_info),
                    ValueRenderType.CODE,
                ),
                HelpRow(
                    _non_lazy('Authentication for Enrollment'),
                    _non_lazy('mTLS with domain credential'),
                    ValueRenderType.PLAIN,
                ),
                HelpRow(
                    _non_lazy('Authentication for Renewal'),
                    _non_lazy('mTLS with domain credential OR previously issued application certificate'),
                    ValueRenderType.PLAIN,
                ),
            ],
        )

        cred = help_context.cred_count

        def _build_section(title: str, cert_profile_name: str, csr_row: HelpRow) -> HelpSection:
            return HelpSection(
                title,
                [
                    csr_row,
                    HelpRow(
                        _non_lazy('Enroll certificate with curl (mTLS domain credential)'),
                        value=RestClientCertificateCommandBuilder.get_curl_enroll_command(
                            host=_get_enroll_path(cert_profile_name=cert_profile_name),
                            cred_number=cred,
                        ),
                        value_render_type=ValueRenderType.CODE,
                    ),
                    HelpRow(
                        _non_lazy('Re-enroll / renew certificate with curl (mTLS domain credential)'),
                        value=RestClientCertificateCommandBuilder.get_curl_reenroll_command(
                            host=_get_reenroll_path(cert_profile_name=cert_profile_name),
                            cred_number=cred,
                        ),
                        value_render_type=ValueRenderType.CODE,
                    ),
                    HelpRow(
                        _non_lazy('Re-enroll / renew with previous application certificate'),
                        value=_non_lazy(
                            'Replace domain-credential-certificate.pem with the previously issued certificate, '
                            'and domain-credential-key.pem with its corresponding private key.'
                        ),
                        value_render_type=ValueRenderType.PLAIN,
                    ),
                    HelpRow(
                        _non_lazy('Extract certificate from JSON response'),
                        value=RestClientCertificateCommandBuilder.get_extract_cert_command(cred_number=cred),
                        value_render_type=ValueRenderType.CODE,
                    ),
                    HelpRow(
                        _non_lazy('Extract certificate chain from JSON response'),
                        value=RestClientCertificateCommandBuilder.get_extract_cert_chain_command(cred_number=cred),
                        value_render_type=ValueRenderType.CODE,
                    ),
                ],
                css_id=cert_profile_name,
            )

        def _build_command(_profile_name: str, sample_request: dict[str, Any]) -> str:
            return RestClientCertificateCommandBuilder.get_dynamic_cert_profile_command(
                cred_number=cred,
                sample_request=sample_request,
            )

        sections = [
            summary,
            build_tls_trust_store_section(),
            build_keygen_section(help_context, file_name=''),
            build_profile_select_section(app_cert_profiles=help_context.allowed_app_profiles),
            *_build_cert_profile_sections(help_context, _non_lazy('Generate CSR'), _build_command, _build_section),
        ]

        return sections, _non_lazy('Help - Issue Application Certificates using REST with a Domain Credential')


class DeviceApplicationCertificateWithRestDomainCredentialHelpView(BaseHelpView):
    """Help view for application certs using REST with client cert for generic device abstractions."""

    page_name = DEVICES_PAGE_DEVICES_SUBCATEGORY
    strategy = ApplicationCertificateWithRestDomainCredentialStrategy()


class OpcUaGdsPushOnboardingStrategy(HelpPageStrategy):
    """Strategy for building the OPC UA GDS Push onboarding help page."""

    @override
    def build_sections(self, help_context: HelpContext) -> tuple[list[HelpSection], str]:
        device = help_context.get_device_or_http_404()
        onboarding_config = getattr(device, 'onboarding_config', None)
        if not onboarding_config:
            raise Http404(_('Onboarding is not configured for this device.'))

        sections = [
            self._build_summary_section(help_context),
            self._build_ca_hierarchy_section(device),
            self._build_trustlist_mode_section(device, user=self._user(help_context)),
            self._build_download_section(device),
            self._build_actions_section(device, user=self._user(help_context)),
            self._build_inventory_section(device, user=self._user(help_context)),
            self._build_renewal_settings_section(device, user=self._user(help_context), domain_credential=True),
        ]

        return sections, _non_lazy('Help - OPC UA GDS Push Certificate Management')

    @staticmethod
    def _user(help_context: HelpContext) -> Any:
        """Return the requesting user when the context was built by a real view."""
        request = getattr(help_context, 'request', None)
        return getattr(request, 'user', None)

    def _build_summary_section(self, help_context: HelpContext) -> HelpSection:
        """Build the summary section with basic device information."""
        domain = help_context.domain
        device = help_context.get_device_or_http_404()
        if domain is None:
            err_msg = 'Domain is required'
            raise Http404(err_msg)
        return HelpSection(
            _non_lazy('Summary'),
            [
                HelpRow(
                    _non_lazy('Protocol'),
                    'OPC UA GDS Push',
                    ValueRenderType.PLAIN,
                ),
                HelpRow(
                    _non_lazy('Device Type'),
                    'OPC UA GDS Push Device',
                    ValueRenderType.PLAIN,
                ),
                HelpRow(
                    _non_lazy('Domain'),
                    help_context.domain_unique_name,
                    ValueRenderType.CODE,
                ),
                HelpRow(
                    _non_lazy('Required Public Key Type'),
                    str(domain.public_key_info),
                    ValueRenderType.CODE,
                ),
                self._build_last_operation_row(device),
            ],
        )

    @staticmethod
    def _build_last_operation_row(device: DeviceModel) -> HelpRow:
        """Show the most recent completed GDS Push result, if one is recorded."""
        entry = None
        if isinstance(device, DeviceModel):
            from django.contrib.contenttypes.models import ContentType  # noqa: PLC0415

            from management.models import AuditLog  # noqa: PLC0415

            entry = (
                AuditLog.objects.filter(
                    target_content_type=ContentType.objects.get_for_model(device),
                    target_object_id=str(device.pk),
                    operation_type=AuditLog.OperationType.GDS_PUSH_UPDATE,
                )
                .order_by('-timestamp')
                .first()
            )
        if entry is None:
            return HelpRow(
                _non_lazy('Last Operation'),
                _non_lazy('No completed GDS Push operation recorded yet.'),
                ValueRenderType.PLAIN,
            )
        details = entry.details if isinstance(entry.details, dict) else {}
        result = str(details.get('result', 'unknown'))
        message = str(details.get('message', ''))
        css = {
            'success': 'text-bg-success',
            'failed': 'text-bg-danger',
            'error': 'text-bg-danger',
            'skipped': 'text-bg-warning',
        }.get(result, 'text-bg-secondary')
        html = (
            f'<span class="badge {css}">{escape(result)}</span> '
            f'<span class="text-muted">{escape(entry.timestamp.strftime("%Y-%m-%d %H:%M UTC"))}</span>'
        )
        duration = details.get('duration_seconds')
        if isinstance(duration, (int, float)):
            html += f' <span class="text-muted">({float(duration):.1f}s)</span>'
        if message:
            html += f'<div class="text-break mt-1">{escape(message)}</div>'
        return HelpRow(_non_lazy('Last Operation'), html, ValueRenderType.HTML)

    def _build_actions_section(self, device: DeviceModel, user: Any = None) -> HelpSection:
        """Build the actions section with the operations the current user may perform."""
        domain = device.domain
        has_domain_credential = (
            bool(domain)
            and IssuedCredentialModel.objects.filter(
                device=device,
                domain=domain,
                issued_credential_type=IssuedCredentialModel.IssuedCredentialType.DOMAIN_CREDENTIAL,
                credential__certificate__isnull=False,
                credential__certificate__revoked_certificate__isnull=True,
            ).exists()
        )
        has_truststore = bool(getattr(device.opc_ua_gds_push_config, 'opc_trust_store_id', None))
        can_manage_devices = user is None or user.has_perm(AppPermissions.MANAGE_DEVICES)
        can_manage = user is None or (
            user.has_perm(AppPermissions.MANAGE_DEVICES) and user.has_perm(AppPermissions.MANAGE_GDS_PUSH)
        )
        can_issue = user is None or (
            user.has_perm(AppPermissions.ISSUE_CERTIFICATES) and user.has_perm(AppPermissions.MANAGE_GDS_PUSH)
        )

        rows: list[HelpRow] = []
        if can_manage_devices:
            discover_server_url = reverse('devices:devices_discover_server', kwargs={'pk': device.pk})
            discover_note = _non_lazy(
                'Connects to the OPC UA server without authentication to retrieve server information '
                'and certificates for initial configuration.'
            )
            discover_html = (
                f'<form method="post" action="{discover_server_url}" class="d-inline" '
                'id="gds-push-discover-form">'
                'CSRF_TOKEN_PLACEHOLDER'
                f'<button type="submit" class="btn btn-secondary">{_non_lazy("Discover Server")}</button>'
                '</form>'
                f'<p class="text-muted mt-2">{discover_note}</p>'
            )
            rows.append(HelpRow(_non_lazy('Discover Server'), discover_html, ValueRenderType.HTML))

        if not has_domain_credential:
            clm_url = reverse('devices:devices_certificate_lifecycle_management', kwargs={'pk': device.pk})
            if can_manage_devices:
                domain_note = _non_lazy(
                    'Issue a domain credential for this device before updating the trust list or '
                    'server certificate. It authenticates Trustpoint to the OPC UA server.'
                )
                next_step_html = (
                    f'<p class="mb-2">{domain_note}</p>'
                    f'<a class="btn btn-secondary" href="{clm_url}">{_non_lazy("Issue Domain Credential")}</a>'
                )
            else:
                next_step_html = _non_lazy(
                    'A domain credential is required before the trust list or server certificate can be '
                    'updated. Ask an administrator to issue it.'
                )
            rows.append(HelpRow(_non_lazy('Domain Credential Required'), next_step_html, ValueRenderType.HTML))
        elif not has_truststore:
            association_url = reverse('devices:devices_truststore_association', kwargs={'pk': device.pk})
            if can_manage_devices:
                truststore_note = _non_lazy(
                    'Associate the truststore that contains the OPC UA server certificate before updating the device.'
                )
                next_step_html = (
                    f'<p class="mb-2">{truststore_note}</p>'
                    f'<a class="btn btn-secondary" href="{association_url}">{_non_lazy("Associate Truststore")}</a>'
                )
            else:
                next_step_html = _non_lazy(
                    'A server authentication truststore must be associated before the device can be updated.'
                )
            rows.append(HelpRow(_non_lazy('Truststore Required'), next_step_html, ValueRenderType.HTML))
        else:
            if can_manage:
                update_trustlist_url = reverse('devices:devices_update_trustlist', kwargs={'pk': device.pk})
                trustlist_note = _non_lazy(
                    'Updates the device trust list with the domain CA chain and CRLs, plus any '
                    'additional trust material. Queue runs it in the background; Run Now waits for '
                    'the result and reports the elapsed time.'
                )
                trustlist_html = (
                    f'<form method="post" action="{update_trustlist_url}" class="d-inline" '
                    'id="gds-push-update-trustlist-form">'
                    'CSRF_TOKEN_PLACEHOLDER'
                    f'<button type="submit" class="btn btn-secondary">{_non_lazy("Queue Update")}</button>'
                    '<button type="submit" name="run_now" value="1" class="btn btn-primary ms-2">'
                    f'{_non_lazy("Run Now")}</button>'
                    '</form>'
                    f'<p class="text-muted mt-2">{trustlist_note}</p>'
                )
                rows.append(HelpRow(_non_lazy('Update Trustlist'), trustlist_html, ValueRenderType.HTML))
            if can_issue:
                update_cert_url = reverse('devices:devices_update_server_certificate_confirm', kwargs={'pk': device.pk})
                cert_note = _non_lazy(
                    'Refreshes the trust list, then replaces the active server certificate. '
                    'The server may disconnect clients.'
                )
                cert_html = (
                    f'<a class="btn btn-primary" href="{update_cert_url}">'
                    f'{_non_lazy("Update Server Certificate")}</a>'
                    f'<p class="text-muted mt-2">{cert_note}</p>'
                )
                rows.append(HelpRow(_non_lazy('Update Server Certificate'), cert_html, ValueRenderType.HTML))
            if can_issue or can_manage:
                mappings_url = reverse('devices:devices_gds_push_certificate_mappings', kwargs={'pk': device.pk})
                mappings_html = (
                    f'<a class="btn btn-secondary" href="{mappings_url}">'
                    f'{_non_lazy("Application Credential Mappings")}</a>'
                    '<p class="text-muted mt-2">'
                    f'{
                        _non_lazy(
                            "Map Application Credentials to certificate groups and types, "
                            "including HTTPS and TLS certificates."
                        )
                    }'
                    '</p>'
                )
                rows.append(HelpRow(_non_lazy('Application Credentials'), mappings_html, ValueRenderType.HTML))

        if not rows:
            rows.append(
                HelpRow(
                    _non_lazy('No Actions'),
                    _non_lazy('You do not have permission to perform GDS Push actions for this device.'),
                    ValueRenderType.PLAIN,
                )
            )
        return HelpSection(_non_lazy('Available Actions'), rows)

    def _build_ca_hierarchy_html(self, ca_chain: list[CaModel]) -> tuple[str, bool]:
        """Build HTML representation of CA hierarchy and check for missing CRLs.

        Args:
            ca_chain: List of CA models in reverse order.

        Returns:
            Tuple of (hierarchy_html, has_missing_crl).
        """
        hierarchy_html = (
            f'<div class="font-monospace"><strong>{_non_lazy("Certificate Authority Hierarchy:")}</strong><br>'
        )

        has_missing_crl = False
        for idx, ca in enumerate(ca_chain):
            try:
                if not ca.ca_certificate_model:
                    continue
                cert_serializer = ca.ca_certificate_model.get_certificate_serializer()
                cert_crypto = cert_serializer.as_crypto()

                common_name = cert_crypto.subject.get_attributes_for_oid(x509.oid.NameOID.COMMON_NAME)
                if common_name:
                    value = common_name[0].value
                    cn_value = value.decode('utf-8') if isinstance(value, bytes) else value
                else:
                    cn_value = ca.unique_name

                crl_status = 'MISSING'
                crl_link = ''
                if ca.crl_pem:
                    try:
                        crl_crypto = x509.load_pem_x509_crl(ca.crl_pem.encode())
                        next_update = getattr(crl_crypto, 'next_update_utc', None)
                        if isinstance(next_update, datetime) and next_update < timezone.now():
                            crl_status = 'EXPIRED'
                            has_missing_crl = True
                        else:
                            crl_status = 'OK'
                        active_crl = ca.get_active_crl()
                        if active_crl:
                            crl_detail_url = reverse('pki:crl-detail', kwargs={'pk': active_crl.pk})
                            crl_link = f'<a href="{crl_detail_url}" target="_blank">CRL</a> '
                    except (ValueError, TypeError):
                        crl_status = 'INVALID'
                        has_missing_crl = True
                else:
                    has_missing_crl = True

                ca_detail_url = reverse('pki:issuing_cas-detail', kwargs={'pk': ca.pk})
                ca_link = format_html('<a href="{}" target="_blank">{}</a>', ca_detail_url, cn_value)
                status_class = {
                    'OK': 'text-bg-success',
                    'EXPIRED': 'text-bg-danger',
                    'INVALID': 'text-bg-danger',
                    'MISSING': 'text-bg-danger',
                }.get(crl_status, 'text-bg-secondary')
                crl_status_html = f'<span class="badge {status_class}">{crl_status}</span>'
                indent = '&nbsp;' * (idx * 4)
                hierarchy_html += f'{indent}└─ {ca_link} [{crl_link}{crl_status_html}]<br>'

            except (ValueError, TypeError, AttributeError):
                continue

        hierarchy_html += '</div>'
        return hierarchy_html, has_missing_crl

    def _build_ca_hierarchy_section(self, device: DeviceModel) -> HelpSection:
        """Build the CA hierarchy section with certificate chain information."""
        if not (device.domain and device.domain.issuing_ca):
            return HelpSection(
                _non_lazy('CA Certificates'),
                [
                    HelpRow(
                        _non_lazy('No CA Configured'),
                        _non_lazy('No issuing CA is configured for this device.'),
                        ValueRenderType.PLAIN,
                    ),
                ],
            )

        try:
            ca_chain = device.domain.issuing_ca.get_ca_chain_from_truststore()
            ca_chain = list(reversed(ca_chain))

            hierarchy_html, has_missing_crl = self._build_ca_hierarchy_html(ca_chain)

            rows = [
                HelpRow(
                    _non_lazy('Certificate Chain'),
                    hierarchy_html,
                    ValueRenderType.HTML,
                ),
            ]

            if has_missing_crl:
                rows.append(
                    HelpRow(
                        _non_lazy('Warning'),
                        '<div class="alert alert-warning" role="alert">'
                        '<strong>CRL problem:</strong> One or more Certificate Authorities in the chain '
                        'are missing a Certificate Revocation List (CRL), or their CRL is invalid or expired. '
                        'CRLs are mandatory for OPC UA GDS Push trustlist operations. Please fix the CRLs '
                        'before proceeding with trustlist updates.'
                        '</div>',
                        ValueRenderType.HTML,
                    )
                )

            return HelpSection(
                _non_lazy('CA Hierarchy'),
                rows,
            )

        except ValueError:
            return HelpSection(
                _non_lazy('CA Certificates'),
                [
                    HelpRow(
                        _non_lazy('Error'),
                        _non_lazy('Invalid truststore configuration for the issuing CA.'),
                        ValueRenderType.PLAIN,
                    ),
                ],
            )

    def _build_download_section(self, device: DeviceModel) -> HelpSection:
        """Build the download section for trust bundle."""
        if device.domain and device.domain.issuing_ca:
            download_url = reverse('devices:trust_bundle_download', kwargs={'pk': device.domain.issuing_ca.pk})
            download_note = _non_lazy(
                'Download a ZIP file containing all CA certificates and CRLs in DER format for use with OPC UA '
                'servers. Provision the server with this bundle before running Update Trustlist or Update Server '
                'Certificate.'
            )
            download_html = (
                f'<a href="{download_url}" class="btn btn-secondary">'
                f'{_non_lazy("Download Trust Bundle")}</a>'
                f'<p class="text-muted mt-2">{download_note}</p>'
            )
            return HelpSection(
                _non_lazy('Download Trust Bundle'),
                [
                    HelpRow(
                        _non_lazy('Trust Bundle Download'),
                        download_html,
                        ValueRenderType.HTML,
                    ),
                ],
            )

        return HelpSection(
            _non_lazy('Download Trust Bundle'),
            [
                HelpRow(
                    _non_lazy('Trust Bundle Download'),
                    f'<p class="text-muted">{_non_lazy("No issuing CA configured for this device.")}</p>',
                    ValueRenderType.HTML,
                ),
            ],
        )

    def _build_trustlist_mode_section(self, device: DeviceModel, user: Any = None) -> HelpSection:
        """Render the TrustList management mode and the switch/preview controls."""
        config = device.opc_ua_gds_push_config
        mode = config.opc_gds_push_trustlist_mode
        can_manage = user is None or (
            user.has_perm(AppPermissions.MANAGE_DEVICES) and user.has_perm(AppPermissions.MANAGE_GDS_PUSH)
        )
        if can_manage:
            mode_url = reverse('devices:devices_trustlist_mode', kwargs={'pk': device.pk})
            if mode == 'authoritative':
                action_html = (
                    f'<form method="post" action="{mode_url}" class="d-inline" '
                    'id="gds-push-managed-mode-form">'
                    'CSRF_TOKEN_PLACEHOLDER'
                    '<input type="hidden" name="mode" value="managed">'
                    f'<button type="submit" class="btn btn-secondary">{_non_lazy("Switch to Managed Mode")}</button>'
                    '</form>'
                )
            else:
                action_html = (
                    f'<form method="post" action="{mode_url}" class="d-inline" '
                    'id="gds-push-authoritative-preview-form">'
                    'CSRF_TOKEN_PLACEHOLDER'
                    '<input type="hidden" name="mode" value="authoritative">'
                    f'<button type="submit" class="btn btn-outline-danger">'
                    f'{_non_lazy("Preview Authoritative Mode")}</button>'
                    '</form>'
                )
        else:
            action_html = _non_lazy('You do not have permission to change the trust-list mode.')

        if mode == 'authoritative':
            description = _non_lazy(
                'Authoritative mode replaces the targeted TrustLists with the desired state. '
                'Entries outside that state are removed on the next update.'
            )
        else:
            description = _non_lazy(
                'Managed mode preserves entries Trustpoint does not own and removes only previously '
                'deployed Trustpoint-managed entries that are no longer required.'
            )
        return HelpSection(
            _non_lazy('Trust-List Management'),
            [
                HelpRow(_non_lazy('Current Mode'), mode.title(), ValueRenderType.PLAIN),
                HelpRow(_non_lazy('Effect'), description, ValueRenderType.PLAIN),
                HelpRow(_non_lazy('Change Mode'), action_html, ValueRenderType.HTML),
            ],
        )

    @staticmethod
    def _copy_code(value: str) -> str:
        """Render a monospace value with the shared copy-to-clipboard control."""
        label = _non_lazy('Copy to clipboard')
        return (
            '<div class="copy-container position-relative"><code class="command-text text-break">'
            + escape(value)
            + '</code><button type="button" class="copy-button" data-tooltip="'
            + label
            + '" aria-label="'
            + label
            + '"><svg class="icon icon-copy" width="40" height="40" fill="currentColor" '
            'aria-hidden="true">'
            f'<use href="{settings.STATIC_URL}img/icons.svg#icon-copy"></use></svg></button></div>'
        )

    def _build_inventory_section(self, device: DeviceModel, user: Any = None) -> HelpSection:
        """Render the last certificate inventory read from the device."""
        config = device.opc_ua_gds_push_config
        inventory = config.opc_gds_push_certificate_inventory
        if not isinstance(inventory, dict):
            inventory = {}
        updated_at = config.opc_gds_push_certificate_inventory_updated_at
        can_manage = user is None or (
            user.has_perm(AppPermissions.MANAGE_DEVICES) and user.has_perm(AppPermissions.MANAGE_GDS_PUSH)
        )
        if can_manage:
            refresh_url = reverse('devices:devices_refresh_inventory', kwargs={'pk': device.pk})
            refresh_html = (
                f'<form method="post" action="{refresh_url}" class="d-inline" id="gds-push-refresh-inventory-form">'
                'CSRF_TOKEN_PLACEHOLDER'
                f'<button type="submit" class="btn btn-secondary">{_non_lazy("Queue Refresh")}</button>'
                '<button type="submit" name="run_now" value="1" class="btn btn-primary ms-2">'
                f'{_non_lazy("Refresh Now")}</button>'
                '</form>'
                '<p class="text-muted mt-2">'
                f'{_non_lazy("Queue refreshes in the background; Refresh Now waits for the result.")}'
                '</p>'
            )
        else:
            refresh_html = _non_lazy('You do not have permission to refresh the inventory.')

        rows: list[str] = []
        for group in inventory.get('certificate_groups', []):
            certificates = group.get('certificates') or []
            if not certificates:
                rows.append(
                    '<tr><td>' + escape(str(group.get('name', ''))) + '</td>'
                    f'<td colspan="4" class="text-muted">{_non_lazy("No certificate reported")}</td></tr>'
                )
            rows.extend(
                '<tr>'
                '<td>' + escape(str(group.get('name', ''))) + '</td>'
                '<td>' + escape(str(certificate.get('type', ''))) + '</td>'
                '<td>' + escape(str(certificate.get('subject', ''))) + '</td>'
                '<td>' + escape(str(certificate.get('not_after', ''))) + '</td>'
                '<td>' + self._copy_code(str(certificate.get('sha256', ''))) + '</td>'
                '</tr>'
                for certificate in certificates
            )

        if rows:
            table_html = (
                '<div class="table-responsive"><table class="table table-hover align-middle">'
                '<thead><tr>'
                f'<th scope="col">{_non_lazy("Group")}</th>'
                f'<th scope="col">{_non_lazy("Type")}</th>'
                f'<th scope="col">{_non_lazy("Subject")}</th>'
                f'<th scope="col">{_non_lazy("Not After")}</th>'
                f'<th scope="col">{_non_lazy("SHA-256")}</th>'
                '</tr></thead>'
                '<tbody>' + ''.join(rows) + '</tbody></table></div>'
            )
        else:
            table_html = (
                f'<p class="text-muted">{_non_lazy("No certificate inventory has been read from this device yet.")}</p>'
            )

        capabilities = inventory.get('capabilities') or {}
        capabilities_html = ''
        if capabilities:
            capability_rows = ''.join(
                '<tr><td>' + escape(str(name)) + '</td><td>' + escape(str(value)) + '</td></tr>'
                for name, value in capabilities.items()
            )
            capabilities_html = (
                f'<h6 class="mt-3">{_non_lazy("Server capabilities")}</h6>'
                '<div class="table-responsive"><table class="table table-hover align-middle"><thead><tr>'
                f'<th scope="col">{_non_lazy("Property")}</th><th scope="col">{_non_lazy("Value")}</th>'
                '</tr></thead><tbody>' + capability_rows + '</tbody></table></div>'
            )

        trust_lists = inventory.get('trust_lists') or []
        rejected = inventory.get('rejected') or []
        rejected_html = ''
        if rejected:
            rejected_rows = []
            for raw_entry in rejected:
                entry = raw_entry if isinstance(raw_entry, dict) else {}
                rejected_rows.append(
                    '<tr>'
                    '<td>' + escape(str(entry.get('subject') or '—')) + '</td>'
                    '<td>' + escape(str(entry.get('issuer') or '—')) + '</td>'
                    '<td>' + self._copy_code(str(entry.get('sha256') or '—')) + '</td>'
                    '</tr>'
                )
            rejected_html = (
                f'<h6 class="mt-3">{_non_lazy("Rejected certificates")}</h6>'
                '<div class="table-responsive"><table class="table table-hover align-middle"><thead><tr>'
                f'<th scope="col">{_non_lazy("Subject")}</th>'
                f'<th scope="col">{_non_lazy("Issuer")}</th>'
                f'<th scope="col">{_non_lazy("SHA-256")}</th>'
                '</tr></thead><tbody>' + ''.join(rejected_rows) + '</tbody></table></div>'
            )

        summary_parts = [
            f'{_non_lazy("Trust lists")}: {len(trust_lists)}',
            f'{_non_lazy("Rejected certificates")}: {len(rejected)}',
        ]
        if updated_at:
            summary_parts.append(f'{_non_lazy("Updated")}: {updated_at.strftime("%Y-%m-%d %H:%M UTC")}')
        summary = '<p class="text-muted mt-2">' + ' · '.join(summary_parts) + '</p>'

        return HelpSection(
            _non_lazy('Certificate Inventory'),
            [
                HelpRow(_non_lazy('Device Inventory'), refresh_html, ValueRenderType.HTML),
                HelpRow(
                    _non_lazy('Last Read'),
                    table_html + capabilities_html + rejected_html + summary,
                    ValueRenderType.HTML,
                ),
            ],
        )

    def _build_renewal_settings_section(  # noqa: PLR0915
        self,
        device: DeviceModel,
        *,
        domain_credential: bool = False,
        user: Any = None,
    ) -> HelpSection:
        """Render the shared periodic renewal form for server updates or domain credentials.

        Both variants show the enabled state, renewal interval, and next scheduled run.
        Their settings and background tasks remain independent.
        """
        regenerate_key = False
        require_crls = False
        renewal_threshold_days = 30
        max_trustlist_entries = 0
        max_trustlist_element_size = 0
        if domain_credential:
            route = 'devices:devices_domain_credential_renewal_settings'
            enabled = device.opc_ua_gds_push_config.opc_gds_push_enable_domain_credential_renewal
            interval = device.opc_ua_gds_push_config.opc_gds_push_domain_credential_renewal_interval
            next_run = device.opc_ua_gds_push_config.opc_gds_push_domain_credential_next_renewal_at
            enabled_field = 'opc_gds_push_enable_domain_credential_renewal'
            interval_field = 'opc_gds_push_domain_credential_renewal_interval'
            title = _non_lazy('Periodic Domain Credential Renewal')
            description = _non_lazy(
                'How often a new domain credential and private key are issued using the domain profile. '
                'The previous credential is revoked after successful issuance. Minimum 1 hour. '
                'Servers authorizing an exact client certificate must be configured to accept its replacement.'
            )
            switch_id, interval_id = 'enableDomainCredentialRenewal', 'domainCredentialRenewalInterval'
            form_id = 'gds-push-domain-renewal-form'
        else:
            route = 'devices:devices_cert_renewal_settings'
            enabled = device.opc_ua_gds_push_config.opc_gds_push_enable_periodic_update
            interval = device.opc_ua_gds_push_config.opc_gds_push_renewal_interval
            next_run = device.opc_ua_gds_push_config.opc_gds_push_last_update_scheduled_at
            regenerate_key = device.opc_ua_gds_push_config.opc_gds_push_regenerate_server_key
            require_crls = device.opc_ua_gds_push_config.opc_gds_push_require_crls
            renewal_threshold_days = device.opc_ua_gds_push_config.opc_gds_push_renewal_threshold_days
            max_trustlist_entries = device.opc_ua_gds_push_config.opc_gds_push_max_trustlist_entries
            max_trustlist_element_size = device.opc_ua_gds_push_config.opc_gds_push_max_trustlist_element_size
            enabled_field = 'opc_gds_push_enable_periodic_update'
            interval_field = 'opc_gds_push_renewal_interval'
            title = _non_lazy('Periodic Server Certificate & Trustlist Renewal')
            description = _non_lazy(
                'How often the server certificate and trustlist are automatically renewed. Minimum 1 hour.'
            )
            switch_id, interval_id = 'enablePeriodicRenewal', 'renewalInterval'
            form_id = 'gds-push-server-renewal-form'
        renewal_url = reverse(route, kwargs={'pk': device.pk})
        can_manage = user is None or (
            user.has_perm(AppPermissions.MANAGE_DEVICES) and user.has_perm(AppPermissions.MANAGE_GDS_PUSH)
        )

        escaped_title = str(title).replace('&', '&amp;')
        checked_attr = 'checked' if enabled else ''

        if enabled and next_run is not None:
            now = timezone.now()
            if next_run > now:
                next_run_html = (
                    f'<span class="badge text-bg-success me-2">{_non_lazy("Enabled")}</span>'
                    f'<span>{next_run.strftime("%Y-%m-%d %H:%M UTC")}</span>'
                )
            else:
                next_run_html = (
                    f'<span class="badge text-bg-warning me-2">{_non_lazy("Pending")}</span>'
                    f'<span>{_non_lazy("Scheduled — awaiting worker execution")}</span>'
                )
        elif enabled:
            next_run_html = (
                f'<span class="badge text-bg-secondary me-2">{_non_lazy("Enabled")}</span>'
                f'<span>{_non_lazy("Not yet scheduled — save settings to schedule the first update")}</span>'
            )
        else:
            next_run_html = f'<span class="badge text-bg-secondary">{_non_lazy("Disabled")}</span>'

        regenerate_html = ''
        if not domain_credential:
            regenerate_checked = 'checked' if regenerate_key else ''
            regenerate_html = (
                '<div class="form-check form-switch mb-2 mt-3">'
                '  <input class="form-check-input" type="checkbox" role="switch" '
                '         id="regenerateServerKey" name="opc_gds_push_regenerate_server_key" '
                f'         {regenerate_checked}>'
                '  <label class="form-check-label" for="regenerateServerKey">'
                f'    {_non_lazy("Generate a new server private key on renewal")}'
                '  </label>'
                '  <div class="form-text text-muted">'
                f'    {_non_lazy("Disabled by default so secure elements and non-exportable keys are reused.")}'
                '  </div>'
                '</div>'
            )

        limits_html = ''
        additional_id = getattr(device.opc_ua_gds_push_config, 'opc_gds_push_additional_trust_store_id', None)
        if not domain_credential:
            truststore_options = ''.join(
                f'<option value="{store.pk}"'
                + (' selected' if store.pk == additional_id else '')
                + f'>{escape(store.unique_name)}</option>'
                for store in TruststoreModel.objects.filter(
                    intended_usage=TruststoreModel.IntendedUsage.OPC_UA_GDS_PUSH
                ).order_by('unique_name')
            )
            server_validation = device.opc_ua_gds_push_config.opc_gds_push_server_validation
            pinned_selected = 'selected' if server_validation == 'pinned' else ''
            ca_selected = 'selected' if server_validation == 'ca' else ''
            ca_validation_note = _non_lazy(
                'Use CA chain validation when the server certificate rotates; the current '
                'certificate must chain to a CA in the truststore.'
            )
            additional_note = _non_lazy(
                'Certificates in this OPC UA GDS Push truststore are added to the desired TrustList in both modes.'
            )
            limits_note = _non_lazy(
                'Counts unique certificates and CRLs. Example: S7-1500 devices may allow 62 entries '
                'and 4,096 bytes per element; verify against the device documentation.'
            )
            security_note = _non_lazy(
                'Issued certificate key sizes, curves, signature algorithms and OPC UA security '
                'policies are controlled centrally by the Security Configuration.'
            )
            limits_html = (
                '<hr>'
                f'<h6 class="mt-3">{_non_lazy("Server certificate validation")}</h6>'
                f'<label for="serverValidation" class="form-label">{_non_lazy("Validation mode")}</label>'
                '<select class="form-select" id="serverValidation" name="opc_gds_push_server_validation">'
                f'  <option value="pinned" {pinned_selected}>'
                f'{_non_lazy("Pinned leaf certificate (truststore order 0)")}</option>'
                f'  <option value="ca" {ca_selected}>'
                f'{_non_lazy("CA chain validation (truststore CA certificates)")}</option>'
                '</select>'
                f'<div class="form-text text-muted">  {ca_validation_note}</div>'
                '<label for="additionalTrustStore" class="form-label mt-3">'
                f'{_non_lazy("Additional trust material")}</label>'
                '<select class="form-select" id="additionalTrustStore" '
                '        name="opc_gds_push_additional_trust_store">'
                f'<option value="">{_non_lazy("None")}</option>' + truststore_options + '</select>'
                f'<div class="form-text text-muted">  {additional_note}</div>'
                f'<h6 class="mt-3">{_non_lazy("Trust-list limits")}</h6>'
                '<label for="maxTrustlistEntries" class="form-label">'
                f'{_non_lazy("Maximum entries (0 = no limit)")}</label>'
                '<input type="number" class="form-control tp-credential-number" id="maxTrustlistEntries" '
                '       name="opc_gds_push_max_trustlist_entries" min="0" '
                f'       value="{max_trustlist_entries}">'
                '<label for="maxTrustlistElementSize" class="form-label mt-2">'
                f'{_non_lazy("Maximum element size in bytes (0 = no limit)")}</label>'
                '<input type="number" class="form-control tp-credential-number" id="maxTrustlistElementSize" '
                '       name="opc_gds_push_max_trustlist_element_size" min="0" '
                f'       value="{max_trustlist_element_size}">'
                f'<div class="form-text text-muted">  {limits_note}</div>'
                '<div class="form-check form-switch mt-3">'
                '  <input class="form-check-input" type="checkbox" role="switch" '
                '         id="requireCrls" name="opc_gds_push_require_crls" '
                f'         {"checked" if require_crls else ""}>'
                '<label class="form-check-label" for="requireCrls">'
                f'{_non_lazy("Require CRLs in pushed trust lists")}</label>'
                '</div>'
                f'<div class="form-text text-muted mt-3">  {security_note}</div>'
            )

        threshold_html = ''
        if not domain_credential:
            threshold_note = _non_lazy(
                'Replace the certificate only when it expires within this many days; '
                'the trust list is refreshed every cycle.'
            )
            threshold_html = (
                f'<label for="renewalThresholdDays" class="form-label mt-2">'
                f'{_non_lazy("Certificate renewal threshold (days)")}</label>'
                '<input type="number" class="form-control tp-credential-number" id="renewalThresholdDays" '
                '       name="opc_gds_push_renewal_threshold_days" min="0" '
                f'       value="{renewal_threshold_days}">'
                f'<div class="form-text text-muted">  {threshold_note}</div>'
            )

        if can_manage:
            form_html = (
                f'<form method="post" action="{renewal_url}" id="{form_id}">'
                'CSRF_TOKEN_PLACEHOLDER'
                '<div class="mb-3">'
                '<div class="form-check form-switch mb-2">'
                f'  <input class="form-check-input" type="checkbox" role="switch" '
                f'         id="{switch_id}" name="{enabled_field}" {checked_attr}>'
                f'  <label class="form-check-label" for="{switch_id}">'
                f'    {_non_lazy("Enable")} {escaped_title}'
                f'  </label>'
                '</div>'
                f'<label for="{interval_id}" class="form-label mt-2">{_non_lazy("Renewal Interval (hours)")}</label>'
                f'<input type="number" class="form-control tp-credential-number" id="{interval_id}" '
                f'       name="{interval_field}" min="1" value="{interval}" '
                '       >'
                '<div class="form-text text-muted">'
                f'  {description}'
                '</div>'
                f'{threshold_html}'
                f'{regenerate_html}'
                f'{limits_html}'
                '</div>'
                f'<button type="submit" class="btn btn-primary">{_non_lazy("Save Renewal Settings")}</button>'
                '</form>'
            )
        else:
            form_html = (
                f'<p class="text-muted">{_non_lazy("You do not have permission to change renewal settings.")}</p>'
            )

        return HelpSection(
            title,
            [
                HelpRow(
                    _non_lazy('Next Scheduled Update'),
                    next_run_html,
                    ValueRenderType.HTML,
                ),
                HelpRow(
                    _non_lazy('Renewal Configuration'),
                    form_html,
                    ValueRenderType.HTML,
                ),
            ],
        )


class OpcUaGdsPushApplicationCertificateStrategy(OpcUaGdsPushOnboardingStrategy):
    """Strategy for the OPC UA GDS Push application certificate help page.

    Extends the base onboarding strategy with a periodic server certificate
    renewal configuration section.
    """

    @override
    def build_sections(self, help_context: HelpContext) -> tuple[list[HelpSection], str]:
        sections, heading = super().build_sections(help_context=help_context)
        device = help_context.get_device_or_http_404()
        sections.append(self._build_renewal_settings_section(device, user=self._user(help_context)))
        return sections, heading


class GdsPushHelpViewMixin:
    """Return 404 when a GDS Push help URL is opened for another device type."""

    def get_object(self, queryset: Any = None) -> DeviceModel:
        """Fetch the device and check its type."""
        device = super().get_object(queryset)  # type: ignore[misc]
        if device.device_type != DeviceModel.DeviceType.OPC_UA_GDS_PUSH:
            raise Http404(_('Device is not configured for OPC UA GDS Push.'))
        return cast('DeviceModel', device)

    def get_clm_url(self) -> str:
        """Link GDS Push help pages directly to the GDS Push CLM page."""
        return 'devices:opc_ua_gds_push_certificate_lifecycle_management'


class OpcUaGdsPushApplicationCertificateHelpView(GdsPushHelpViewMixin, BaseHelpView):
    """Help view for OPC UA GDS Push application certificates."""

    page_name = DEVICES_PAGE_DEVICES_SUBCATEGORY
    strategy = OpcUaGdsPushApplicationCertificateStrategy()


class OpcUaGdsPushOnboardingHelpView(GdsPushHelpViewMixin, BaseHelpView):
    """Help view for OPC UA GDS Push onboarding."""

    page_name = DEVICES_PAGE_DEVICES_SUBCATEGORY
    strategy = OpcUaGdsPushOnboardingStrategy()


class AokiCmpIDevIDStrategy(HelpPageStrategy):
    """Strategy for building the AOKI CMP with IDevID help page."""

    @override
    def build_sections(self, help_context: HelpContext) -> tuple[list[HelpSection], str]:
        """Build help sections for AOKI with CMP (IDevID authentication)."""
        device_requirements = HelpSection(
            _non_lazy('Device Requirements'),
            [
                HelpRow(
                    _non_lazy('IDevID Certificate'),
                    'The device must have a valid IDevID (Initial Device Identifier) certificate issued by the '
                    'device manufacturer. This certificate is used for CMP client authentication.',
                    ValueRenderType.PLAIN,
                ),
                HelpRow(
                    _non_lazy('IDevID Private Key'),
                    'The private key corresponding to the IDevID certificate must be available on the device.',
                    ValueRenderType.PLAIN,
                ),
                HelpRow(
                    _non_lazy('DevOwnerID Trust Chain'),
                    'The device must have the trust chain of the DevOwnerID certificate. This is used to validate '
                    'the server certificate during the CMP communication.',
                    ValueRenderType.PLAIN,
                ),
                HelpRow(
                    _non_lazy('mDNS Client'),
                    'The device must support mDNS (Multicast DNS) to discover the Trustpoint server.',
                    ValueRenderType.PLAIN,
                ),
                HelpRow(
                    _non_lazy('Network Access'),
                    'The device must have network access to the Trustpoint server over CMP protocol '
                    f'({help_context.host_cmp_path}).',
                    ValueRenderType.PLAIN,
                ),
            ],
        )

        trustpoint_requirements = HelpSection(
            _non_lazy('Trustpoint Requirements'),
            [
                HelpRow(
                    _non_lazy('DevOwnerID Configuration'),
                    'A DevOwnerID must be configured in Trustpoint with the corresponding certificate and private key.',
                    ValueRenderType.PLAIN,
                ),
                HelpRow(
                    _non_lazy('IDevID Truststore'),
                    'A truststore must be configured in Trustpoint containing the trust chain of the IDevID '
                    'manufacturer certificate.',
                    ValueRenderType.PLAIN,
                ),
                HelpRow(
                    _non_lazy('Registration Pattern'),
                    'The truststore must have a registration pattern configured (e.g., a UUID or other '
                    'unique identifier) to match incoming IDevID certificates.',
                    ValueRenderType.PLAIN,
                ),
                HelpRow(
                    _non_lazy('Domain Mapping'),
                    "The domain is automatically configured through the truststore's registration pattern. "
                    'Ensure the domain has valid certificate profiles configured.',
                    ValueRenderType.PLAIN,
                ),
                HelpRow(
                    _non_lazy('mDNS Responder'),
                    'An mDNS responder must be running so that devices can discover Trustpoint via mDNS. '
                    'This is an additional component that needs to be deployed as a separate Docker container. '
                    'A ready-to-use Docker Compose file is provided in the Trustpoint repository: '
                    'docker-compose.mdns.yml '
                    '(https://github.com/Trustpoint-Project/trustpoint/blob/main/docker-compose.mdns.yml). '
                    'Note: this does not work with Docker Desktop.',
                    ValueRenderType.PLAIN,
                ),
            ],
        )

        how_it_works = HelpSection(
            _non_lazy('How AOKI with CMP Works'),
            [
                HelpRow(
                    _non_lazy('Step 1: Device Discovery'),
                    '1. Device boots and sends mDNS query to discover Trustpoint server\n'
                    '2. Device receives server address of Trustpoint',
                    ValueRenderType.PLAIN,
                ),
                HelpRow(
                    _non_lazy('Step 2: IDevID Authentication'),
                    '3. Device sends CMP Initial Request (IR) with generated key pair\n'
                    '4. Request is signed using the IDevID private key\n'
                    '5. Server validates the signature against the configured truststore and registration pattern',
                    ValueRenderType.PLAIN,
                ),
                HelpRow(
                    _non_lazy('Step 3: Certificate Issuance'),
                    '6. Server verifies the IDevID and issues a domain credential\n'
                    '7. CMP response is signed with the DevOwnerID certificate\n'
                    '8. Device receives a domain credential',
                    ValueRenderType.PLAIN,
                ),
                HelpRow(
                    _non_lazy('Step 4: Device Verification'),
                    '9. Device verifies the signature of the DevOwnerID and its validity for the IDevID',
                    ValueRenderType.PLAIN,
                ),
            ],
        )

        keygen_cmd = AokiCmpIDevIDCommandBuilder.get_keygen_command()
        cmp_ir_cmd = AokiCmpIDevIDCommandBuilder.get_cmp_ir_command(help_context.host_cmp_path)

        example_commands = HelpSection(
            _non_lazy('Example Commands'),
            [
                HelpRow(
                    _non_lazy('Step 1: Generate Key Pair'),
                    keygen_cmd,
                    ValueRenderType.CODE,
                ),
                HelpRow(
                    _non_lazy('Step 2: Execute CMP Initial Request'),
                    cmp_ir_cmd,
                    ValueRenderType.CODE,
                ),
            ],
        )

        return (
            [device_requirements, trustpoint_requirements, how_it_works, example_commands],
            _non_lazy('AOKI with CMP - IDevID Authentication'),
        )


class AokiEstIDevIDStrategy(HelpPageStrategy):
    """Strategy for building the AOKI EST with IDevID help page."""

    @override
    def build_sections(self, help_context: HelpContext) -> tuple[list[HelpSection], str]:
        """Build help sections for AOKI with EST (IDevID authentication)."""
        device_requirements = HelpSection(
            _non_lazy('Device Requirements'),
            [
                HelpRow(
                    _non_lazy('IDevID Certificate'),
                    'The device must have a valid IDevID (Initial Device Identifier) certificate issued by the '
                    'device manufacturer. This certificate is used for mutual TLS (mTLS) authentication.',
                    ValueRenderType.PLAIN,
                ),
                HelpRow(
                    _non_lazy('IDevID Private Key'),
                    'The private key corresponding to the IDevID certificate must be available on the device.',
                    ValueRenderType.PLAIN,
                ),
                HelpRow(
                    _non_lazy('mDNS Client'),
                    'The device must support mDNS (Multicast DNS) to discover the Trustpoint server. '
                    'Ensure mDNS is enabled on your device and network.',
                    ValueRenderType.PLAIN,
                ),
                HelpRow(
                    _non_lazy('Network Access'),
                    'The device must have network access to the Trustpoint server over EST protocol (TLS) '
                    f'({help_context.host_est_path}).',
                    ValueRenderType.PLAIN,
                ),
                HelpRow(
                    _non_lazy('TLS Support'),
                    'The device must support TLS 1.2 or higher for secure communication with the server.',
                    ValueRenderType.PLAIN,
                ),
            ],
        )

        trustpoint_requirements = HelpSection(
            _non_lazy('Trustpoint Requirements'),
            [
                HelpRow(
                    _non_lazy('DevOwnerID Configuration'),
                    'A DevOwnerID must be configured in Trustpoint with the corresponding certificate and private key.',
                    ValueRenderType.PLAIN,
                ),
                HelpRow(
                    _non_lazy('IDevID Truststore'),
                    'A truststore must be configured in Trustpoint containing the trust chain of the IDevID '
                    'manufacturer certificate.',
                    ValueRenderType.PLAIN,
                ),
                HelpRow(
                    _non_lazy('Registration Pattern'),
                    'The truststore must have a registration pattern configured (e.g., a UUID or other '
                    'unique identifier) to match incoming IDevID certificates.',
                    ValueRenderType.PLAIN,
                ),
                HelpRow(
                    _non_lazy('Domain Mapping'),
                    "The domain is automatically configured through the truststore's registration pattern. "
                    'Ensure the domain has valid certificate profiles configured.',
                    ValueRenderType.PLAIN,
                ),
                HelpRow(
                    _non_lazy('mDNS Responder'),
                    'An mDNS responder must be running so that devices can discover Trustpoint via mDNS. '
                    'This is an additional component that needs to be deployed as a separate Docker container. '
                    'A ready-to-use Docker Compose file is provided in the Trustpoint repository: '
                    'docker-compose.mdns.yml '
                    '(https://github.com/Trustpoint-Project/trustpoint/blob/main/docker-compose.mdns.yml). '
                    'Note: this does not work with Docker Desktop.',
                    ValueRenderType.PLAIN,
                ),
            ],
        )

        how_it_works = HelpSection(
            _non_lazy('How AOKI with EST Works'),
            [
                HelpRow(
                    _non_lazy('Step 1: Device Discovery'),
                    '1. Device boots and sends mDNS query to discover Trustpoint server\n'
                    '2. Device receives server address and EST endpoint',
                    ValueRenderType.PLAIN,
                ),
                HelpRow(
                    _non_lazy('Step 2: Secure Connection via mTLS'),
                    '3. Device establishes TLS connection with IDevID certificate (mTLS)\n'
                    '4. Server validates IDevID certificate chain\n'
                    '5. Server verifies IDevID against manufacturer database',
                    ValueRenderType.PLAIN,
                ),
                HelpRow(
                    _non_lazy('Step 3: Certificate Issuance'),
                    '6. Device receives operational certificate from server\n'
                    '7. Automatic enrollment of application certificates',
                    ValueRenderType.PLAIN,
                ),
                HelpRow(
                    _non_lazy('Step 4: Device Verification'),
                    '8. Device verifies the signature of the DevOwnerID and its validity for the IDevID',
                    ValueRenderType.PLAIN,
                ),
            ],
        )

        aoki_init_cmd = AokiEstIDevIDCommandBuilder.get_aoki_init_command(help_context.host_base)
        domain = help_context.domain
        if domain is None:
            err_msg = 'Domain is required'
            raise Http404(err_msg)
        domain_cred_profile_name = domain.get_domain_credential_profile_name()
        aoki_response = AokiEstIDevIDCommandBuilder.get_aoki_init_response_example(
            domain.unique_name,
            domain_cred_profile_name,
        )
        keygen_cmd = AokiEstIDevIDCommandBuilder.get_keygen_command()
        csr_cmd = AokiEstIDevIDCommandBuilder.get_csr_command()
        curl_cmd = AokiEstIDevIDCommandBuilder.get_curl_enroll_command(help_context.host_base)

        aoki_response_html = (
            f'<pre class="bg-body-secondary text-body p-3 rounded overflow-x-auto">'
            f'<code class="language-json">{aoki_response}</code></pre>'
        )

        example_commands = HelpSection(
            _non_lazy('Example Commands'),
            [
                HelpRow(
                    _non_lazy('Step 1: AOKI Initialization Request'),
                    aoki_init_cmd,
                    ValueRenderType.CODE,
                ),
                HelpRow(
                    _non_lazy('Step 1a: Expected AOKI Init Response'),
                    aoki_response_html,
                    ValueRenderType.HTML,
                ),
                HelpRow(
                    _non_lazy('Step 2: Generate Key Pair for Domain Credential'),
                    keygen_cmd,
                    ValueRenderType.CODE,
                ),
                HelpRow(
                    _non_lazy('Step 3: Create Certificate Signing Request (CSR)'),
                    csr_cmd,
                    ValueRenderType.CODE,
                ),
                HelpRow(
                    _non_lazy('Step 4: Send Enrollment Request via curl'),
                    curl_cmd,
                    ValueRenderType.CODE,
                ),
            ],
        )

        return (
            [device_requirements, trustpoint_requirements, how_it_works, example_commands],
            _non_lazy('AOKI with EST - IDevID Authentication (mTLS)'),
        )


class AokiHelpView(UserPermissionRequiredMixin, PageContextMixin, TemplateView):
    """Shared page construction for AOKI IDevID enrollment help."""

    permission_required = AppPermissions.VIEW_HELP_PAGES

    template_name = 'help/help_page.html'
    http_method_names = ('get',)

    page_category = DEVICES_PAGE_CATEGORY
    page_name = DEVICES_PAGE_ZERO_TOUCH_SUBCATEGORY

    strategy_class: ClassVar[type[HelpPageStrategy]]
    default_heading: ClassVar[str]

    def _make_context(self, host_ip: str = '127.0.0.1') -> HelpContext:
        """Build generic context for AOKI help."""
        from pki.models import DomainModel  # noqa: PLC0415

        # HelpContext needs a domain per default. For demonstration purpose we take the first one

        try:
            domain = DomainModel.objects.first()
            if not domain:
                raise Http404(_('No domains configured in the system.'))
        except DomainModel.DoesNotExist as exc:
            raise Http404(_('No domains configured in the system.')) from exc

        https_port = self.request.META.get('HTTP_X_FORWARDED_PORT', getattr(settings, 'TP_HTTPS_PORT', '443'))
        host_base = f'https://{host_ip}:{https_port}' if str(https_port) != '443' else f'https://{host_ip}'

        public_key_info = domain.public_key_info
        if not public_key_info:
            raise Http404(PublicKeyInfoMissingErrorMsg)

        allowed_app_profiles = list(
            domain.get_allowed_cert_profiles().exclude(
                certificate_profile__unique_name=domain.get_domain_credential_profile_name()
            )
        )

        return HelpContext(
            device=None,
            domain=domain,
            domain_unique_name=domain.unique_name,
            allowed_app_profiles=allowed_app_profiles,
            public_key_info=public_key_info,
            host_base=host_base,
            host_cmp_path=f'{host_base}/.well-known/cmp/p/.aoki/initialization',
            host_est_path=f'{host_base}/.aoki/init',
            cred_count=0,
        )

    @override
    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        """Build context with AOKI CMP help page."""
        context = super().get_context_data(**kwargs)

        host_ip = self.request.GET.get('host_ip', '127.0.0.1')

        sections: list[HelpSection] = []
        heading = _non_lazy(self.default_heading)

        try:
            help_context = self._make_context(host_ip=host_ip)
            strategy = self.strategy_class()
            sections, heading = strategy.build_sections(help_context)
        except Http404:
            sections.append(
                HelpSection(
                    _non_lazy('Prerequisites'),
                    [
                        HelpRow(
                            _non_lazy('No Domain Configured'),
                            'No domain is configured in Trustpoint yet. '
                            'Use the Demo Environment Setup section below to automatically '
                            'set up a test environment, or configure a domain manually first.',
                            ValueRenderType.PLAIN,
                        ),
                    ],
                )
            )

        sections.append(_build_aoki_demo_section(self.request))

        context['help_page'] = HelpPage(heading=heading, sections=sections)
        context['form'] = IpAddressForm(ip_choices=['127.0.0.1'], initial={'host_ip': host_ip})
        context['ValueRenderType_CODE'] = ValueRenderType.CODE.value
        context['ValueRenderType_PLAIN'] = ValueRenderType.PLAIN.value
        context['ValueRenderType_HTML'] = ValueRenderType.HTML.value

        return context


class AokiCmpHelpView(AokiHelpView):
    """Help for CMP enrollment using IDevID authentication."""

    strategy_class = AokiCmpIDevIDStrategy
    default_heading = 'AOKI with CMP - IDevID Authentication'


class AokiEstHelpView(AokiHelpView):
    """Help for EST enrollment using IDevID-based mTLS."""

    strategy_class = AokiEstIDevIDStrategy
    default_heading = 'AOKI with EST - IDevID Authentication (mTLS)'


_AOKI_DEMO_CERT_FILES: list[tuple[str, str]] = [
    ('idevid.pem', 'IDevID Certificate'),
    ('idevid_pk.pem', 'IDevID Private Key'),
    ('idevid_ca.pem', 'IDevID CA Certificate'),
    ('owner_id.pem', 'DevOwnerID Certificate'),
    ('owner_id_pk.pem', 'DevOwnerID Private Key'),
    ('ownerid_ca.pem', 'Owner CA Certificate'),
    ('domain_ca_owner_id.pem', 'DevOwnerID (domain-based) Certificate'),
    ('domain_ca_owner_id_pk.pem', 'DevOwnerID (domain-based) Private Key'),
]

_AOKI_DEMO_CERTS_DIR: Path = Path(__file__).resolve().parents[1] / 'aoki' / 'tests' / 'certs'

_AOKI_DEMO_ALLOWED_FILES: frozenset[str] = frozenset(name for name, _ in _AOKI_DEMO_CERT_FILES)


def _build_aoki_demo_section(request: Any) -> HelpSection:
    """Build the *Demo Environment Setup* help section for the AOKI help pages."""
    del request
    setup_url = reverse('devices:zero_touch_credentials-aoki_setup_demo_env')
    download_base_url = reverse(
        'devices:zero_touch_credentials-aoki_demo_download',
        kwargs={'filename': 'placeholder'},
    ).replace('placeholder', '')

    download_buttons_html = ''
    for filename, label in _AOKI_DEMO_CERT_FILES:
        file_path = _AOKI_DEMO_CERTS_DIR / filename
        if file_path.exists():
            download_buttons_html += (
                f'<a href="{download_base_url}{filename}" '
                f'class="btn btn-sm btn-outline-secondary me-2 mb-2" download="{filename}">'
                f'\u2b07 {label} ({filename})</a>'
            )
        else:
            download_buttons_html += (
                f'<span class="btn btn-sm btn-outline-secondary me-2 mb-2 disabled" '
                f'title="Run setup first">'
                f'\u2b07 {label} ({filename})</span>'
            )

    setup_html = SafeString(
        f'<form method="post" action="{setup_url}" class="d-inline">'
        f'CSRF_TOKEN_PLACEHOLDER'
        f'<button type="submit" class="btn btn-primary mb-3">'
        f'Run aoki_setup_idevid_test_env</button>'
        f'</form>'
        f'<div class="mt-2">{download_buttons_html}</div>'
    )

    return HelpSection(
        _non_lazy('Demo Environment Setup'),
        [
            HelpRow(
                _non_lazy('Setup'),
                'Click the button below to generate a test IDevID PKI and DevOwnerID credential and '
                'register them in Trustpoint automatically. Afterwards, download the '
                'generated certificate and key files to use them with your AOKI client.',
                ValueRenderType.PLAIN,
            ),
            HelpRow(
                _non_lazy('Actions'),
                setup_html,
                ValueRenderType.HTML,
            ),
        ],
    )


class AokiSetupDemoEnvView(SuperuserRequiredMixin, PageContextMixin, View):
    """POST view that runs the ``aoki_setup_idevid_test_env`` management command."""

    http_method_names = ('post',)

    page_category = DEVICES_PAGE_CATEGORY
    page_name = DEVICES_PAGE_ZERO_TOUCH_SUBCATEGORY

    def post(self, request: Any, *args: Any, **kwargs: Any) -> HttpResponseRedirect:
        """Run setup command and redirect back."""
        del args, kwargs
        try:
            call_command('aoki_setup_idevid_test_env')
            messages.success(
                request,
                'AOKI demo environment set up successfully. '
                'You can now download the generated certificate and key files.',
            )
        except Exception as exc:  # noqa: BLE001
            messages.error(request, f'Setup failed: {exc}')

        referer = request.META.get('HTTP_REFERER', '')
        cmp_url = reverse('devices:zero_touch_credentials-aoki_cmp_help')
        est_url = reverse('devices:zero_touch_credentials-aoki_est_help')
        if referer.endswith(est_url):
            return HttpResponseRedirect(est_url)
        return HttpResponseRedirect(cmp_url)


class AokiDemoDownloadView(SuperuserRequiredMixin, PageContextMixin, View):
    """Serve a single file from the AOKI demo certificate directory for download."""

    http_method_names = ('get',)

    page_category = DEVICES_PAGE_CATEGORY
    page_name = DEVICES_PAGE_ZERO_TOUCH_SUBCATEGORY

    def get(self, request: Any, filename: str, *args: Any, **kwargs: Any) -> FileResponse:
        """Stream the requested certificate / key file."""
        del request, args, kwargs
        if filename not in _AOKI_DEMO_ALLOWED_FILES:
            raise Http404
        file_path = _AOKI_DEMO_CERTS_DIR / filename
        if not file_path.exists():
            raise Http404
        return FileResponse(
            file_path.open('rb'),
            as_attachment=True,
            filename=filename,
        )


def _agent_get_est_password(device: DeviceModel) -> str:
    """Return the EST/REST password from whichever config the agent device has."""
    onboarding_config = getattr(device, 'onboarding_config', None)
    if onboarding_config and onboarding_config.est_password:
        return str(onboarding_config.est_password)
    no_onboarding_config = getattr(device, 'no_onboarding_config', None)
    if no_onboarding_config and no_onboarding_config.est_password:
        return str(no_onboarding_config.est_password)
    raise Http404(_('No REST password is configured for this agent device.'))


class AgentSetupProfileStrategy(HelpPageStrategy):
    """Strategy for building the agent setup-profile help page."""

    shows_enrollment_secret = True

    @override
    def build_sections(self, help_context: HelpContext) -> tuple[list[HelpSection], str]:
        device = help_context.get_device_or_http_404()
        est_password = _agent_get_est_password(device)

        host_base = help_context.host_base
        domain_name = help_context.domain_unique_name
        enroll_path = f'/rest/{domain_name}/domain_credential/enroll/'
        enroll_url = f'{host_base}{enroll_path}'
        download_url = reverse(
            'devices:devices_agent_setup_profile_download',
            kwargs={'pk': device.pk},
        )
        host_ip = host_base.split('://')[-1].split(':')[0]
        download_url_with_ip = f'{download_url}?host_ip={host_ip}'

        script_download_url = reverse(
            'devices:devices_agent_setup_script_download',
            kwargs={'pk': device.pk},
        )

        download_btn = format_html(
            '<a class="btn btn-primary w-100" href="{}">{}</a>',
            download_url_with_ip,
            _non_lazy('Download agent_setup.json'),
        )

        script_download_btn = format_html(
            '<a class="btn btn-primary w-100" href="{}">{}</a>',
            script_download_url,
            _non_lazy('Download agent.py'),
        )

        summary = HelpSection(
            _non_lazy('Summary'),
            [
                HelpRow(
                    _non_lazy('Enrollment URL'),
                    enroll_url,
                    ValueRenderType.CODE,
                ),
                HelpRow(
                    _non_lazy('REST Username'),
                    device.common_name,
                    ValueRenderType.CODE,
                ),
                HelpRow(
                    _non_lazy('REST Password'),
                    est_password,
                    ValueRenderType.CODE,
                ),
                HelpRow(
                    _non_lazy('Download pre-filled Agent Setup Profile'),
                    download_btn,
                    ValueRenderType.PLAIN,
                ),
                HelpRow(
                    _non_lazy('Download Agent Setup Script'),
                    script_download_btn,
                    ValueRenderType.PLAIN,
                ),
                HelpRow(
                    _non_lazy('Usage'),
                    'python agent.py --profile agent_setup.json',
                    ValueRenderType.CODE,
                ),
            ],
        )

        return [summary], _non_lazy('Help - Issue a Domain Credential for Agent')


class AgentDomainCredentialHelpView(BaseHelpView):
    """Help view for agent domain credential issuance via the agent_setup.json profile."""

    page_name = DEVICES_PAGE_AGENTS_SUBCATEGORY
    strategy = AgentSetupProfileStrategy()

    @override
    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        """Override to use the correct CLM URL for agents."""
        context = super().get_context_data(**kwargs)
        # Agents use the devices CLM URL, not an agents-specific one
        context['clm_url'] = f'{self.page_category}:{DEVICES_PAGE_DEVICES_SUBCATEGORY}_certificate_lifecycle_management'
        return context


def _apply_setup_connection(
    profile: dict[str, Any],
    *,
    device_domain: object,
    host_base: str,
    enroll_path: str,
    os_path: str,
) -> None:
    cert_profile = str(profile['certificate_request']['certificate_profile'])
    domain_name = str(getattr(device_domain, 'unique_name', ''))
    profile['certificate_request']['url'] = host_base
    profile['certificate_request']['path'] = enroll_path
    profile['certificate_request']['certificate_profile'] = cert_profile
    bundle_url = ''
    if getattr(device_domain, 'spiffe_bundle_enabled', False) is True:
        public_origin = str(getattr(settings, 'TRUSTPOINT_PUBLIC_ORIGIN', '') or host_base).rstrip('/')
        bundle_url = f'{public_origin}/.well-known/spiffe/{domain_name}/bundle.json'
    profile['spiffe'] = {
        'trust_domain': domain_name,
        'bundle_url': bundle_url,
        'credential_root': f'{os_path}/spiffe',
    }


class AgentSetupProfileDownloadView(UserPermissionRequiredMixin, PageContextMixin, DetailView[DeviceModel]):
    """Generate and serve a pre-filled agent_setup.json for an agent device."""

    http_method_names = ('get',)
    model = DeviceModel
    context_object_name = 'device'
    permission_required = AppPermissions.DOWNLOAD_CREDENTIALS
    page_category = DEVICES_PAGE_CATEGORY
    page_name = DEVICES_PAGE_DEVICES_SUBCATEGORY

    def get(self, request: Any, *args: Any, **kwargs: Any) -> HttpResponse:
        """Build and return the filled agent_setup.json profile as a file download."""
        del args, kwargs
        device: DeviceModel = self.get_object()
        if not device.domain:
            raise Http404(_('No domain is configured for this device.'))

        from agents.models import TrustpointAgent  # noqa: PLC0415

        agent = TrustpointAgent.objects.filter(device=device).first()
        if not agent:
            raise Http404(_('No agent found for this device.'))

        est_password = _agent_get_est_password(device)

        tls = ActiveTrustpointTlsServerCredentialModel.objects.first()
        if not tls or not tls.credential:
            raise Http404(_('No active Trustpoint TLS server credential found.'))
        root_cert_model = tls.credential.get_last_in_chain()
        if not root_cert_model:
            raise Http404(_('TLS trust store root certificate is missing.'))
        tls_cert_pem: str = root_cert_model.get_certificate_serializer().as_pem().decode('utf-8')

        try:
            host_address = ipaddress.ip_address(str(request.GET.get('host_ip', '127.0.0.1')).strip())
        except ValueError as exc:
            raise Http404(_('The host IP address is invalid.')) from exc
        host_ip = str(host_address)
        https_port = str(getattr(settings, 'TP_HTTPS_PORT', '443'))
        host_literal = f'[{host_ip}]' if isinstance(host_address, ipaddress.IPv6Address) else host_ip
        host_base = f'https://{host_literal}:{https_port}' if https_port != '443' else f'https://{host_literal}'
        domain_name: str = device.domain.unique_name
        enroll_path = f'/rest/{domain_name}/domain_credential/enroll/'

        profile_template = Path(__file__).parent.parent / 'agents' / 'default' / 'agent_setup.json'
        with profile_template.open(encoding='utf-8') as fh:
            raw: dict[str, Any] = json.load(fh)

        profile = raw['profile']
        os_path = agent.os_path
        cert_profile = profile['certificate_request']['certificate_profile']

        profile['local_storage']['os_path'] = os_path
        profile['local_storage']['certificate_path'] = f'{os_path}/{cert_profile}-certificate.pem'
        profile['local_storage']['certificate_chain_path'] = f'{os_path}/{cert_profile}-full-chain.pem'
        profile['local_storage']['csr_path'] = f'{os_path}/{cert_profile}-csr.pem'
        profile['local_storage']['private_key_path'] = f'{os_path}/{cert_profile}-key.pem'
        profile['local_storage']['crl_path'] = f'{os_path}/{cert_profile}-crl.pem'
        profile['local_storage']['tls_cert_path'] = f'{os_path}/trustpoint-tls.pem'

        profile['onboarding']['device'] = device.common_name
        profile['onboarding']['secret'] = est_password
        profile['onboarding']['tls_cert_pem'] = tls_cert_pem

        _apply_setup_connection(
            profile,
            device_domain=device.domain,
            host_base=host_base,
            enroll_path=enroll_path,
            os_path=os_path,
        )

        cert_req = profile['certificate_request']
        for optional_field in ('subject', 'subject_alt_name', 'public_key_algorithm_oid', 'key_parameter'):
            cert_req.pop(optional_field, None)

        filled_bytes = json.dumps(raw, indent=2).encode('utf-8')

        import io  # noqa: PLC0415

        return FileResponse(  # type: ignore[return-value]
            io.BytesIO(filled_bytes),
            as_attachment=True,
            filename='agent_setup.json',
            content_type='application/json',
        )


class AgentSetupScriptDownloadView(UserPermissionRequiredMixin, PageContextMixin, DetailView[DeviceModel]):
    """Serve the agent.py script as a file download."""

    permission_required = AppPermissions.DOWNLOAD_CREDENTIALS

    http_method_names = ('get',)
    model = DeviceModel
    context_object_name = 'device'
    page_category = DEVICES_PAGE_CATEGORY
    page_name = DEVICES_PAGE_DEVICES_SUBCATEGORY

    def get(self, request: Any, *args: Any, **kwargs: Any) -> HttpResponse:
        """Return the agent.py script as a file download."""
        del request, args, kwargs
        self.get_object()
        script_path = Path(__file__).parent.parent / 'agents' / 'examples' / 'agent.py'

        with script_path.open(mode='rb') as fh:
            script_bytes = fh.read()

        import io  # noqa: PLC0415

        return FileResponse(  # type: ignore[return-value]
            io.BytesIO(script_bytes),
            as_attachment=True,
            filename='agent.py',
            content_type='text/x-python',
        )
