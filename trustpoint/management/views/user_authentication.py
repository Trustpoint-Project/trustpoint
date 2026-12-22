# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""View for the user authentication configuration page."""

from __future__ import annotations

from io import BytesIO
from pathlib import Path
from typing import TYPE_CHECKING, Any

from django.contrib import messages
from django.contrib.auth.mixins import LoginRequiredMixin
from django.contrib.auth.password_validation import CommonPasswordValidator
from django.core.exceptions import PermissionDenied, ValidationError
from django.db import transaction
from django.http import FileResponse, Http404
from django.urls import reverse, reverse_lazy
from django.utils.translation import gettext as _
from django.views import View
from django.views.generic.edit import FormView

from management.forms import (
    CertificateAuthenticationEnabledForm,
    ManagementCASelectionForm,
    OidcAuthenticationConfigForm,
    PasswordPolicyForm,
)
from management.models import CertificateAuthenticationConfig, OidcAuthenticationConfig, PasswordPolicy
from management.models.certificate_authentication import default_user_certificate_profile
from management.security_change_audit import record_operational_settings_change
from pki.services.management_ca import ManagementCAService
from pki.services.user_client_certificate import user_client_certificate_request
from trustpoint.views.base import ContextDataMixin, SuperuserRequiredMixin
from users.models import lock_admin_role
from users.permissions import AppPermissions
from workflows2.integrations.management import emit_user_authentication_changed

if TYPE_CHECKING:
    from django.http import HttpRequest, HttpResponse


class UserAuthenticationView(
    ContextDataMixin,
    LoginRequiredMixin,
    SuperuserRequiredMixin,
    FormView[CertificateAuthenticationEnabledForm],
):
    """Display authentication settings and persist the certificate authentication preference."""

    template_name = 'management/user_authentication.html'
    form_class = CertificateAuthenticationEnabledForm
    success_url = reverse_lazy('management:user_authentication')
    context_page_category = 'management'
    context_page_name = 'user_authentication'
    http_method_names = ('get', 'post')

    def get_initial(self) -> dict[str, Any]:
        """Read the saved switch without creating configuration on a page visit."""
        initial = super().get_initial()
        issuing_ca = ManagementCAService.get_issuing_ca()
        if issuing_ca is not None and issuing_ca.ca_certificate_model is not None:
            initial['issuing_ca_id'] = issuing_ca.pk
            initial['enabled'] = CertificateAuthenticationConfig.objects.filter(
                issuing_ca=issuing_ca,
                enabled=True,
            ).exists()
        return initial

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        """Make the switch available once a usable management CA is configured."""
        context = super().get_context_data(**kwargs)
        issuing_ca = ManagementCAService.get_issuing_ca()
        context['management_ca_complete'] = (
            issuing_ca is not None
            and issuing_ca.is_active
            and issuing_ca.credential is not None
            and issuing_ca.ca_certificate_model is not None
        )
        context['oidc_enabled'] = OidcAuthenticationConfig.enabled_configs().exists()
        return context

    def form_valid(self, form: CertificateAuthenticationEnabledForm) -> HttpResponse:
        """Store the switch value without activating a CA or changing login behavior."""
        if not self.request.user.has_perm(AppPermissions.MANAGE_SECURITY_CONFIGURATION):
            raise PermissionDenied
        with transaction.atomic():
            issuing_ca = ManagementCAService.get_issuing_ca(lock=True)
            if (
                issuing_ca is None
                or not issuing_ca.is_management_ca
                or issuing_ca.credential is None
                or issuing_ca.ca_certificate_model is None
            ):
                form.add_error(None, _('Configure a management CA before enabling certificate authentication.'))
            elif issuing_ca.pk != form.cleaned_data['issuing_ca_id']:
                form.add_error(None, _('The management CA has changed. Reload the page and try again.'))
            else:
                was_enabled = CertificateAuthenticationConfig.objects.filter(
                    issuing_ca=issuing_ca,
                    enabled=True,
                ).exists()
                config, _created = CertificateAuthenticationConfig.objects.update_or_create(
                    issuing_ca=issuing_ca,
                    defaults={'enabled': form.cleaned_data['enabled']},
                )
                if config.enabled:
                    CertificateAuthenticationConfig.objects.exclude(pk=config.pk).update(enabled=False)
                if config.enabled != was_enabled:
                    emit_user_authentication_changed('certificate', ['enabled'], self.request.user)
                record_operational_settings_change(
                    target=config,
                    actor=self.request.user,
                    action='certificate_authentication_enabled_changed',
                    details={'enabled': config.enabled, 'issuing_ca': issuing_ca.pk},
                )
                messages.success(self.request, _('Certificate authentication setting saved.'))
                return super().form_valid(form)
        return self.form_invalid(form)


class CertificateAuthenticationConfigureView(
    ContextDataMixin,
    LoginRequiredMixin,
    SuperuserRequiredMixin,
    FormView[ManagementCASelectionForm],
):
    """Configure the management CA used for user certificate authentication."""

    template_name = 'management/certificate_authentication.html'
    form_class = ManagementCASelectionForm
    success_url = reverse_lazy('management:certificate_authentication')
    context_page_category = 'management'
    context_page_name = 'user_authentication'
    http_method_names = ('get', 'post')

    def get_initial(self) -> dict[str, Any]:
        """Show the default profile saved for the selected management CA."""
        initial = super().get_initial()
        ca = ManagementCAService.get_issuing_ca()
        config = CertificateAuthenticationConfig.objects.filter(issuing_ca=ca).first() if ca else None
        initial['certificate_profile'] = (
            config.certificate_profile_id
            if config and config.certificate_profile_id
            else default_user_certificate_profile()
        )
        return initial

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        """Show the selected CA and the management CAs available for selection."""
        context = super().get_context_data(**kwargs)
        selected_ca = ManagementCAService.get_issuing_ca()
        context['selected_ca'] = selected_ca
        context['management_cas'] = ManagementCAService.get_available_issuing_cas()
        context['certificate_authentication_enabled'] = bool(
            selected_ca is not None
            and selected_ca.ca_certificate_model is not None
            and CertificateAuthenticationConfig.objects.filter(issuing_ca=selected_ca, enabled=True).exists()
        )
        return context

    def form_valid(self, form: ManagementCASelectionForm) -> HttpResponse:
        """Store the selected management CA for certificate authentication."""
        if not self.request.user.has_perm(AppPermissions.MANAGE_CAS):
            raise PermissionDenied
        try:
            with transaction.atomic():
                selected_ca = ManagementCAService.select_issuing_ca(form.cleaned_data['selected_ca_id'])
                profile = form.cleaned_data['certificate_profile']
                if profile is not None:
                    user_client_certificate_request(profile, selected_ca)
                config = CertificateAuthenticationConfig.objects.get(issuing_ca=selected_ca)
                config.certificate_profile = profile
                config.save(update_fields=['certificate_profile'])
                record_operational_settings_change(
                    target=config,
                    actor=self.request.user,
                    action='certificate_authentication_configuration_updated',
                    details={'issuing_ca': selected_ca.pk, 'certificate_profile': config.certificate_profile_id},
                )
                if form.changed_data:
                    emit_user_authentication_changed(
                        'certificate',
                        list(form.changed_data),
                        self.request.user,
                    )
        except ValidationError as exc:
            form.add_error(None, exc)
        except ValueError as exc:
            form.add_error('certificate_profile', str(exc))
        else:
            messages.success(
                self.request,
                _('Certificate authentication configuration saved.'),
            )
            return super().form_valid(form)
        return self.form_invalid(form)


class OidcAuthenticationConfigureView(
    ContextDataMixin,
    LoginRequiredMixin,
    SuperuserRequiredMixin,
    FormView[OidcAuthenticationConfigForm],
):
    """Configure the external identity provider used for single sign-on."""

    template_name = 'management/oidc_authentication.html'
    form_class = OidcAuthenticationConfigForm
    success_url = reverse_lazy('management:user_authentication')
    context_page_category = 'management'
    context_page_name = 'user_authentication'
    http_method_names = ('get', 'post')

    def get_form_kwargs(self) -> dict[str, Any]:
        """Bind the form to the singleton configuration."""
        kwargs = super().get_form_kwargs()
        try:
            config = OidcAuthenticationConfig.get()
        except ValidationError:
            config = OidcAuthenticationConfig.objects.defer('client_secret').get(
                pk=OidcAuthenticationConfig.SINGLETON_ID,
            )
            config.client_secret = ''
            messages.warning(
                self.request,
                _('The stored client secret could not be read. Enter a replacement to enable single sign-on.'),
            )
        kwargs['instance'] = config
        return kwargs

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        """Show the callback URL that must be registered at the identity provider."""
        context = super().get_context_data(**kwargs)
        context['callback_url'] = self.request.build_absolute_uri(reverse('users:oidc_callback'))
        context['backchannel_logout_url'] = self.request.build_absolute_uri(reverse('users:oidc_backchannel_logout'))
        return context

    def form_valid(self, form: OidcAuthenticationConfigForm) -> HttpResponse:
        """Persist a validated provider configuration."""
        if not self.request.user.has_perm(AppPermissions.MANAGE_SECURITY_CONFIGURATION):
            raise PermissionDenied
        config = form.save(commit=False)
        update_fields = {
            'enabled',
            'issuer',
            'client_id',
            'scopes',
            'groups_claim',
            'role_mapping',
            'sync_mapped_role',
            'require_sso_for_admins',
            'local_emergency_account',
            'last_updated',
        }
        if {'client_secret', 'clear_client_secret'}.intersection(form.changed_data):
            update_fields.add('client_secret')
        try:
            # Keep the request transaction usable if secret encryption fails during the save.
            with transaction.atomic():
                lock_admin_role()
                current = OidcAuthenticationConfig.objects.select_for_update().only('last_updated').get(pk=config.pk)
                if config.last_updated != current.last_updated:
                    form.add_error(None, _('The single sign-on configuration changed. Reload the page and try again.'))
                    return self.form_invalid(form)
                if not form.validate_emergency_account():
                    return self.form_invalid(form)
                config.save(update_fields=update_fields)
                changed = set(form.changed_data)
                if 'clear_client_secret' in changed:
                    changed.remove('clear_client_secret')
                    changed.add('client_secret')
                if changed:
                    record_operational_settings_change(
                        target=config,
                        actor=self.request.user,
                        action='oidc_configuration_updated',
                        details={'fields': sorted(changed)},
                    )
                    emit_user_authentication_changed('oidc', sorted(changed), self.request.user)
        except ValidationError:
            form.add_error('client_secret', _('The replacement client secret could not be stored.'))
            return self.form_invalid(form)
        messages.success(self.request, _('Single sign-on configuration saved.'))
        return super().form_valid(form)


class PasswordPolicyConfigureView(
    ContextDataMixin,
    LoginRequiredMixin,
    SuperuserRequiredMixin,
    FormView[PasswordPolicyForm],
):
    """Edit the policy used for password creation and changes."""

    template_name = 'management/password_policy.html'
    form_class = PasswordPolicyForm
    success_url = reverse_lazy('management:user_authentication')
    context_page_category = 'management'
    context_page_name = 'user_authentication'
    selected_list_name = ''
    uses_default_list = True

    def get_form_kwargs(self) -> dict[str, Any]:
        """Bind to the saved policy, or model defaults if a policy has not been saved yet."""
        kwargs = super().get_form_kwargs()
        policy = PasswordPolicy.objects.filter(pk=PasswordPolicy.SINGLETON_ID).first() or PasswordPolicy()
        # Keep the saved list label even when an invalid form mutates its model instance.
        self.selected_list_name = policy.common_password_list_name
        self.uses_default_list = policy.uses_default_common_password_list
        kwargs['instance'] = policy
        return kwargs

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        """Describe the saved list that the download action will return."""
        context = super().get_context_data(**kwargs)
        context['uses_default_list'] = self.uses_default_list
        context['selected_list_name'] = Path(self.selected_list_name).name
        return context

    def form_valid(self, form: PasswordPolicyForm) -> HttpResponse:
        """Save the policy used by subsequent password validation calls."""
        with transaction.atomic():
            policy = form.save()
            if form.changed_data:
                record_operational_settings_change(
                    target=policy,
                    actor=self.request.user,
                    action='password_policy_updated',
                    details={'fields': form.changed_data},
                )
                emit_user_authentication_changed('password', list(form.changed_data), self.request.user)
        messages.success(self.request, _('Password policy saved.'))
        return super().form_valid(form)


class PasswordPolicyListDownloadView(LoginRequiredMixin, SuperuserRequiredMixin, View):
    """Download the list selected in the saved policy, including Django's default."""

    def get(self, _request: HttpRequest, *_args: Any, **_kwargs: Any) -> FileResponse:
        """Return the selected file as an attachment without creating or updating the policy."""
        policy = PasswordPolicy.objects.filter(pk=PasswordPolicy.SINGLETON_ID).first() or PasswordPolicy()
        try:
            if policy.uses_default_common_password_list:
                password_file: Any = CommonPasswordValidator().DEFAULT_PASSWORD_LIST_PATH.open('rb')
                filename = 'django-common-passwords.txt.gz'
            else:
                password_file = BytesIO(bytes(policy.common_password_list_data))
                filename = Path(policy.common_password_list_name).name
        except OSError as exc:
            raise Http404(_('The selected password list is not available.')) from exc

        response = FileResponse(
            password_file,
            as_attachment=True,
            filename=filename,
            content_type='application/octet-stream',
        )
        response['Cache-Control'] = 'private, no-store'
        response['X-Content-Type-Options'] = 'nosniff'
        return response
