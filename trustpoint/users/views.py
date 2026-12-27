# Copyright (c) 2024 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Views for the users application."""

from __future__ import annotations

import base64
import hashlib
import time
from copy import copy
from io import BytesIO
from typing import TYPE_CHECKING, Any, cast
from urllib.parse import quote, urlencode

from django import forms
from django.conf import settings
from django.contrib import messages
from django.contrib.auth import BACKEND_SESSION_KEY, get_user_model, login, logout, update_session_auth_hash
from django.contrib.auth.mixins import LoginRequiredMixin
from django.contrib.auth.views import LoginView, PasswordChangeView, redirect_to_login
from django.core.exceptions import PermissionDenied, ValidationError
from django.db import DatabaseError, IntegrityError, transaction
from django.db.models import ProtectedError
from django.http import FileResponse, Http404, HttpResponseBase
from django.shortcuts import get_object_or_404, redirect, render, resolve_url
from django.urls import reverse, reverse_lazy
from django.utils import timezone, translation
from django.utils.crypto import constant_time_compare
from django.utils.decorators import method_decorator
from django.utils.http import url_has_allowed_host_and_scheme
from django.utils.translation import gettext
from django.utils.translation import gettext_lazy as _
from django.views import View
from django.views.decorators.cache import never_cache
from django.views.decorators.csrf import csrf_protect
from django.views.decorators.debug import sensitive_post_parameters, sensitive_variables
from django.views.generic import FormView, UpdateView
from django.views.generic.base import TemplateView
from django.views.generic.edit import DeleteView
from django_otp import DEVICE_ID_SESSION_KEY
from django_otp import login as otp_login
from django_otp.qr import write_qrcode_image
from trustpoint_core.serializer import CredentialFileFormat, CredentialSerializer

from crypto.domain.errors import CryptoError
from management.models import CertificateAuthenticationConfig, OidcAuthenticationConfig, PasswordPolicy
from management.notifications import resolve_operational_issue
from pki.models import CaModel, CertificateModel
from pki.services.management_ca import ManagementCAService
from pki.services.user_client_certificate import create_user_client_certificate
from setup_wizard.models import SetupWizardCompletedModel
from trustpoint.logger import LoggerMixin
from trustpoint.views.base import ContextDataMixin
from users import audit, oidc
from users.authentication import (
    CERTIFICATE_LOGIN_ERROR_SESSION_KEY,
    OIDC_BACKEND,
    OIDC_ERROR_SESSION_KEY,
    OIDC_REAUTHENTICATED_AT_KEY,
    OIDC_REAUTHENTICATION_KEY,
    REJECTED_CERTIFICATE_SESSION_KEY,
)
from users.form import TrustpointUserDetailsForm, UserClientCertificateForm, UserOTPResetForm
from users.models import (
    MAX_TOKEN_LENGTH,
    BuiltinRole,
    TrustpointUser,
    UserClientCertificate,
    UserOTPDevice,
    is_last_admin_user,
    lock_admin_role,
    new_otp_key,
)

if TYPE_CHECKING:
    from typing import Any

    from django.contrib.auth.forms import AuthenticationForm, PasswordChangeForm
    from django.db.models import QuerySet
    from django.http import HttpRequest, HttpResponse

from users.permissions import AppPermissions
from workflows2.integrations.management import emit_login_failed

from .form import TrustpointPasswordChangeForm, TrustpointPasswordSetForm, TrustpointUserProfileForm


class PasswordChangeRequiredView(LoginRequiredMixin, FormView[TrustpointPasswordChangeForm]):
    """View shown when a user must change their password before continuing."""

    template_name = 'users/password_change_required.html'
    form_class = TrustpointPasswordChangeForm
    success_url = '/'

    def get_form_kwargs(self) -> dict[str, Any]:
        """Bind the password form to the authenticated user."""
        kwargs = super().get_form_kwargs()
        kwargs['user'] = self.request.user
        return kwargs

    def form_valid(self, form: TrustpointPasswordChangeForm) -> HttpResponse:
        """Change the password, clear the requirement, and keep the session active."""
        user = cast('TrustpointUser', self.request.user)
        with transaction.atomic():
            form.save()
            user.must_change_password = False
            user.save(update_fields=['must_change_password'])
            audit.record_account_security_action(user=user, actor=user, action='password_changed')
        update_session_auth_hash(self.request, user)
        messages.success(self.request, gettext('Password changed successfully.'))
        return super().form_valid(form)


class TrustpointProfileView(LoginRequiredMixin, UpdateView[TrustpointUser, TrustpointUserProfileForm]):
    """Dedicated profile page for the current user and their preferences."""

    form_class = TrustpointUserProfileForm
    template_name = 'users/profile.html'
    success_url = '/users/profile/'

    def get_object(self, _queryset: QuerySet[TrustpointUser] | None = None) -> TrustpointUser:
        """Return the requested user when self-editing or managing users."""
        current_user = cast('TrustpointUser', self.request.user)
        target_pk = self.kwargs.get('pk')
        if target_pk is None or str(target_pk) == str(current_user.pk):
            return current_user
        if not current_user.has_perm(AppPermissions.MANAGE_USERS):
            raise PermissionDenied
        target = get_object_or_404(TrustpointUser, pk=target_pk)
        if target.is_superuser and not current_user.is_superuser:
            raise PermissionDenied
        return target

    def get_form_kwargs(self) -> dict[str, Any]:
        """Pass the current user so role/organization fields can be permission-aware."""
        kwargs = super().get_form_kwargs()
        kwargs['user'] = self.request.user
        return kwargs

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        """Add the separate account-security form to the profile page."""
        context = super().get_context_data(**kwargs)
        profile_user = self.object
        context['can_change_password'] = profile_user.pk == self.request.user.pk or self.request.user.has_perm(
            AppPermissions.MANAGE_USERS
        )
        context['can_delete_user'] = context['can_change_password']
        context['can_require_password_change'] = self.request.user.has_perm(AppPermissions.MANAGE_USERS)
        context['can_manage_account_security'] = context['can_change_password'] or self.request.user.has_perm(
            AppPermissions.MANAGE_USERS
        )
        locked_until = profile_user.failed_login_locked_until
        failed_login_blocked = bool(
            profile_user.blocked_by_failed_logins or (locked_until is not None and locked_until > timezone.now())
        )
        context['failed_login_blocked'] = failed_login_blocked
        context['can_unblock_failed_login'] = failed_login_blocked and self.request.user.has_perm(
            AppPermissions.MANAGE_USERS
        )
        context['certificate_authentication_enabled'] = CertificateAuthenticationConfig.objects.filter(
            enabled=True,
        ).exists()
        context['can_revoke_mcp'] = profile_user.pk == self.request.user.pk and profile_user.has_perm(
            AppPermissions.ACCESS_MCP
        )
        return context

    def post(self, request: HttpRequest, *args: Any, **kwargs: Any) -> HttpResponse:
        """Handle either profile preferences or account-security updates."""
        if request.POST.get('form_name') == 'require_password_change':
            self.object = self.get_object()
            if not request.user.has_perm(AppPermissions.MANAGE_USERS):
                raise PermissionDenied
            with transaction.atomic():
                self.object.must_change_password = True
                self.object.save(update_fields=['must_change_password'])
                audit.record_account_security_action(
                    user=self.object,
                    actor=request.user,
                    action='password_change_required',
                )
            messages.success(
                request,
                gettext('The user will be required to change their password at their next login.'),
            )
            return self._redirect_to_profile()

        if request.POST.get('form_name') == 'mcp_revoke':
            self.object = self.get_object()
            if self.object.pk != request.user.pk:
                raise PermissionDenied
            from mcp_api.revocation import revoke_user_access  # noqa: PLC0415 - keeps MCP imports out of user setup

            revoke_user_access(self.object)
            messages.success(
                request,
                gettext('MCP access has been revoked. Clients must be authorized again.'),
            )
            return self._redirect_to_profile()

        if request.POST.get('form_name') == 'unblock_failed_login':
            self.object = self.get_object()
            if not request.user.has_perm(AppPermissions.MANAGE_USERS):
                raise PermissionDenied
            locked_until = self.object.failed_login_locked_until
            if self.object.blocked_by_failed_logins or (locked_until is not None and locked_until > timezone.now()):
                with transaction.atomic():
                    self.object.is_active = True
                    self.object.failed_login_attempts = 0
                    self.object.blocked_by_failed_logins = False
                    self.object.failed_login_locked_until = None
                    self.object.save(
                        update_fields=[
                            'is_active',
                            'failed_login_attempts',
                            'blocked_by_failed_logins',
                            'failed_login_locked_until',
                        ],
                    )
                    resolve_operational_issue(f'ACCOUNT_LOCKED_{self.object.pk}')
                messages.success(request, gettext('The user has been unblocked and can log in again.'))
            return self._redirect_to_profile()

        return super().post(request, *args, **kwargs)

    @transaction.atomic
    def form_valid(self, form: TrustpointUserProfileForm) -> HttpResponse:
        """Persist the user and apply the chosen language/timezone immediately."""
        role_changed = 'role' in form.changed_data
        if role_changed:
            lock_admin_role()
        original_user = TrustpointUser.objects.get(pk=form.instance.pk)
        if (
            role_changed
            and form.cleaned_data['role'].pk != original_user.role_id
            and oidc.protects_local_emergency_account(original_user)
        ):
            form.add_error('role', _('Cannot change the role of the local emergency account.'))
            return self.form_invalid(form)
        if is_last_admin_user(original_user, lock=True) and form.cleaned_data['role'].name != BuiltinRole.ADMIN:
            form.add_error('role', _('At least one active administrator must remain.'))
            return self.form_invalid(form)
        self.object = form.save(commit=False)
        self.object.save(update_fields=form.changed_data)
        if role_changed and original_user.role_id != self.object.role_id:
            audit.record_role_changed(
                user=self.object,
                role_before=original_user.role.name if original_user.role_id else '',
                role_after=self.object.role.name if self.object.role_id else '',
                reason='profile_update',
                actor=cast('TrustpointUser', self.request.user),
            )
        user = cast('TrustpointUser', self.request.user)
        translation.activate(user.language)
        timezone.activate(user.timezone)
        if self.object.pk == user.pk:
            return redirect('home:index')
        return self._redirect_to_profile()

    def _redirect_to_profile(self) -> HttpResponse:
        """Return to a named profile route without using the request path."""
        if self.object.pk == self.request.user.pk:
            return redirect('users:profile')
        return redirect('users:user-profile', pk=self.object.pk)


class UserProfileDeleteView(LoginRequiredMixin, DeleteView[TrustpointUser, forms.Form]):
    """Delete the signed-in user's account or a selected account as a user manager."""

    model = TrustpointUser
    template_name = 'users/confirm_account_delete.html'

    def get_object(self, queryset: QuerySet[TrustpointUser] | None = None) -> TrustpointUser:
        """Allow self-deletion and require manage-users permission for another account."""
        current_user = cast('TrustpointUser', self.request.user)
        target_pk = self.kwargs.get('pk')
        if target_pk is None or str(target_pk) == str(current_user.pk):
            return current_user
        if not current_user.has_perm(AppPermissions.MANAGE_USERS):
            raise PermissionDenied
        user_queryset = queryset or TrustpointUser.objects.filter(account_type=TrustpointUser.AccountType.HUMAN)
        target = get_object_or_404(user_queryset, pk=target_pk)
        if target.is_superuser and not current_user.is_superuser:
            raise PermissionDenied
        return target

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        """Identify whether confirmation deletes the signed-in account."""
        context = super().get_context_data(**kwargs)
        context['is_self_delete'] = self.object.pk == self.request.user.pk
        return context

    @transaction.atomic
    def form_valid(self, _form: forms.Form) -> HttpResponse:
        """Delete after confirmation, retaining the final-admin protection."""
        lock_admin_role()
        self.object = self.get_object()
        self.object.refresh_from_db()
        is_self_delete = self.object.pk == self.request.user.pk
        emergency = oidc.protects_local_emergency_account(self.object)
        if emergency or is_last_admin_user(self.object, lock=True):
            message = (
                _('The local emergency account cannot be deleted.')
                if emergency
                else _('The default administrator account cannot be deleted.')
            )
            messages.error(self.request, message)
            if is_self_delete:
                return redirect('users:profile')
            return redirect('users:user-profile', pk=self.object.pk)

        username = self.object.username
        audit_target = copy(self.object)
        self.object.delete()
        audit.record_user_deleted(
            user=audit_target,
            actor=None if is_self_delete else cast('TrustpointUser', self.request.user),
        )
        if is_self_delete:
            logout(self.request)
            messages.success(self.request, _('Your account was deleted.'))
            return redirect('users:login')

        messages.success(self.request, _('User "%(username)s" deleted.') % {'username': username})
        return redirect('users:profile')


class UserProfileMixin(ContextDataMixin, LoginRequiredMixin):
    """Share profile navigation and bind its context to the signed-in user."""

    request: HttpRequest
    context_page_category = 'users'
    context_page_name = 'profile'

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        """Use the authenticated user for the profile's configuration links."""
        context = super().get_context_data(**kwargs)
        context['object'] = self.request.user
        return context


@method_decorator(never_cache, name='dispatch')
class UserProfileCertificateAuthenticationView(UserProfileMixin, LoggerMixin, FormView[UserClientCertificateForm]):
    """List the user's client certificates and download newly generated credentials once."""

    template_name = 'users/profile_certificate_authentication.html'
    form_class = UserClientCertificateForm
    OIDC_REAUTH_MAX_AGE_SECONDS = 300

    def _has_recent_oidc_reauth(self) -> bool:
        timestamp = self.request.session.get(OIDC_REAUTHENTICATED_AT_KEY)
        return (
            isinstance(timestamp, (int, float))
            and not isinstance(timestamp, bool)
            and 0 <= time.time() - timestamp < self.OIDC_REAUTH_MAX_AGE_SECONDS
        )

    def dispatch(self, request: HttpRequest, *args: Any, **kwargs: Any) -> HttpResponseBase:
        """Require a fresh provider confirmation for passwordless OIDC accounts."""
        if not request.user.is_authenticated:
            return super().dispatch(request, *args, **kwargs)
        user = request.user
        if (
            not user.has_usable_password()
            and request.session.get(BACKEND_SESSION_KEY) == OIDC_BACKEND
            and not self._has_recent_oidc_reauth()
        ):
            if request.method == 'GET':
                logout(request)
                request.session[OIDC_REAUTHENTICATION_KEY] = [user.pk, user.oidc_issuer, user.oidc_subject]
                return redirect_to_login(request.get_full_path(), f'{reverse("users:oidc_login")}?renew=1')
            return redirect('users:profile_certificate_authentication')
        return super().dispatch(request, *args, **kwargs)

    def get_form_kwargs(self) -> dict[str, Any]:
        """Bind the new certificate association to the authenticated user only."""
        kwargs = super().get_form_kwargs()
        kwargs['instance'] = UserClientCertificate(user=cast('TrustpointUser', self.request.user))
        kwargs['oidc_reauth_verified'] = (
            self.request.session.get(BACKEND_SESSION_KEY) == OIDC_BACKEND and self._has_recent_oidc_reauth()
        )
        return kwargs

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        """Show only certificates owned by the current user."""
        context = super().get_context_data(**kwargs)
        context['client_certificates'] = (
            UserClientCertificate.objects.filter(
                user=cast('TrustpointUser', self.request.user),
            )
            .select_related('certificate')
            .order_by('identifier')
        )
        context['certificate_authentication_enabled'] = CertificateAuthenticationConfig.objects.filter(
            enabled=True,
        ).exists()
        return context

    @staticmethod
    def _get_issuing_ca() -> CaModel:
        """Lock and validate the enabled management CA inside the creation transaction."""
        issuing_ca = ManagementCAService.get_issuing_ca(lock=True)
        if (
            issuing_ca is None
            or not issuing_ca.is_management_ca
            or issuing_ca.credential is None
            or issuing_ca.ca_certificate_model is None
        ):
            raise ValidationError(_('The management CA is not ready.'))
        if not CertificateAuthenticationConfig.objects.filter(issuing_ca=issuing_ca, enabled=True).exists():
            raise ValidationError(_('Certificate based authentication is not enabled.'))
        if issuing_ca.get_certificate() is None:
            raise ValidationError(_('The management CA has no certificate.'))
        return issuing_ca

    @sensitive_variables()
    def form_valid(self, form: UserClientCertificateForm) -> HttpResponse:
        """Serialize the key in memory and persist only the certificate and its user association."""
        identifier = form.cleaned_data['identifier']
        try:
            with transaction.atomic():
                user = get_object_or_404(TrustpointUser.objects.select_for_update(), pk=self.request.user.pk)
                if UserClientCertificate.objects.filter(user=user, identifier=identifier).exists():
                    form.add_error('identifier', _('You already have a client certificate with this identifier.'))
                    return self.form_invalid(form)
                issuing_ca = self._get_issuing_ca()
                issuing_certificate = issuing_ca.get_certificate()
                certificate, private_key = create_user_client_certificate(
                    user.pk,
                    identifier,
                    issuing_ca=issuing_ca,
                )
                credential = CredentialSerializer(
                    private_key=private_key,
                    certificate=certificate,
                    additional_certificates=[issuing_certificate] if issuing_certificate else [],
                )
                try:
                    pkcs12_data = credential.as_pkcs12(
                        password=form.cleaned_data['p12_password'].encode('utf-8'),
                        friendly_name=identifier.encode('utf-8'),
                    )
                except TypeError as exc:
                    raise ValidationError(str(exc)) from exc
                certificate_model = CertificateModel.save_certificate(certificate)
                association = UserClientCertificate.objects.create(
                    user=user,
                    certificate=certificate_model,
                    identifier=identifier,
                    is_active=True,
                )
                audit.record_account_security_action(
                    user=user,
                    actor=user,
                    action='client_certificate_created',
                    details={
                        'identifier': association.identifier,
                        'fingerprint': certificate_model.sha256_fingerprint,
                    },
                )
        except ValidationError as exc:
            form.add_error(None, exc)
        except IntegrityError:
            if UserClientCertificate.objects.filter(
                user=cast('TrustpointUser', self.request.user),
                identifier=identifier,
            ).exists():
                form.add_error('identifier', _('You already have a client certificate with this identifier.'))
            else:
                self.logger.exception('Failed to create client certificate due to a database integrity error.')
                form.add_error(None, _('The client certificate could not be created.'))
        except (CryptoError, ValueError, RuntimeError):
            self.logger.exception('Failed to create client certificate with the selected management CA.')
            form.add_error(
                None,
                _('The client certificate could not be created. Check the management CA configuration.'),
            )
        else:
            response = FileResponse(
                BytesIO(pkcs12_data),
                as_attachment=True,
                filename=f'trustpoint-client-certificate-{user.pk}-{association.pk}.p12',
                content_type=CredentialFileFormat.PKCS12.mime_type,
            )
            response['Cache-Control'] = 'private, no-store'
            response['X-Content-Type-Options'] = 'nosniff'
            return cast('HttpResponse', response)
        return self.form_invalid(form)


class UserProfileClientCertificateActionView(UserProfileMixin, View):
    """Enable, disable, or delete a certificate belonging to the current user."""

    http_method_names = ('post',)

    def post(self, request: HttpRequest, pk: int, action: str) -> HttpResponse:
        """Apply an explicit action after checking ownership on the server."""
        if action not in {'enable', 'disable', 'delete'}:
            raise Http404
        with transaction.atomic():
            association = get_object_or_404(
                UserClientCertificate.objects.select_for_update(),
                pk=pk,
                user=request.user,
            )
            certificate = association.certificate
            audit.record_account_security_action(
                user=association.user,
                actor=request.user,
                action=f'client_certificate_{action}',
                details={'identifier': association.identifier, 'fingerprint': certificate.sha256_fingerprint},
            )
            if action == 'delete':
                association.delete()
                try:
                    with transaction.atomic():
                        certificate.delete()
                except ProtectedError:
                    # Keep public certificates that are still referenced elsewhere in the PKI.
                    pass
            else:
                association.is_active = action == 'enable'
                association.save(update_fields=['is_active'])
        success_messages = {
            'enable': _('Client certificate enabled.'),
            'disable': _('Client certificate disabled.'),
            'delete': _('Client certificate deleted.'),
        }
        messages.success(request, success_messages[action])
        return redirect('users:profile_certificate_authentication')


class UserProfileDetailsView(UserProfileMixin, UpdateView[TrustpointUser, TrustpointUserDetailsForm]):
    """Allow a user to edit only their own name and email address."""

    form_class = TrustpointUserDetailsForm
    template_name = 'users/profile_form.html'
    success_url = reverse_lazy('users:profile')
    page_title = _('Details')

    def get_object(self, queryset: QuerySet[TrustpointUser] | None = None) -> TrustpointUser:
        """Ignore supplied user IDs and always load the authenticated user."""
        if queryset is None:
            queryset = TrustpointUser.objects.all()
        return get_object_or_404(queryset, pk=self.request.user.pk)

    def form_valid(self, form: TrustpointUserDetailsForm) -> HttpResponse:
        """Save the current user's personal details."""
        self.object = form.save(commit=False)
        self.object.save(update_fields=set(form.changed_data))
        messages.success(self.request, _('Your details have been saved.'))
        return redirect(self.get_success_url())


class UserProfileRoleView(UserProfileMixin, TemplateView):
    """Show the current user's assigned role and organization without allowing self-promotion."""

    template_name = 'users/profile_role.html'


class UserProfilePasswordChangeView(UserProfileMixin, PasswordChangeView):
    """Change only the signed-in user's password, requiring their current password."""

    form_class = TrustpointPasswordChangeForm
    page_title = _('Change Password')
    template_name = 'users/profile_form.html'
    success_url = reverse_lazy('users:profile')

    def get_form(self, form_class: type[PasswordChangeForm] | None = None) -> PasswordChangeForm:
        """Hide password requirements help text to match the original form."""
        form = super().get_form(form_class)
        form.fields['new_password1'].help_text = ''
        return form

    def form_valid(self, form: PasswordChangeForm) -> HttpResponse:
        """Save the password and keep the current session authenticated."""
        user = cast('TrustpointUser', self.request.user)
        with transaction.atomic():
            response = super().form_valid(form)
            audit.record_account_security_action(user=user, actor=user, action='password_changed')
        messages.success(self.request, _('Your password has been changed.'))
        return response


class ManagedUserPasswordChangeView(UserProfileMixin, FormView[TrustpointPasswordSetForm]):
    """Allow user managers to set a non-administrator human user's password."""

    template_name = 'users/profile_form.html'
    form_class = TrustpointPasswordSetForm
    page_title = _('Change Password')
    target_user: TrustpointUser

    def dispatch(self, request: HttpRequest, *args: Any, **kwargs: Any) -> HttpResponseBase:
        """Require user-management permission before loading the target account."""
        if not request.user.is_authenticated:
            return self.handle_no_permission()
        if not request.user.has_perm(AppPermissions.MANAGE_USERS):
            raise PermissionDenied
        if not request.user.is_superuser and self.get_target_user().is_superuser:
            # Resetting an administrator's password would be equivalent to becoming that administrator.
            raise PermissionDenied
        return super().dispatch(request, *args, **kwargs)

    def get_target_user(self) -> TrustpointUser:
        """Load only a human account as the password-reset target."""
        if not hasattr(self, 'target_user'):
            self.target_user = get_object_or_404(
                TrustpointUser.objects.filter(account_type=TrustpointUser.AccountType.HUMAN),
                pk=self.kwargs['pk'],
            )
        return self.target_user

    def get_form_kwargs(self) -> dict[str, Any]:
        """Bind the set-password form to the selected target account."""
        kwargs = super().get_form_kwargs()
        kwargs['user'] = self.get_target_user()
        return kwargs

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        """Show the selected user in the shared profile form layout."""
        context = super().get_context_data(**kwargs)
        context['object'] = self.get_target_user()
        return context

    def form_valid(self, form: TrustpointPasswordSetForm) -> HttpResponse:
        """Save the new password and return to the target user's profile."""
        target_user = self.get_target_user()
        with transaction.atomic():
            form.save()
            audit.record_account_security_action(
                user=target_user,
                actor=self.request.user,
                action='password_reset',
            )
        messages.success(
            self.request,
            _('Password for %(username)s changed.') % {'username': target_user.username},
        )
        return redirect('users:user-profile', pk=target_user.pk)


class UserProfileResetOTPView(UserProfileMixin, FormView[UserOTPResetForm]):
    """Reset only the signed-in user's authenticator after re-authentication."""

    form_class = UserOTPResetForm
    template_name = 'users/profile_reset_otp.html'
    success_url = reverse_lazy('users:profile')

    def form_valid(self, form: UserOTPResetForm) -> HttpResponse:
        """Verify the password and/or OTP under row locks before removing the authenticator."""
        password = str(form.cleaned_data.get('current_password') or '')
        token = str(form.cleaned_data.get('otp_token') or '')
        errors: dict[str, str] = {}
        with transaction.atomic():
            user = get_object_or_404(TrustpointUser.objects.select_for_update(), pk=self.request.user.pk)
            device = UserOTPDevice.objects.select_for_update().filter(user=user).first()
            has_password = user.has_usable_password()
            if has_password and not user.check_password(password):
                errors['current_password'] = str(_('The current password is not correct.'))
            elif has_password and not PasswordPolicy.is_otp_required():
                pass
            elif not token or device is None or not device.confirmed or not device.verify_token(token):
                errors['otp_token'] = str(_('Enter a valid authenticator code.'))
            if errors:
                audit.record_account_security_action(
                    user=user,
                    actor=user,
                    action='otp_reset_failed',
                    details={'reason': next(iter(errors))},
                )
            elif device is not None:
                device.delete()
                audit.record_account_security_action(user=user, actor=user, action='otp_reset')
        if errors:
            for field, message in errors.items():
                form.add_error(field, message)
            return self.form_invalid(form)
        messages.success(self.request, _('Your authenticator has been reset. Set it up again when signing in.'))
        return super().form_valid(form)


SSO_REQUIRED_MESSAGE = _(
    'Administrators must sign in with single sign-on. Use the local emergency account only '
    'when single sign-on is unavailable.'
)


class TrustpointLoginView(LoginView):
    """Login view for the trustpoint application."""

    http_method_names = ('get', 'post')

    def form_valid(self, form: AuthenticationForm) -> HttpResponse:
        """Finish password login only when the configured OTP requirement is satisfied."""
        user = form.get_user()
        if user.account_type != 'HUMAN':
            form.add_error(None, _('Service accounts cannot sign in to the web interface.'))
            return self.form_invalid(form)
        if not oidc.local_login_allowed(user):
            audit.record_local_sign_in_blocked(user=user)
            form.add_error(None, SSO_REQUIRED_MESSAGE)
            return self.form_invalid(form)
        if PasswordPolicy.is_otp_required():
            return begin_otp_login(self.request, user, self.get_success_url())
        self.request.session.pop(PENDING_OTP_SESSION_KEY, None)
        self.request.session.pop(DEVICE_ID_SESSION_KEY, None)
        return super().form_valid(form)

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        """Add context about initial bootstrap login if applicable."""
        context = super().get_context_data(**kwargs)
        context['certificate_login_error'] = self.request.session.pop(CERTIFICATE_LOGIN_ERROR_SESSION_KEY, None)
        context['oidc_login'] = OidcAuthenticationConfig.enabled_configs().exists()

        username = getattr(settings, 'TRUSTPOINT_BOOTSTRAP_USERNAME', 'admin')
        user_model = get_user_model()

        try:
            setup_completed = SetupWizardCompletedModel.setup_wizard_completed()
            if not setup_completed:
                bootstrap_user = user_model.objects.get(username=username)
                if bootstrap_user.last_login is None:
                    context['show_bootstrap_hint'] = True
                    context['bootstrap_username'] = username
        except (user_model.DoesNotExist, DatabaseError):
            pass

        return context

    def get(self, request: HttpRequest, *args: Any, **kwargs: Any) -> HttpResponse:
        """Redirects to the appropriate startup wizard section if the setup wizard is not completed.

        Args:
            request: The django request object.
            *args: All positional arguments are passed to super().get().
            **kwargs: All keyword arguments are passed to super().get().

        Returns:
            The HttpResponse object, which may be a redirect.
        """
        self.request.session.pop(PENDING_OTP_SESSION_KEY, None)
        if not request.session.pop(OIDC_ERROR_SESSION_KEY, False):
            for _message in messages.get_messages(request):
                pass

        return super().get(request, *args, **kwargs)

    def post(self, request: HttpRequest, *args: Any, **kwargs: Any) -> HttpResponse:
        """Redirects to the appropriate startup wizard section if the setup wizard is not completed.

        Args:
            request: The django request object.
            *args: All positional arguments are passed to super().post().
            **kwargs: All keyword arguments are passed to super().post().

        Returns:
            The HttpResponse object, which may be a redirect.
        """
        self.request.session.pop(PENDING_OTP_SESSION_KEY, None)
        if not request.session.pop(OIDC_ERROR_SESSION_KEY, False):
            for _message in messages.get_messages(request):
                pass

        return super().post(request, *args, **kwargs)

    def form_invalid(self, form: AuthenticationForm) -> HttpResponse:
        """Point at single sign-on without revealing which usernames are administrators."""
        if oidc.sso_required_for_administrators():
            form.add_error(None, SSO_REQUIRED_MESSAGE)
        return super().form_invalid(form)


PENDING_OTP_SESSION_KEY = 'pending_password_otp'
OTP_LOGIN_TIMEOUT = 300


class OTPTokenForm(forms.Form):
    """Accept an authenticator code or a single-use recovery code."""

    token = forms.CharField(
        label=_('Verification code'),
        max_length=MAX_TOKEN_LENGTH,
        widget=forms.TextInput(attrs={'autocomplete': 'one-time-code', 'autofocus': True}),
    )


@sensitive_variables()
def begin_otp_login(request: HttpRequest, user: TrustpointUser, next_url: str) -> HttpResponse:
    """Keep password proof in a short-lived anonymous session until OTP succeeds."""
    with transaction.atomic():
        current_user = TrustpointUser.objects.select_for_update().get(pk=user.pk)
        if (
            not current_user.is_active
            or current_user.account_type != 'HUMAN'
            or not constant_time_compare(current_user.get_session_auth_hash(), user.get_session_auth_hash())
        ):
            return redirect('users:login')
        device, created = UserOTPDevice.objects.select_for_update().get_or_create(user=current_user)
        if not created and not device.confirmed:
            # A new password login supersedes abandoned enrollment, without resetting throttling.
            device.key = new_otp_key()
            device.last_t = -1
            device.save(update_fields=['key', 'last_t'])
        rejected_certificate = request.session.get(REJECTED_CERTIFICATE_SESSION_KEY)
        request.session.flush()
        if rejected_certificate:
            request.session[REJECTED_CERTIFICATE_SESSION_KEY] = rejected_certificate
        request.session[PENDING_OTP_SESSION_KEY] = {
            'user_id': user.pk,
            'backend': user.backend,
            'auth_hash': user.get_session_auth_hash(),
            'issued_at': time.time(),
            'next': next_url,
            'device_id': device.pk,
            'key_hash': hashlib.sha256(device.key.encode('ascii')).hexdigest(),
            'enrolling': not device.confirmed,
        }
    return redirect('users:otp')


@method_decorator(never_cache, name='dispatch')
@method_decorator(csrf_protect, name='dispatch')
@method_decorator(sensitive_post_parameters('token'), name='dispatch')
class OTPLoginView(FormView[OTPTokenForm]):
    """Confirm a new authenticator or verify an existing one before logging in."""

    form_class = OTPTokenForm
    template_name = 'users/otp.html'
    http_method_names = ('get', 'post')
    pending: dict[str, Any]
    user: TrustpointUser
    device: UserOTPDevice

    @sensitive_variables()
    def dispatch(self, request: HttpRequest, *args: Any, **kwargs: Any) -> HttpResponse:
        """Validate password proof and lock the user and device for the entire OTP operation."""
        pending = request.session.get(PENDING_OTP_SESSION_KEY)
        if not isinstance(pending, dict):
            return self.restart_login()
        self.pending = pending
        if (
            not PasswordPolicy.is_otp_required()
            or not self.pending
            or not 0 <= time.time() - self.pending['issued_at'] < OTP_LOGIN_TIMEOUT
            or self.pending['backend'] not in settings.AUTHENTICATION_BACKENDS
        ):
            return self.restart_login()
        with transaction.atomic():
            user = (
                TrustpointUser.objects.select_for_update()
                .filter(
                    pk=self.pending['user_id'],
                    is_active=True,
                    account_type='HUMAN',
                )
                .first()
            )
            if user is None or not constant_time_compare(
                user.get_session_auth_hash(),
                self.pending['auth_hash'],
            ):
                return self.restart_login()
            self.user = user
            self.device = (
                UserOTPDevice.objects.select_for_update()
                .filter(
                    pk=self.pending['device_id'],
                    user=self.user,
                    confirmed=not self.pending['enrolling'],
                )
                .first()
            )
            if self.device is None or not constant_time_compare(
                hashlib.sha256(self.device.key.encode('ascii')).hexdigest(),
                self.pending['key_hash'],
            ):
                return self.restart_login()
            return cast('HttpResponse', super().dispatch(request, *args, **kwargs))

    def restart_login(self) -> HttpResponse:
        """Discard expired or superseded password proof."""
        self.request.session.pop(PENDING_OTP_SESSION_KEY, None)
        return cast('HttpResponse', redirect('users:login'))

    @sensitive_variables()
    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        """Create a QR code only for the current password-verified enrollment session."""
        context = super().get_context_data(**kwargs)
        context['enrolling'] = self.pending['enrolling']
        if self.pending['enrolling']:
            label = quote(f'Trustpoint:{self.user.get_username()}', safe='')
            params = urlencode(
                {
                    'secret': base64.b32encode(bytes.fromhex(self.device.key)).decode('ascii'),
                    'issuer': 'Trustpoint',
                    'algorithm': 'SHA1',
                    'digits': 6,
                    'period': 30,
                }
            )
            image = BytesIO()
            write_qrcode_image(f'otpauth://totp/{label}?{params}', image)
            context['qr_code_url'] = 'data:image/svg+xml;base64,' + base64.b64encode(image.getvalue()).decode('ascii')
        return context

    @sensitive_variables()
    def form_valid(self, form: OTPTokenForm) -> HttpResponse:
        """Consume the code, confirm enrollment if needed, and establish the authenticated session."""
        if not oidc.local_login_allowed(self.user):
            self.request.session.pop(PENDING_OTP_SESSION_KEY, None)
            audit.record_local_sign_in_blocked(user=self.user)
            messages.error(self.request, SSO_REQUIRED_MESSAGE)
            return cast('HttpResponse', redirect('users:login'))
        if not self.device.verify_token(form.cleaned_data['token']):
            emit_login_failed(username=self.user.get_username(), user=self.user, request=self.request)
            form.add_error('token', _('Invalid or already used code. Wait briefly, then try a new code.'))
            return self.form_invalid(form)

        recovery_codes = None
        if self.pending['enrolling']:
            self.device.confirmed = True
            self.device.save(update_fields=['confirmed'])
            recovery_codes = self.device.generate_recovery_codes()

        next_url = self.pending['next']
        if not url_has_allowed_host_and_scheme(
            next_url,
            allowed_hosts={self.request.get_host()},
            require_https=self.request.is_secure(),
        ):
            next_url = resolve_url(settings.LOGIN_REDIRECT_URL)
        self.request.session.pop(PENDING_OTP_SESSION_KEY, None)
        login(self.request, self.user, backend=self.pending['backend'])
        otp_login(self.request, self.device)
        if recovery_codes is not None:
            # Render once: plaintext recovery codes are never stored in the session or database.
            return render(
                self.request,
                'users/otp_recovery_codes.html',
                {
                    'recovery_codes': recovery_codes,
                    'next_url': next_url,
                },
            )
        return redirect(next_url)
