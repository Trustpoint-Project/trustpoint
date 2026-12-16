# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Views for the User Management section of the management app."""

from typing import Any, cast

from django.contrib import messages
from django.contrib.auth import get_user_model, update_session_auth_hash
from django.contrib.auth.forms import PasswordChangeForm
from django.contrib.auth.mixins import LoginRequiredMixin
from django.contrib.auth.models import Group
from django.contrib.auth.views import PasswordChangeView
from django.core.exceptions import PermissionDenied
from django.db import IntegrityError, transaction
from django.db.models import QuerySet
from django.forms import BaseModelForm
from django.http import HttpRequest, HttpResponse, HttpResponseRedirect
from django.shortcuts import get_object_or_404
from django.urls import reverse, reverse_lazy
from django.utils import timezone
from django.utils.translation import gettext_lazy as _
from django.views import View
from django.views.generic.detail import DetailView
from django.views.generic.edit import CreateView, DeleteView, UpdateView
from django.views.generic.list import ListView
from drf_spectacular.utils import extend_schema
from rest_framework import status, viewsets
from rest_framework.request import Request
from rest_framework.response import Response

from management.permissions import IsSuperUser
from management.serializer.user import UserSerializer
from trustpoint.logger import LoggerMixin
from trustpoint.settings import UIConfig
from trustpoint.views.base import ContextDataMixin, SortableTableMixin, SuperuserRequiredMixin
from users import audit, oidc
from users.form import (
    TrustpointUserCreationForm,
    TrustpointUserRoleForm,
    TrustpointUserSetPasswordForm,
    TrustpointUserSsoLinkForm,
)
from users.models import BuiltinRole, TrustpointUser, UserOTPDevice, is_last_admin_user, lock_admin_role
from users.oidc_sessions import revoke_user_sessions
from users.permissions import AppPermissions


def _reset_user_otp(user: TrustpointUser) -> None:
    """Delete the authenticator and recovery codes while the caller holds the user row lock."""
    device = UserOTPDevice.objects.select_for_update().filter(user=user).first()
    if device is not None:
        device.delete()


def _role_name_for_value(value: object) -> str:
    """Resolve a submitted role id to its display name for audit details."""
    if value is None:
        return ''
    try:
        role_name = Group.objects.filter(pk=str(value)).values_list('name', flat=True).first()
    except (TypeError, ValueError):
        role_name = None
    return role_name or str(value)


class UserContextMixin(ContextDataMixin):
    """Mixin which adds context_data for the User Management -> Management page."""

    context_page_category = 'management'
    context_page_name = 'user_management'


class UserTableView(
    UserContextMixin,
    LoggerMixin,
    SuperuserRequiredMixin,
    SortableTableMixin[TrustpointUser],
    ListView[TrustpointUser],
):
    """List view displaying all Trustpoint users in a sortable table."""

    model = TrustpointUser
    template_name = 'management/users/user_management.html'
    context_object_name = 'users'
    default_sort_param = 'username'
    paginate_by = UIConfig.paginate_by

    def get_queryset(self) -> QuerySet[TrustpointUser]:
        """Return human users only."""
        return TrustpointUser.objects.filter(account_type=TrustpointUser.AccountType.HUMAN).order_by('username')


class UserCreateView(
    UserContextMixin,
    LoggerMixin,
    SuperuserRequiredMixin,
    CreateView[TrustpointUser, BaseModelForm[TrustpointUser]],
):
    """View for creating a new TrustpointUser."""

    model = TrustpointUser
    form_class = TrustpointUserCreationForm
    template_name = 'management/users/user_add.html'
    success_url = reverse_lazy('management:user_management')

    def form_valid(self, form: BaseModelForm[TrustpointUser]) -> HttpResponse:
        """Save the new user and show a success message.

        Args:
            form: The validated creation form.

        Returns:
            Redirect to the user management list.
        """
        if not self.request.user.has_perm(AppPermissions.MANAGE_USERS):
            raise PermissionDenied
        actor = self.request.user if self.request.user.is_authenticated else None
        with transaction.atomic():
            response = super().form_valid(form)
            if self.object is not None:
                audit.record_user_created(user=self.object, actor=actor)
        username = self.object.username if self.object else ''
        messages.success(
            self.request,
            _('User "%(username)s" created successfully.') % {'username': username},
        )
        return response


class UserDeleteView(
    UserContextMixin,
    LoggerMixin,
    SuperuserRequiredMixin,
    DeleteView[TrustpointUser, Any],
):
    """View for deleting a TrustpointUser.

    Refuses to delete the last remaining admin account to prevent lock-out.
    """

    model: type[TrustpointUser] = TrustpointUser
    template_name = 'management/users/user_confirm_delete.html'
    success_url = reverse_lazy('management:user_management')

    @transaction.atomic
    def form_valid(self, form: Any) -> HttpResponse:
        """Delete the user unless they are the last admin.

        Overrides ``form_valid`` because Django 5+ ``DeleteView`` no longer
        calls ``delete()`` — it uses the form-based flow instead.

        Args:
            form: The deletion confirmation form.

        Returns:
            Redirect to the user management list on success, or back to the
            list with an error message if the last admin would be removed.
        """
        if not self.request.user.has_perm(AppPermissions.MANAGE_USERS):
            raise PermissionDenied

        lock_admin_role()
        self.object = self.get_object()

        if oidc.protects_local_emergency_account(self.object):
            messages.error(
                self.request,
                _('Cannot delete "%(username)s": it is the local emergency account.')
                % {'username': self.object.username},
            )
            return HttpResponseRedirect(self.success_url)

        if is_last_admin_user(self.object, lock=True):
            messages.error(
                self.request,
                _('Cannot delete "%(username)s": at least one admin must remain.') % {'username': self.object.username},
            )
            return HttpResponseRedirect(self.success_url)

        messages.success(
            self.request,
            _('User "%(username)s" deleted successfully.') % {'username': self.object.username},
        )
        actor = self.request.user if self.request.user.is_authenticated else None
        deleted_user = self.object
        deleted_snapshot = type(deleted_user).objects.get(pk=deleted_user.pk)
        response = super().form_valid(form)
        audit.record_user_deleted(user=deleted_snapshot, actor=actor)
        return response


class UserConfigurationMixin(UserContextMixin, LoginRequiredMixin, SuperuserRequiredMixin):
    """Share access rules and navigation for configuring a human user."""

    model = TrustpointUser
    object: TrustpointUser

    def get_user_queryset(self) -> QuerySet[TrustpointUser]:
        """Return human users available to configuration views."""
        return TrustpointUser.objects.filter(account_type=TrustpointUser.AccountType.HUMAN)

    def get_queryset(self) -> QuerySet[TrustpointUser]:
        """Restrict object lookups to human user accounts."""
        return self.get_user_queryset()

    def get_success_url(self) -> str:
        """Return to the selected user's configuration page after saving."""
        return reverse('management:configure_user', kwargs={'pk': self.object.pk})


class UserConfigureView(UserConfigurationMixin, DetailView[TrustpointUser]):
    """Select which part of a user's configuration to edit."""

    template_name = 'management/user_configure.html'


class UserDetailsView(UserConfigurationMixin, UpdateView[TrustpointUser, BaseModelForm[TrustpointUser]]):
    """Edit the user's name, email address, and identity link."""

    form_class = TrustpointUserSsoLinkForm
    template_name = 'management/user_edit.html'
    page_title = _('Details')

    def form_valid(self, form: BaseModelForm[TrustpointUser]) -> HttpResponse:
        """Save personal details for an authorized administrator."""
        if not self.request.user.has_perm(AppPermissions.MANAGE_USERS):
            raise PermissionDenied
        actor = cast('TrustpointUser', self.request.user)
        self.object = form.save(commit=False)
        update_fields = set(form.changed_data)
        if 'oidc_subject' in update_fields:
            # The issuer is updated by form validation, not a form field.
            update_fields.add('oidc_issuer')
        try:
            with transaction.atomic():
                persisted = None
                if 'oidc_subject' in update_fields:
                    persisted = (
                        TrustpointUser.objects.select_for_update()
                        .only('oidc_issuer', 'oidc_subject')
                        .get(pk=self.object.pk)
                    )
                self.object.save(update_fields=update_fields)
                if persisted is not None and (persisted.oidc_issuer, persisted.oidc_subject) != (
                    self.object.oidc_issuer,
                    self.object.oidc_subject,
                ):
                    revoke_user_sessions(self.object, actor=actor, reason='identity_link_changed')
                    audit.record_identity_link_changed(
                        actor=actor,
                        user=self.object,
                        issuer_before=persisted.oidc_issuer,
                        subject_before=persisted.oidc_subject,
                        issuer_after=self.object.oidc_issuer,
                        subject_after=self.object.oidc_subject,
                    )
        except IntegrityError:
            if 'oidc_subject' not in update_fields:
                raise
            # The form check is not atomic; the database constraint is the backstop.
            form.add_error('oidc_subject', _('This subject is already linked to another account.'))
            return self.form_invalid(form)
        messages.success(self.request, _('User details saved.'))
        return HttpResponseRedirect(self.get_success_url())


class UserChangeRoleView(
    UserConfigurationMixin,
    LoggerMixin,
    UpdateView[TrustpointUser, BaseModelForm[TrustpointUser]],
):
    """View for changing the role of an existing TrustpointUser.

    Refuses to downgrade the last remaining admin account.
    """

    form_class = TrustpointUserRoleForm
    template_name = 'management/users/user_change_role.html'
    success_url = reverse_lazy('management:user_management')
    page_title = _('Roles & Organization')

    @transaction.atomic
    def form_valid(self, form: BaseModelForm[TrustpointUser]) -> HttpResponse:
        """Save the role change unless it would remove the last admin.

        Raises:
            PermissionDenied: If the current user does not have permission to manage users.

        Args:
            form: The validated role form.

        Returns:
            Redirect to the user's configuration page on success, or re-render the
            form with an error message if the last admin would be downgraded.
        """
        if not self.request.user.has_perm(AppPermissions.MANAGE_ROLES):
            raise PermissionDenied
        actor = self.request.user if self.request.user.is_authenticated else None
        lock_admin_role()
        user: TrustpointUser = self.get_object()
        role_before = user.role.name
        new_role = form.cleaned_data['role']
        role_after = new_role.name
        role_changed = new_role.pk != user.role_id

        if role_changed and oidc.protects_local_emergency_account(user):
            audit.record_role_changed(
                user=user,
                role_before=role_before,
                role_after=role_after,
                reason='administrator',
                actor=actor,
                blocked=True,
            )
            messages.error(
                self.request,
                _('Cannot change role of "%(username)s": it is the local emergency account.')
                % {'username': user.username},
            )
            return self.render_to_response(self.get_context_data(form=form))

        if is_last_admin_user(user, lock=True) and new_role.name != BuiltinRole.ADMIN:
            audit.record_role_changed(
                user=user,
                role_before=role_before,
                role_after=role_after,
                reason='administrator',
                actor=actor,
                blocked=True,
            )
            messages.error(
                self.request,
                _('Cannot change role of "%(username)s": at least one admin must remain.')
                % {'username': user.username},
            )
            return self.render_to_response(self.get_context_data(form=form))

        self.object = form.save(commit=False)
        self.object.save(update_fields=['role', 'organization'])
        if role_changed:
            audit.record_role_changed(
                user=self.object,
                role_before=role_before,
                role_after=role_after,
                reason='administrator',
                actor=actor,
            )
        messages.success(
            self.request,
            _('Role and organization of "%(username)s" saved.') % {'username': user.username},
        )
        return HttpResponseRedirect(self.get_success_url())


class UserChangePasswordView(UserConfigurationMixin, PasswordChangeView):
    """Allow an administrator to set a password using the configured password policy."""

    form_class = cast('type[PasswordChangeForm]', TrustpointUserSetPasswordForm)
    template_name = 'management/user_edit.html'
    page_title = _('Change Password')

    def get_form(self, form_class: type[PasswordChangeForm] | None = None) -> PasswordChangeForm:
        """Hide password requirements help text."""
        form = super().get_form(form_class)
        form.fields['new_password1'].help_text = ''
        return form

    def get_form_kwargs(self) -> dict[str, Any]:
        """Pass the selected user to Django's password-setting form."""
        kwargs = super().get_form_kwargs()
        self.object = get_object_or_404(self.get_user_queryset(), pk=self.kwargs['pk'])
        kwargs['user'] = self.object
        return kwargs

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        """Show the selected user in the shared form layout."""
        context = super().get_context_data(**kwargs)
        context['object'] = self.object
        return context

    def form_valid(self, form: PasswordChangeForm) -> HttpResponse:
        """Save the password and optional authenticator reset in one transaction."""
        if not self.request.user.has_perm(AppPermissions.MANAGE_USERS):
            raise PermissionDenied
        with transaction.atomic():
            form.user = get_object_or_404(self.get_user_queryset().select_for_update(), pk=self.object.pk)
            user = form.save()
            if form.cleaned_data['reset_otp']:
                _reset_user_otp(user)
            audit.record_account_security_action(
                user=user,
                actor=self.request.user,
                action='password_reset',
                details={'otp_reset': bool(form.cleaned_data['reset_otp'])},
            )
        if user.pk == self.request.user.pk:
            update_session_auth_hash(self.request, user)
        if form.cleaned_data['reset_otp']:
            messages.success(self.request, _('Password changed and authenticator reset successfully.'))
        else:
            messages.success(self.request, _('Password changed successfully.'))
        return HttpResponseRedirect(self.get_success_url())


class UserResetOTPView(UserConfigurationMixin, View):
    """Allow an administrator to reset a human user's authenticator without changing their password."""

    http_method_names = ('post',)

    def post(self, request: HttpRequest, *_args: Any, **_kwargs: Any) -> HttpResponse:
        """Remove the authenticator and recovery codes after checking management permissions."""
        if not request.user.has_perm(AppPermissions.MANAGE_USERS):
            raise PermissionDenied
        with transaction.atomic():
            self.object = get_object_or_404(self.get_user_queryset().select_for_update(), pk=self.kwargs['pk'])
            _reset_user_otp(self.object)
            audit.record_account_security_action(user=self.object, actor=request.user, action='otp_reset')
        messages.success(request, _('Authenticator reset. The user will need to set it up again when signing in.'))
        return HttpResponseRedirect(self.get_success_url())


class UserEnableView(UserConfigurationMixin, View):
    """Allow an administrator to re-enable a human account."""

    http_method_names = ('post',)

    def post(self, request: HttpRequest, *_args: Any, **_kwargs: Any) -> HttpResponse:
        """Enable the account unless it is already active."""
        if not request.user.has_perm(AppPermissions.MANAGE_USERS):
            raise PermissionDenied
        actor = cast('TrustpointUser', request.user)
        with transaction.atomic():
            self.object = get_object_or_404(self.get_user_queryset().select_for_update(), pk=self.kwargs['pk'])
            if self.object.is_active:
                messages.info(request, _('The user is already active.'))
            else:
                from mcp_api.revocation import revoke_user_access  # noqa: PLC0415 - keeps MCP imports out of user setup

                self.object.is_active = True
                self.object.api_token_version += 1
                self.object.oidc_lifecycle_observed_at = timezone.now()
                self.object.save(
                    update_fields=['is_active', 'api_token_version', 'oidc_lifecycle_observed_at'],
                )
                if self.object.oidc_subject:
                    revoke_user_sessions(self.object, actor=actor, reason='account_enabled')
                revoke_user_access(self.object, self_service=False, actor=actor)
                audit.record_account_state_changed(
                    user=self.object,
                    enabled=True,
                    actor=actor,
                    reason='administrator',
                )
                messages.success(
                    request,
                    _('User "%(username)s" enabled.') % {'username': self.object.username},
                )
        return HttpResponseRedirect(self.get_success_url())


class UserRevokeOidcSessionsView(UserConfigurationMixin, View):
    """Allow an administrator to end a human user's active SSO sessions."""

    http_method_names = ('post',)

    def post(self, request: HttpRequest, *_args: Any, **_kwargs: Any) -> HttpResponse:
        """Revoke browser access and pending SSO attempts for this account."""
        if not request.user.has_perm(AppPermissions.MANAGE_USERS):
            raise PermissionDenied
        actor = cast('TrustpointUser', request.user)
        with transaction.atomic():
            self.object = get_object_or_404(self.get_user_queryset().select_for_update(), pk=self.kwargs['pk'])
            revoke_user_sessions(self.object, actor=actor, reason='administrator')
        messages.success(request, _('Single sign-on sessions revoked for this user.'))
        return HttpResponseRedirect(self.get_success_url())


@extend_schema(tags=['User Management'])
class UserViewSet(viewsets.ModelViewSet[TrustpointUser]):
    """API view for user."""

    queryset = get_user_model().objects.all()
    serializer_class = UserSerializer
    permission_classes = (IsSuperUser,)

    @transaction.atomic
    def perform_create(self, serializer: Any) -> None:
        """Create the user and record the creation atomically."""
        user = serializer.save()
        actor = self.request.user if self.request.user.is_authenticated else None
        audit.record_user_created(user=user, actor=actor)

    @transaction.atomic
    def destroy(self, request: Request, *args: Any, **kwargs: Any) -> Response:
        """Delete the user unless they are the last remaining admin.

        Raises:
            PermissionDenied: If the current user does not have permission to manage users.
        """
        if not request.user.has_perm(AppPermissions.MANAGE_USERS):
            raise PermissionDenied
        lock_admin_role()
        instance = self.get_object()
        if oidc.protects_local_emergency_account(instance):
            return Response(
                {'detail': 'Cannot delete the local emergency account while single sign-on is required.'},
                status=status.HTTP_400_BAD_REQUEST,
            )
        if is_last_admin_user(instance, lock=True):
            return Response(
                {'detail': 'Cannot delete this user: at least one admin must remain.'},
                status=status.HTTP_400_BAD_REQUEST,
            )
        snapshot = TrustpointUser.objects.get(pk=instance.pk)
        response = super().destroy(request, *args, **kwargs)
        actor = request.user if request.user.is_authenticated else None
        audit.record_user_deleted(user=snapshot, actor=actor)
        return response

    @transaction.atomic
    def update(self, request: Request, *args: Any, **kwargs: Any) -> Response:
        """Update the user, refusing to change the role of the last remaining admin.

        Raises:
            PermissionDenied: If the current user does not have permission to manage users.
        """
        if not request.user.has_perm(AppPermissions.MANAGE_USERS):
            raise PermissionDenied
        actor = request.user if request.user.is_authenticated else None
        lock_admin_role()
        instance = self.get_object()
        role_before = instance.role.name
        new_role = request.data.get('role') if isinstance(request.data, dict) else None
        role_after = _role_name_for_value(new_role)
        role_change_requested = new_role is not None and str(new_role) != str(instance.role_id)
        if role_change_requested and oidc.protects_local_emergency_account(instance):
            audit.record_role_changed(
                user=instance,
                role_before=role_before,
                role_after=role_after,
                reason='administrator',
                actor=actor,
                blocked=True,
            )
            return Response(
                {'detail': 'Cannot change the role of the local emergency account while single sign-on is required.'},
                status=status.HTTP_400_BAD_REQUEST,
            )
        if is_last_admin_user(instance, lock=True) and role_change_requested:
            audit.record_role_changed(
                user=instance,
                role_before=role_before,
                role_after=role_after,
                reason='administrator',
                actor=actor,
                blocked=True,
            )
            return Response(
                {'detail': 'Cannot change role of this user: at least one admin must remain.'},
                status=status.HTTP_400_BAD_REQUEST,
            )
        response = super().update(request, *args, **kwargs)
        instance.refresh_from_db()
        if instance.role.name != role_before:
            audit.record_role_changed(
                user=instance,
                role_before=role_before,
                role_after=instance.role.name,
                reason='administrator',
                actor=actor,
            )
        return response
