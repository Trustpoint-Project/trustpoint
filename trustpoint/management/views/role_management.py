# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Views for the Role Management section of the management app.

Provides CRUD operations for Django ``Group`` instances (used as roles)
and their associated permissions.  Only the Admin group is protected and
cannot be deleted or renamed.
"""

from typing import Any

from django.contrib import messages
from django.contrib.auth.models import Group, Permission
from django.core.exceptions import PermissionDenied
from django.db import transaction
from django.forms import BaseModelForm
from django.http import HttpRequest, HttpResponse, HttpResponseRedirect
from django.urls import reverse_lazy
from django.utils.translation import gettext_lazy as _
from django.views.generic.edit import CreateView, DeleteView, UpdateView
from django.views.generic.list import ListView
from drf_spectacular.utils import extend_schema
from rest_framework import status, viewsets
from rest_framework.decorators import action
from rest_framework.request import Request
from rest_framework.response import Response

from management.permissions import IsSuperUser
from management.serializer.role import PermissionSerializer, RoleSerializer
from mcp_api.audit import group_has_mcp_access, record_mcp_access_permission_change
from trustpoint.logger import LoggerMixin
from trustpoint.views.base import ContextDataMixin, SuperuserRequiredMixin
from users import audit
from users.form import GroupPermissionForm
from users.models import TrustpointUser
from users.permissions import AppPermissions
from workflows2.integrations.management import emit_role_event, serialize_role


def _audit_actor(request: HttpRequest) -> TrustpointUser | None:
    """Return the authenticated user for audit entries."""
    return request.user if request.user.is_authenticated else None


def _role_snapshot(group: Group) -> dict[str, object]:
    """Return the audit-relevant role name and permission set."""
    permissions = sorted(
        f'{app_label}.{codename}'
        for app_label, codename in group.permissions.values_list('content_type__app_label', 'codename')
    )
    return {'name': group.name, 'permissions': permissions}


def _is_modification_protected(group: Group) -> bool:
    """Return whether the group profile prevents role modification."""
    profile = getattr(group, 'profile', None)
    return bool(profile and profile.is_modification_protected)


def _is_deletion_protected(group: Group) -> bool:
    """Return whether the group profile prevents role deletion."""
    profile = getattr(group, 'profile', None)
    return bool(profile and profile.is_deletion_protected)


class RoleContextMixin(ContextDataMixin):
    """Mixin providing sidebar context for the Role Management page."""

    context_page_category = 'management'
    context_page_name = 'role_management'


class RoleTableView(
    RoleContextMixin,
    LoggerMixin,
    SuperuserRequiredMixin,
    ListView[Group],
):
    """List view displaying all Django groups in a table."""

    model = Group
    template_name = 'management/roles/role_management.html'
    context_object_name = 'groups'

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        """Add the set of protected group names to the template context.

        Returns:
            The template context dictionary augmented with
            ``protected_group_names``.
        """
        context = super().get_context_data(**kwargs)
        context['protected_group_names'] = set(
            Group.objects.filter(profile__is_deletion_protected=True).values_list('name', flat=True)
        )
        return context


class RoleCreateView(
    RoleContextMixin,
    LoggerMixin,
    SuperuserRequiredMixin,
    CreateView[Group, BaseModelForm[Group]],
):
    """View for creating a new Django group with permissions."""

    model = Group
    form_class = GroupPermissionForm
    template_name = 'management/roles/role_form.html'
    success_url = reverse_lazy('management:role_management')

    def form_valid(self, form: BaseModelForm[Group]) -> HttpResponse:
        """Save the new group and show a success message.

        Args:
            form: The validated group form.

        Returns:
            Redirect to the role management list.
        """
        if not self.request.user.has_perm(AppPermissions.MANAGE_ROLES):
            raise PermissionDenied
        actor = _audit_actor(self.request)
        with transaction.atomic():
            response = super().form_valid(form)
            name = self.object.name if self.object else ''
            if self.object is not None:
                audit.record_role_definition_changed(
                    role=self.object,
                    action='created',
                    actor=actor,
                    before=None,
                    after=_role_snapshot(self.object),
                )
                record_mcp_access_permission_change(
                    actor=self.request.user,
                    group=self.object,
                    before=False,
                    after=group_has_mcp_access(self.object),
                    action='created',
                )
                if self.object is not None:
                    emit_role_event('created', self.object, actor)
        messages.success(
            self.request,
            _('Role "%(name)s" created successfully.') % {'name': name},
        )
        return response


class RoleEditView(
    RoleContextMixin,
    LoggerMixin,
    SuperuserRequiredMixin,
    UpdateView[Group, BaseModelForm[Group]],
):
    """View for editing an existing group's name and permissions.

    For modification-protected groups the name field is rendered read-only by the
    template (the ``is_modification_protected`` context flag).
    """

    model = Group
    form_class = GroupPermissionForm
    template_name = 'management/roles/role_form.html'
    success_url = reverse_lazy('management:role_management')

    def get_context_data(self, **kwargs: Any) -> dict[str, Any]:
        """Add the modification-protection flag to the template context.

        Returns:
            The template context dictionary with ``is_modification_protected``
            set to ``True`` when the group cannot be modified.
        """
        context = super().get_context_data(**kwargs)
        context['is_modification_protected'] = _is_modification_protected(self.object)
        context['fixed_permissions'] = (
            self.object.permissions.order_by('name')
            if context['is_modification_protected']
            else Permission.objects.filter(content_type__model='apppermission').order_by('name')
        )
        return context

    def form_valid(self, form: BaseModelForm[Group]) -> HttpResponse:
        """Save permission changes and show a success message.

        Refuses to rename a protected (built-in) role, even if the
        request bypasses the template's read-only field.

        Args:
            form: The validated group form.

        Returns:
            Redirect to the role management list on success, or
            back to the form with an error message if a protected
            role's name was changed.
        """
        if not self.request.user.has_perm(AppPermissions.MANAGE_ROLES):
            raise PermissionDenied
        original = self.get_object()
        original_name = original.name
        before_snapshot = _role_snapshot(original)

        if _is_modification_protected(original):
            messages.error(
                self.request,
                _('Cannot modify "%(name)s": its permissions are fixed.') % {'name': original_name},
            )
            return self.render_to_response(self.get_context_data(form=form))

        had_mcp_access = group_has_mcp_access(original)
        actor = _audit_actor(self.request)
        with transaction.atomic():
            response = super().form_valid(form)
            audit.record_role_definition_changed(
                role=self.object,
                action='updated',
                actor=actor,
                before=before_snapshot,
                after=_role_snapshot(self.object),
            )
            record_mcp_access_permission_change(
                actor=self.request.user,
                group=self.object,
                before=had_mcp_access,
                after=group_has_mcp_access(self.object),
                action='updated',
            )
            if self.object is not None and form.changed_data:
                emit_role_event('updated', self.object, actor)
        messages.success(
            self.request,
            _('Role "%(name)s" updated successfully.') % {'name': self.object.name},
        )
        return response


class RoleDeleteView(
    RoleContextMixin,
    LoggerMixin,
    SuperuserRequiredMixin,
    DeleteView[Group, Any],
):
    """View for deleting a Django group.

    Refuses to delete protected (built-in) groups and groups that still
    have users assigned to them.
    """

    model: type[Group] = Group
    template_name = 'management/roles/role_confirm_delete.html'
    success_url = reverse_lazy('management:role_management')

    def form_valid(self, form: Any) -> HttpResponse:
        """Delete the group after checking protection rules.

        Overrides ``form_valid`` because Django 5+ ``DeleteView`` no longer
        calls ``delete()`` — it uses the form-based flow instead.

        Args:
            form: The deletion confirmation form.

        Returns:
            Redirect to the role management list on success, or back to
            the list with an error message if the group is protected or
            still has assigned users.
        """
        if not self.request.user.has_perm(AppPermissions.MANAGE_ROLES):
            raise PermissionDenied
        self.object = self.get_object()

        if _is_deletion_protected(self.object):
            messages.error(
                self.request,
                _('Cannot delete "%(name)s": this is a built-in role.') % {'name': self.object.name},
            )
            return HttpResponseRedirect(self.success_url)

        if self.object.trustpoint_users.exists():
            messages.error(
                self.request,
                _('Cannot delete "%(name)s": there are still users assigned to this role.')
                % {
                    'name': self.object.name,
                },
            )
            return HttpResponseRedirect(self.success_url)

        had_mcp_access = group_has_mcp_access(self.object)
        before_snapshot = _role_snapshot(self.object)
        deleted_role = type(self.object).objects.get(pk=self.object.pk)
        actor = _audit_actor(self.request)
        with transaction.atomic():
            snapshot = serialize_role(deleted_role)
            response = super().form_valid(form)
            audit.record_role_definition_changed(
                role=deleted_role,
                action='deleted',
                actor=actor,
                before=before_snapshot,
                after=None,
            )
            record_mcp_access_permission_change(
                actor=self.request.user,
                group=self.object,
                before=had_mcp_access,
                after=False,
                action='deleted',
            )
            emit_role_event('deleted', deleted_role, actor, snapshot=snapshot)
        messages.success(
            self.request,
            _('Role "%(name)s" deleted successfully.') % {'name': self.object.name},
        )
        return response


@extend_schema(tags=['Role Management'])
class RoleViewSet(viewsets.ModelViewSet[Group]):
    """API view for listing, creating, updating, and deleting roles."""

    queryset = Group.objects.all()
    serializer_class = RoleSerializer
    permission_classes = (IsSuperUser,)

    def perform_create(self, serializer: Any) -> None:
        """Create the role and audit the definition and any MCP access grant."""
        with transaction.atomic():
            group = serializer.save()
            audit.record_role_definition_changed(
                role=group,
                action='created',
                actor=_audit_actor(self.request),
                before=None,
                after=_role_snapshot(group),
            )
            record_mcp_access_permission_change(
                actor=self.request.user,
                group=group,
                before=False,
                after=group_has_mcp_access(group),
                action='created',
            )
            emit_role_event('created', group, _audit_actor(self.request))

    def perform_update(self, serializer: Any) -> None:
        """Update the role and audit the definition and any MCP access change."""
        before_snapshot = _role_snapshot(serializer.instance)
        had_mcp_access = group_has_mcp_access(serializer.instance)
        with transaction.atomic():
            group = serializer.save()
            after_snapshot = _role_snapshot(group)
            audit.record_role_definition_changed(
                role=group,
                action='updated',
                actor=_audit_actor(self.request),
                before=before_snapshot,
                after=after_snapshot,
            )
            record_mcp_access_permission_change(
                actor=self.request.user,
                group=group,
                before=had_mcp_access,
                after=group_has_mcp_access(group),
                action='updated',
            )
            if before_snapshot != after_snapshot:
                emit_role_event('updated', group, _audit_actor(self.request))

    def update(self, request: Request, *args: Any, **kwargs: Any) -> Response:
        """Update the role, refusing changes to fixed built-in roles."""
        if not request.user.has_perm(AppPermissions.MANAGE_ROLES):
            raise PermissionDenied
        instance = self.get_object()
        if _is_modification_protected(instance):
            return Response(
                {'detail': 'Cannot modify this role: its permissions are fixed.'},
                status=status.HTTP_400_BAD_REQUEST,
            )
        return super().update(request, *args, **kwargs)

    def destroy(self, request: Request, *args: Any, **kwargs: Any) -> Response:
        """Delete the role, refusing protected roles or roles still assigned to users."""
        if not request.user.has_perm(AppPermissions.MANAGE_ROLES):
            raise PermissionDenied
        instance = self.get_object()
        if _is_deletion_protected(instance):
            return Response(
                {'detail': 'Cannot delete this role: it is a built-in role.'},
                status=status.HTTP_400_BAD_REQUEST,
            )
        if instance.trustpoint_users.exists():
            return Response(
                {'detail': 'Cannot delete this role: there are still users assigned to it.'},
                status=status.HTTP_400_BAD_REQUEST,
            )
        had_mcp_access = group_has_mcp_access(instance)
        before_snapshot = _role_snapshot(instance)
        deleted_role = Group.objects.get(pk=instance.pk)
        with transaction.atomic():
            snapshot = serialize_role(deleted_role)
            response = super().destroy(request, *args, **kwargs)
            audit.record_role_definition_changed(
                role=deleted_role,
                action='deleted',
                actor=_audit_actor(request),
                before=before_snapshot,
                after=None,
            )
            record_mcp_access_permission_change(
                actor=request.user,
                group=instance,
                before=had_mcp_access,
                after=False,
                action='deleted',
            )
            emit_role_event('deleted', deleted_role, _audit_actor(request), snapshot=snapshot)
        return response

    @action(detail=False, methods=['get'], url_path='available-permissions')
    def available_permissions(self, _request: Request) -> Response:
        """List the permissions that can be assigned to a role."""
        permissions = Permission.objects.filter(content_type__model='apppermission')
        serializer = PermissionSerializer(permissions, many=True)
        return Response(serializer.data)
