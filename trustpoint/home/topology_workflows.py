# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Create scoped Workflow 2 definitions from topology shortcuts."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from django.contrib import messages
from django.contrib.auth.decorators import permission_required
from django.contrib.auth.models import Group
from django.core.exceptions import PermissionDenied, ValidationError
from django.core.validators import validate_email
from django.db import IntegrityError, transaction
from django.db.models import Q
from django.http import Http404
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.utils.translation import gettext as _
from django.views.decorators.http import require_http_methods
from django.views.decorators.vary import vary_on_headers

from devices.models import DeviceModel
from home.filters import parse_pk
from management.models.organization import OrganizationModel
from pki.models import CaModel, CredentialModel, DomainModel
from users.models import TrustpointUser
from users.permissions import AppPermissions as Perm
from util.validation import ValidationError as WebhookValidationError
from util.validation import validate_webhook_url
from workflows2.models import Workflow2Definition
from workflows2.services.definitions import WorkflowDefinitionService
from workflows2.services.device_templates import (
    WorkflowScope,
    get_workflow_template,
    get_workflow_template_for_trigger,
    workflow_templates,
    workflow_templates_for,
    workflow_trigger_options,
)

if TYPE_CHECKING:
    from django.http import HttpRequest, HttpResponse


_SCOPE_PERMISSIONS = {
    'device': Perm.MANAGE_DEVICES,
    'domain': Perm.MANAGE_DOMAINS,
    'ca': Perm.MANAGE_CAS,
    'user': Perm.MANAGE_USERS,
    'role': Perm.MANAGE_ROLES,
    'organization': Perm.MANAGE_ORGANIZATIONS,
    'tls': Perm.MANAGE_TLS_WEBSERVER_CONFIGURATION,
}


def _ensure_scope_allowed(request: HttpRequest, scope: WorkflowScope | None) -> WorkflowScope | None:
    """Reject scopes the user cannot manage in their own pages."""
    if (
        scope is not None
        and scope.kind in _SCOPE_PERMISSIONS
        and not request.user.has_perm(_SCOPE_PERMISSIONS[scope.kind])
    ):
        raise PermissionDenied
    return scope


def _resolve_scope_target(raw_target: str) -> WorkflowScope | None:
    if raw_target == 'trustpoint':
        return WorkflowScope(kind='trustpoint', pk=None, name='Trustpoint')
    kind, _sep, raw_pk = raw_target.partition(':')
    pk = parse_pk(raw_pk)
    if pk is None:
        return None
    return _resolve_scope_kind(kind, pk)


def _resolve_scope_kind(kind: str, pk: int) -> WorkflowScope | None:
    models = {
        'device': (DeviceModel, 'common_name'),
        'domain': (DomainModel, 'unique_name'),
        'ca': (CaModel, 'unique_name'),
        'user': (TrustpointUser, 'username'),
        'role': (Group, 'name'),
        'organization': (OrganizationModel, 'name'),
    }
    if kind == 'trustpoint':
        return WorkflowScope(kind='trustpoint', pk=None, name='Trustpoint')
    if kind == 'tls':
        credential = get_object_or_404(
            CredentialModel.objects.select_related('certificate')
            .only('pk', 'certificate__common_name')
            .filter(credential_type=CredentialModel.CredentialTypeChoice.TRUSTPOINT_TLS_SERVER),
            pk=pk,
        )
        common_name = credential.certificate.common_name if credential.certificate else ''
        return WorkflowScope(kind='tls', pk=credential.pk, name=common_name or f'TLS credential #{credential.pk}')
    if kind not in models:
        raise Http404
    model, field = models[kind]
    obj = get_object_or_404(model, pk=pk)
    name = getattr(obj, field) or f'#{obj.pk}'
    return WorkflowScope(kind=kind, pk=obj.pk, name=str(name))  # type: ignore[arg-type]


def _resolve_scope(request: HttpRequest) -> WorkflowScope | None:
    kind = request.GET.get('scope') or request.POST.get('scope') or ''
    if not kind:
        target = request.GET.get('target') or request.POST.get('target') or ''
        return _ensure_scope_allowed(request, _resolve_scope_target(target) if target else None)
    if kind == 'trustpoint':
        return WorkflowScope(kind='trustpoint', pk=None, name='Trustpoint')
    raw_pk = request.GET.get('pk') or request.POST.get('pk') or ''
    pk = parse_pk(raw_pk)
    if pk is None:
        raise Http404
    scope = _resolve_scope_kind(kind, pk)
    if scope is None:
        raise Http404
    return _ensure_scope_allowed(request, scope)


def _return_url(scope: WorkflowScope) -> str:
    routes = {
        'device': ('home:device', [scope.pk]),
        'domain': ('home:domain', [scope.pk]),
        'ca': ('home:authority', [scope.pk]),
        'user': ('management:configure_user', [scope.pk]),
        'role': ('management:role_management', []),
        'organization': ('management:organization', []),
        'tls': ('management:tls', []),
    }
    if scope.kind in routes:
        name, args = routes[scope.kind]
        return reverse(name, args=args)
    return reverse('home:workflows')


MAX_SCOPE_TARGETS_PER_KIND = 500


def _scope_targets(user: Any) -> tuple[list[dict[str, str]], bool]:
    targets = [{'value': 'trustpoint', 'label': 'Trustpoint (global)'}]
    truncated = False
    limit = MAX_SCOPE_TARGETS_PER_KIND + 1
    for kind, label, permission, rows in (
        (
            'device',
            'Device',
            Perm.MANAGE_DEVICES,
            DeviceModel.objects.order_by('common_name').values_list('pk', 'common_name')[:limit],
        ),
        (
            'domain',
            'Domain',
            Perm.MANAGE_DOMAINS,
            DomainModel.objects.order_by('unique_name').values_list('pk', 'unique_name')[:limit],
        ),
        ('ca', 'CA', Perm.MANAGE_CAS, CaModel.objects.order_by('unique_name').values_list('pk', 'unique_name')[:limit]),
        (
            'user',
            'User',
            Perm.MANAGE_USERS,
            TrustpointUser.objects.order_by('username').values_list('pk', 'username')[:limit],
        ),
        ('role', 'Role', Perm.MANAGE_ROLES, Group.objects.order_by('name').values_list('pk', 'name')[:limit]),
        (
            'organization',
            'Organization',
            Perm.MANAGE_ORGANIZATIONS,
            OrganizationModel.objects.order_by('name').values_list('pk', 'name')[:limit],
        ),
    ):
        if not user.has_perm(permission):
            continue
        limited_rows = list(rows)
        if len(limited_rows) > MAX_SCOPE_TARGETS_PER_KIND:
            truncated = True
            limited_rows = limited_rows[:MAX_SCOPE_TARGETS_PER_KIND]
        targets.extend({'value': f'{kind}:{pk}', 'label': f'{label}: {name or f"#{pk}"}'} for pk, name in limited_rows)
    if not user.has_perm(Perm.MANAGE_TLS_WEBSERVER_CONFIGURATION):
        return targets, truncated
    credentials = list(
        CredentialModel.objects.select_related('certificate')
        .only('pk', 'certificate__common_name')
        .filter(credential_type=CredentialModel.CredentialTypeChoice.TRUSTPOINT_TLS_SERVER)
        .order_by('pk')[:limit]
    )
    if len(credentials) > MAX_SCOPE_TARGETS_PER_KIND:
        truncated = True
        credentials = credentials[:MAX_SCOPE_TARGETS_PER_KIND]
    for credential in credentials:
        common_name = credential.certificate.common_name if credential.certificate else ''
        targets.append(
            {
                'value': f'tls:{credential.pk}',
                'label': f'TLS credential: {common_name or f"#{credential.pk}"}',
            }
        )
    return targets, truncated


def _submit_workflow(  # noqa: C901, PLR0911, PLR0912
    request: HttpRequest, scope: WorkflowScope, form_url: str
) -> HttpResponse:
    """Validate and create definitions for one submitted shortcut form."""
    template_key = request.POST.get('template', '').strip()
    if template_key:
        template = get_workflow_template(template_key)
    else:
        template = get_workflow_template_for_trigger(
            request.POST.get('trigger', '').strip(),
            request.POST.get('tool', '').strip(),
        )
    if template is None:
        messages.error(request, _('Choose a trigger and tool.'))
        return redirect(form_url)
    if scope.kind not in template.scope_kinds:
        messages.error(request, _('Choose a trigger and tool that matches the selected scope.'))
        return redirect(form_url)

    recipient = request.POST.get('recipient', '').strip()
    if template.requires_recipient:
        if not recipient:
            messages.error(request, _('Enter a recipient email address for this workflow template.'))
            return redirect(form_url)
        try:
            validate_email(recipient)
        except ValidationError:
            messages.error(request, _('Enter a valid recipient email address.'))
            return redirect(form_url)

    webhook_url = request.POST.get('webhook_url', '').strip()
    if template.requires_webhook_url:
        if not webhook_url:
            messages.error(request, _('Enter a webhook URL for this workflow template.'))
            return redirect(form_url)
        try:
            validate_webhook_url(webhook_url)
        except WebhookValidationError as exc:
            messages.error(request, str(exc))
            return redirect(form_url)

    definitions = template.builder(scope, recipient, webhook_url)
    definition_names = [name for name, _yaml in definitions]
    prefix = f'{scope.kind}:{scope.pk}:{template.key}:'
    existing = Workflow2Definition.objects.filter(
        Q(shortcut_key__startswith=prefix) | Q(shortcut_key__isnull=True, name__in=definition_names)
    )
    duplicate = _('A workflow with this template already exists for this scope.')
    if existing.exists():
        messages.error(request, duplicate)
        return redirect(form_url)

    service = WorkflowDefinitionService()
    created = 0
    try:
        with transaction.atomic():
            for index, (_name, yaml_text) in enumerate(definitions):
                definition, result = service.create_definition(
                    enabled=True,
                    yaml_text=yaml_text,
                    actor=request.user,
                    shortcut_key=f'{prefix}{index}',
                )
                if not result.ok or definition is None:
                    transaction.set_rollback(True)
                    messages.error(request, result.error or _('The workflow could not be compiled.'))
                    return redirect(form_url)
                created += 1
    except IntegrityError:
        if not existing.exists():
            raise
        messages.error(request, duplicate)
        return redirect(form_url)

    messages.success(
        request,
        _('Created %(count)d workflow(s) from %(template)s for %(scope)s.')
        % {'count': created, 'template': template.title, 'scope': scope.name},
    )
    return redirect(_return_url(scope))


@permission_required(Perm.MANAGE_WORKFLOWS, raise_exception=True)
@require_http_methods(['GET', 'POST'])
@vary_on_headers('X-Topology-Check', 'X-Topology-Read')
def create_workflow(request: HttpRequest) -> HttpResponse:
    """Render and submit the scoped workflow template shortcut or central chooser."""
    scope = _resolve_scope(request)
    if request.method == 'POST':
        if scope is None:
            messages.error(request, _('Choose an object or Trustpoint as the workflow scope.'))
            return redirect(request.get_full_path())
        return _submit_workflow(request, scope, request.get_full_path())
    group = request.GET.get('group', '')
    templates = workflow_templates_for(scope.kind, group) if scope is not None else workflow_templates()
    triggers = workflow_trigger_options(templates)
    scope_targets, targets_truncated = _scope_targets(request.user) if scope is None else ([], False)
    return render(
        request,
        'home/topology/workflow_create.html',
        {
            'scope': scope,
            'workflow_triggers': triggers,
            'workflow_initial_tools': triggers[0]['tools'] if triggers else [],
            'workflow_scope_targets': scope_targets,
            'workflow_scope_targets_truncated': targets_truncated,
            'workflow_selected_target': request.GET.get('target', ''),
            'workflow_recipient_default': getattr(request.user, 'email', '') or '',
        },
    )
