# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Create scoped Workflow 2 definitions from topology shortcuts."""

from __future__ import annotations

from typing import TYPE_CHECKING
from urllib.parse import urlencode

from django.contrib import messages
from django.contrib.auth.decorators import permission_required
from django.core.exceptions import ValidationError
from django.core.validators import validate_email
from django.db import transaction
from django.http import Http404
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.utils.translation import gettext as _
from django.views.decorators.http import require_http_methods

from devices.models import DeviceModel
from pki.models import CaModel, DomainModel
from users.permissions import AppPermissions as Perm
from workflows2.models import Workflow2Definition
from workflows2.services.definitions import WorkflowDefinitionService
from workflows2.services.device_templates import (
    WorkflowScope,
    get_workflow_template,
    workflow_templates,
)

if TYPE_CHECKING:
    from django.http import HttpRequest, HttpResponse


def _resolve_scope(request: HttpRequest) -> WorkflowScope:
    kind = request.GET.get('scope') or request.POST.get('scope') or ''
    raw_pk = request.GET.get('pk') or request.POST.get('pk') or ''
    if not raw_pk.isdecimal():
        raise Http404
    pk = int(raw_pk)
    if kind == 'device':
        device = get_object_or_404(DeviceModel.objects.only('pk', 'common_name'), pk=pk)
        return WorkflowScope(kind='device', pk=device.pk, name=device.common_name)
    if kind == 'domain':
        domain = get_object_or_404(DomainModel.objects.only('pk', 'unique_name'), pk=pk)
        return WorkflowScope(kind='domain', pk=domain.pk, name=domain.unique_name)
    if kind == 'ca':
        ca = get_object_or_404(CaModel.objects.only('pk', 'unique_name'), pk=pk)
        return WorkflowScope(kind='ca', pk=ca.pk, name=ca.unique_name)
    raise Http404


def _return_url(scope: WorkflowScope) -> str:
    if scope.kind == 'device':
        return reverse('home:device', args=[scope.pk])
    if scope.kind == 'domain':
        return reverse('home:domain', args=[scope.pk])
    return reverse('home:authority', args=[scope.pk])


def _submit_workflow(request: HttpRequest, scope: WorkflowScope, form_url: str) -> HttpResponse:
    """Validate and create definitions for one submitted shortcut form."""
    template = get_workflow_template(request.POST.get('template', ''))
    if template is None:
        messages.error(request, _('Choose a workflow template.'))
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

    definitions = template.builder(scope, recipient)
    existing_names = set(
        Workflow2Definition.objects.filter(name__in=[name for name, _yaml in definitions]).values_list(
            'name', flat=True
        )
    )
    if existing_names:
        messages.error(
            request,
            _('A workflow with this template already exists for this scope: %(names)s.')
            % {'names': ', '.join(sorted(existing_names))},
        )
        return redirect(form_url)

    service = WorkflowDefinitionService()
    created = 0
    with transaction.atomic():
        for _name, yaml_text in definitions:
            definition, result = service.create_definition(
                enabled=True,
                yaml_text=yaml_text,
                actor=request.user,
            )
            if not result.ok or definition is None:
                transaction.set_rollback(True)
                messages.error(request, result.error or _('The workflow could not be compiled.'))
                return redirect(form_url)
            created += 1

    messages.success(
        request,
        _('Created %(count)d workflow(s) from %(template)s for %(scope)s.')
        % {'count': created, 'template': template.title, 'scope': scope.name},
    )
    return redirect(_return_url(scope))


@permission_required(Perm.MANAGE_WORKFLOWS, raise_exception=True)
@require_http_methods(['GET', 'POST'])
def create_workflow(request: HttpRequest) -> HttpResponse:
    """Render and submit the scoped workflow template shortcut."""
    scope = _resolve_scope(request)
    form_url = f'{reverse("home:new_workflow")}?{urlencode({"scope": scope.kind, "pk": scope.pk})}'
    if request.method == 'POST':
        return _submit_workflow(request, scope, form_url)
    return render(
        request,
        'home/topology/workflow_create.html',
        {
            'scope': scope,
            'workflow_templates': workflow_templates(),
            'workflow_recipient_default': getattr(request.user, 'email', '') or '',
        },
    )
