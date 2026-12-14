# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Workflow definition list and editor views for Workflow 2."""

from __future__ import annotations

import json
import textwrap
from typing import TYPE_CHECKING, Any

from django.contrib import messages
from django.contrib.auth.mixins import LoginRequiredMixin
from django.shortcuts import get_object_or_404, redirect, render
from django.views import View
from django.views.generic import ListView

from trustpoint.page_context import PageContextMixin
from trustpoint.views.base import UserPermissionRequiredMixin
from users.permissions import AppPermissions
from workflows2.forms import Workflow2DefinitionForm
from workflows2.models import Workflow2Definition
from workflows2.services.definitions import WorkflowDefinitionService

if TYPE_CHECKING:
    from uuid import UUID

    from django.db.models import QuerySet
    from django.http import HttpRequest, HttpResponse


def _pretty_ir(ir: dict[str, Any] | None) -> str:
    """Render the compiled IR as indented JSON for the preview pane."""
    return json.dumps(ir, indent=2, sort_keys=True, default=str) if ir else ''


class WF2DefPermReqMixin(UserPermissionRequiredMixin):
    """Mixin requiring the user to have the 'users.manage_workflow' permission."""

    permission_required = AppPermissions.MANAGE_WORKFLOWS
    raise_exception = True


class Workflow2DefinitionListView(
    WF2DefPermReqMixin, PageContextMixin, LoginRequiredMixin, ListView[Workflow2Definition]
):
    """Show saved Workflow 2 definitions."""

    page_category = 'workflows2'
    page_name = 'definitions_list'
    model = Workflow2Definition
    template_name = 'workflows2/definition_list.html'
    context_object_name = 'definitions'
    paginate_by = 50

    def get_queryset(self) -> QuerySet[Workflow2Definition]:
        """Return definitions ordered by newest first."""
        return Workflow2Definition.objects.order_by('-created_at')


class Workflow2DefinitionCreateView(WF2DefPermReqMixin, PageContextMixin, LoginRequiredMixin, View):
    """Create a new Workflow 2 definition from YAML."""

    page_category = 'workflows2'
    page_name = 'definitions_list'
    template_name = 'workflows2/definition_editor.html'

    default_yaml = textwrap.dedent(
        """
        schema: trustpoint.workflow.v2
        name: New workflow
        enabled: true

        trigger:
          on: certificate.issued
          sources:
            trustpoint: true
            ca_ids: []
            domain_ids: []
            device_ids: []

        apply: []

        workflow:
          start:
          steps: {}
          flow: []
        """
    ).strip()

    def get(self, request: HttpRequest) -> HttpResponse:
        """Render the create form with a starter workflow."""
        form = Workflow2DefinitionForm(
            initial={
                'enabled': True,
                'yaml_text': self.default_yaml,
            }
        )
        return render(
            request,
            self.template_name,
            {
                'mode': 'create',
                **self.get_context_data(),
                'form': form,
                'definition': None,
                'compile_error': None,
                'ir_json': None,
            },
        )

    def post(self, request: HttpRequest) -> HttpResponse:
        """Validate the submitted YAML and create the workflow definition."""
        form = Workflow2DefinitionForm(request.POST)
        if not form.is_valid():
            return render(
                request,
                self.template_name,
                {
                    'mode': 'create',
                    **self.get_context_data(),
                    'form': form,
                    'definition': None,
                    'compile_error': None,
                    'ir_json': None,
                },
            )

        svc = WorkflowDefinitionService()
        obj, res = svc.create_definition(
            enabled=bool(form.cleaned_data['enabled']),
            yaml_text=form.cleaned_data['yaml_text'],
            actor=request.user,
        )

        if not res.ok:
            return render(
                request,
                self.template_name,
                {
                    'mode': 'create',
                    **self.get_context_data(),
                    'form': form,
                    'definition': None,
                    'compile_error': res.error,
                    'ir_json': None,
                },
            )

        if obj is None:
            return render(
                request,
                self.template_name,
                {
                    'mode': 'create',
                    **self.get_context_data(),
                    'form': form,
                    'definition': None,
                    'compile_error': 'Workflow save completed without returning a definition.',
                    'ir_json': None,
                },
            )
        messages.success(request, 'Workflow saved.')
        return redirect('workflows2:definitions_edit', pk=obj.id)


class Workflow2DefinitionEditView(WF2DefPermReqMixin, PageContextMixin, LoginRequiredMixin, View):
    """Edit an existing Workflow 2 definition."""

    page_category = 'workflows2'
    page_name = 'definitions_list'
    template_name = 'workflows2/definition_editor.html'

    def get(self, request: HttpRequest, pk: UUID) -> HttpResponse:
        """Render the editor for an existing workflow definition."""
        obj = get_object_or_404(Workflow2Definition, pk=pk)
        form = Workflow2DefinitionForm(
            initial={
                'enabled': obj.enabled,
                'yaml_text': obj.yaml_text,
            }
        )

        return render(
            request,
            self.template_name,
            {
                'mode': 'edit',
                **self.get_context_data(),
                'form': form,
                'definition': obj,
                'compile_error': None,
                'ir_json': _pretty_ir(obj.ir_json),
            },
        )

    def post(self, request: HttpRequest, pk: UUID) -> HttpResponse:
        """Validate the submitted YAML and update the workflow definition."""
        obj = get_object_or_404(Workflow2Definition, pk=pk)
        form = Workflow2DefinitionForm(request.POST)

        if not form.is_valid():
            return render(
                request,
                self.template_name,
                {
                    'mode': 'edit',
                    **self.get_context_data(),
                    'form': form,
                    'definition': obj,
                    'compile_error': None,
                    'ir_json': _pretty_ir(obj.ir_json),
                },
            )

        svc = WorkflowDefinitionService()
        updated, res = svc.update_definition(
            definition=obj,
            enabled=bool(form.cleaned_data['enabled']),
            yaml_text=form.cleaned_data['yaml_text'],
            actor=request.user,
        )

        if not res.ok:
            return render(
                request,
                self.template_name,
                {
                    'mode': 'edit',
                    **self.get_context_data(),
                    'form': form,
                    'definition': obj,
                    'compile_error': res.error,
                    'ir_json': _pretty_ir(obj.ir_json),
                },
            )

        if updated is None:
            return render(
                request,
                self.template_name,
                {
                    'mode': 'edit',
                    **self.get_context_data(),
                    'form': form,
                    'definition': obj,
                    'compile_error': 'Workflow update completed without returning a definition.',
                    'ir_json': _pretty_ir(obj.ir_json),
                },
            )
        messages.success(request, 'Workflow updated.')
        return redirect('workflows2:definitions_edit', pk=updated.id)
