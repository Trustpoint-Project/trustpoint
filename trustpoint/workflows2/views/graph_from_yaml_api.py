# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Compile draft YAML and return the corresponding graph payload."""

from __future__ import annotations

import json
from typing import Any

from django.contrib.auth.mixins import LoginRequiredMixin
from django.http import HttpRequest, HttpResponse, JsonResponse
from django.utils.translation import gettext as _
from django.views import View

from trustpoint.logger import LoggerMixin
from workflows2.compiler.compiler import compile_workflow_yaml
from workflows2.compiler.errors import CompileError
from workflows2.limits import MAX_WORKFLOW_DRAFT_REQUEST_BYTES, MAX_WORKFLOW_YAML_BYTES
from workflows2.services.graph import WorkflowGraphService
from workflows2.views.definitions import WF2DefPermReqMixin


class Workflow2GraphFromYamlView(WF2DefPermReqMixin, LoginRequiredMixin, LoggerMixin, View):
    """Compile draft YAML and return the same graph structure as saved definitions.

    The editor uses this endpoint to keep the graph usable while the YAML is
    still being edited. It requires the same permission as the editor itself and
    bounds the draft before compiling, because YAML aliases can expand
    exponentially.
    """

    def post(  # noqa: PLR0911 - each rejected input has its own response
        self, request: HttpRequest, *_args: Any, **_kwargs: Any
    ) -> HttpResponse:
        """Return graph JSON for the posted YAML draft."""
        if len(request.body) > MAX_WORKFLOW_DRAFT_REQUEST_BYTES:
            return JsonResponse({'error': _('Request body is too large.')}, status=413)
        try:
            payload = json.loads(request.body.decode('utf-8') or '{}')
        except (json.JSONDecodeError, UnicodeDecodeError):
            return JsonResponse({'error': _('Invalid JSON body')}, status=400)

        if not isinstance(payload, dict):
            return JsonResponse({'error': _('JSON body must be an object')}, status=400)

        yaml_text = payload.get('yaml_text', '')
        if not isinstance(yaml_text, str) or not yaml_text.strip():
            return JsonResponse({'error': _('yaml_text missing')}, status=400)
        if len(yaml_text.encode('utf-8', errors='replace')) > MAX_WORKFLOW_YAML_BYTES:
            return JsonResponse({'error': _('yaml_text is too large.')}, status=413)

        try:
            ir = compile_workflow_yaml(yaml_text, compiler_version='workflows2-graph-api')
            graph = WorkflowGraphService().graph_from_ir(ir=ir)
            return JsonResponse(graph)

        except (CompileError, ValueError, TypeError, KeyError):
            self.logger.exception('Could not generate the draft workflow graph.')
            return JsonResponse(
                {'error': _('Unable to generate a graph from this workflow YAML.')},
                status=400,
            )
