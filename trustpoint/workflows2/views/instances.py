# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Monitoring views for Workflow 2 instances."""

from __future__ import annotations

import time
from typing import TYPE_CHECKING, Any

from django.contrib import messages
from django.contrib.auth.mixins import LoginRequiredMixin
from django.db import transaction
from django.shortcuts import get_object_or_404, redirect, render
from django.utils.translation import gettext as _
from django.views import View

from management.models.workflows2 import WorkflowExecutionConfig
from trustpoint.page_context import PageContextMixin
from workflows2.engine.executor import WorkflowExecutor
from workflows2.models import Workflow2Approval, Workflow2Instance, Workflow2Job, Workflow2StepRun
from workflows2.services.dispatch import (
    INLINE_WORKER_LEASE_SECONDS,
    MAX_INLINE_DRAIN_SECONDS,
    WorkflowDispatchService,
)
from workflows2.services.instances import (
    NOT_CANCELLABLE,
    NOT_RESUMABLE,
    NOT_STOPPABLE,
    RESUMED_INLINE,
    cancel_instance,
    resume_instance,
    stop_instance,
)
from workflows2.services.runtime import WorkflowRuntimeService
from workflows2.services.transitions import WorkflowInstanceTransitionService, save_instance_status
from workflows2.services.worker import Workflow2DbWorker
from workflows2.views.definitions import WF2DefPermReqMixin
from workflows2.views.presentation import (
    compact_value,
    describe_event_context,
    describe_step,
    pretty_json,
    resolve_source_context,
    status_badge_class,
    summarize_named_values,
)

if TYPE_CHECKING:
    from uuid import UUID

    from django.http import HttpRequest, HttpResponse


SUMMARY_LIMIT = 6


def _json_object(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _display_execution_mode(mode: str) -> str:
    """Return the canonical execution-mode label shown in the UI."""
    return 'worker' if mode == WorkflowExecutionConfig.Mode.WORKER else mode


def _safe_str(x: Any) -> str:
    if x is None:
        return ''
    return str(x)


def _summarize_keys(prefix: str, values: dict[str, Any]) -> str:
    """Return a truncated summary of mapping keys for UI cards."""
    keys = list(values)
    summary = f'{prefix}: ' + ', '.join(keys[:SUMMARY_LIMIT])
    if len(keys) > SUMMARY_LIMIT:
        summary += ' …'
    return summary


def _summarize_step(step_type: str, step: dict[str, Any], params: dict[str, Any]) -> str:
    """Return a compact summary string for one step."""
    if step_type in {'compute', 'set'}:
        mapping_key = 'set' if step_type == 'compute' else 'vars'
        return _summarize_keys(mapping_key, _json_object(params.get(mapping_key)))

    if step_type == 'logic':
        cases_value = params.get('cases')
        cases = cases_value if isinstance(cases_value, list) else []
        return f'cases={len(cases)} default={params.get("default")}'

    if step_type == 'webhook':
        method = _safe_str(params.get('method') or step.get('method') or '')
        url = _safe_str(params.get('url') or step.get('url') or '')
        return f'{method} {url}'.strip()
    if step_type == 'email':
        return f'to={params.get("to") or step.get("to")} subject={params.get("subject") or step.get("subject")}'
    if step_type == 'approval':
        timeout = params.get('timeout_seconds') or step.get('timeout_seconds')
        return f'{timeout}s timeout' if timeout else ''
    return ''


def _get_step_meta(inst: Workflow2Instance) -> dict[str, dict[str, Any]]:
    """Build a dict step_id -> meta derived from IR.

    We try multiple locations because compiler layout may evolve.
    """
    meta: dict[str, dict[str, Any]] = {}

    ir = _json_object(inst.definition.ir_json)
    wf = _json_object(ir.get('workflow'))
    steps_map = _json_object(wf.get('steps'))

    for step_id, step in steps_map.items():
        if not isinstance(step, dict):
            continue

        step_type = _safe_str(step.get('type') or '')
        params = _json_object(step.get('params'))

        # Title/description could be top-level or embedded
        title = step.get('title') or params.get('title') or params.get('name') or ''
        description = step.get('description') or params.get('description') or ''

        summary = ''
        try:
            summary = _summarize_step(step_type, step, params)
        except (TypeError, ValueError, AttributeError):
            summary = ''

        meta[str(step_id)] = {
            'id': str(step_id),
            'type': step_type,
            'title': _safe_str(title),
            'description': _safe_str(description),
            'summary': _safe_str(summary),
            'params': params,
        }

    return meta


class Workflow2InstanceDetailView(WF2DefPermReqMixin, PageContextMixin, LoginRequiredMixin, View):
    """Show one workflow instance with step history, jobs, and approvals."""

    page_category = 'workflows2'
    page_name = 'runs-list'

    def get(self, request: HttpRequest, instance_id: UUID) -> HttpResponse:
        """Render the detail page for one workflow instance."""
        inst = get_object_or_404(Workflow2Instance.objects.select_related('definition', 'run'), id=instance_id)

        # Timeline reads better in ascending order
        step_runs = list(Workflow2StepRun.objects.filter(instance=inst).order_by('run_index')[:500])
        approvals = list(Workflow2Approval.objects.filter(instance=inst).order_by('-created_at')[:50])
        jobs = list(Workflow2Job.objects.filter(instance=inst).order_by('-created_at')[:50])

        step_meta = _get_step_meta(inst)
        current_step = describe_step(inst.current_step, step_meta)
        event_source = _json_object(inst.event_json).get('source')
        run = inst.run if inst.run_id else None
        source_context = resolve_source_context(run.source_json if run is not None else event_source)
        event_context = describe_event_context(inst.event_json)
        vars_summary = summarize_named_values(inst.vars_json)
        latest_step_run = step_runs[-1] if step_runs else None
        pending_approvals = [approval for approval in approvals if approval.status == Workflow2Approval.STATUS_PENDING]
        resolved_approvals = [approval for approval in approvals if approval.status != Workflow2Approval.STATUS_PENDING]
        latest_failed_step_run = next(
            (step_run for step_run in reversed(step_runs) if step_run.status == 'error' or step_run.error),
            None,
        )
        latest_failed_job = next((job for job in jobs if job.last_error), None)

        # Render-ready list of "step run items"
        step_run_items: list[dict[str, Any]] = []
        for r in step_runs:
            m = step_meta.get(r.step_id) or {}
            params = _json_object(m.get('params'))

            step_run_items.append(
                {
                    'r': r,
                    'meta': m,
                    'badge': status_badge_class(r.status),
                    'vars_delta_pretty': pretty_json(r.vars_delta) if r.vars_delta is not None else '',
                    'output_pretty': pretty_json(r.output) if r.output is not None else '',
                    'params_pretty': pretty_json(params) if params else '',
                    'output_summary': compact_value(r.output),
                    'vars_delta_summary': compact_value(r.vars_delta),
                    'has_details': bool(r.error or r.output or r.vars_delta or params or m.get('description')),
                }
            )

        # Config for UI hint
        cfg = WorkflowExecutionConfig.load()
        cfg_mode = _display_execution_mode(str(cfg.mode).lower())
        inline_skipped_statuses = {
            *WorkflowInstanceTransitionService.TERMINAL_STATUSES,
            Workflow2Instance.STATUS_QUEUED,
            Workflow2Instance.STATUS_RUNNING,
            Workflow2Instance.STATUS_AWAITING,
            Workflow2Instance.STATUS_PAUSED,
            Workflow2Instance.STATUS_ERROR,
        }
        can_run_inline = (
            str(cfg.mode).lower() != WorkflowExecutionConfig.Mode.INLINE and inst.status not in inline_skipped_statuses
        )

        return render(
            request,
            'workflows2/instance_detail.html',
            {
                'inst': inst,
                **self.get_context_data(),
                'approvals': approvals,
                'jobs': jobs,
                'step_run_items': step_run_items,
                'step_meta': step_meta,
                'current_step': current_step,
                'latest_step_run': latest_step_run,
                'pending_approvals': pending_approvals,
                'resolved_approvals': resolved_approvals,
                'latest_failed_step_run': latest_failed_step_run,
                'latest_failed_job': latest_failed_job,
                'source_context': source_context,
                'event_context': event_context,
                'vars_summary': vars_summary,
                'event_pretty': pretty_json(inst.event_json),
                'vars_pretty': pretty_json(inst.vars_json),
                'inst_badge': status_badge_class(inst.status),
                'cfg_mode': cfg_mode,
                'can_run_inline': can_run_inline,
            },
        )


class Workflow2InstanceRunInlineView(WF2DefPermReqMixin, LoginRequiredMixin, View):
    """Force-run inline. If errored, this resumes from current_step."""

    def post(self, request: HttpRequest, instance_id: UUID) -> HttpResponse:
        """Execute the instance inline, resetting errored instances first."""
        cfg = WorkflowExecutionConfig.load()
        if str(cfg.mode).lower() == WorkflowExecutionConfig.Mode.INLINE:
            messages.info(request, _('Inline execution is already handled by the workflow execution mode.'))
            return redirect('workflows2:instances-detail', instance_id=instance_id)

        try:
            dispatch = WorkflowDispatchService()
            with transaction.atomic():
                inst = Workflow2Instance.objects.select_for_update().get(id=instance_id)
                if inst.status in {Workflow2Instance.STATUS_QUEUED, Workflow2Instance.STATUS_RUNNING}:
                    messages.info(
                        request,
                        _('A queued or running instance is advanced by the worker and cannot run inline.'),
                    )
                    return redirect('workflows2:instances-detail', instance_id=instance_id)
                if not WorkflowInstanceTransitionService.is_resumable(inst.status):
                    messages.info(request, _('Only errored or paused instances can run inline.'))
                    return redirect('workflows2:instances-detail', instance_id=instance_id)
                Workflow2Job.fail_running_for_resume(inst)
                WorkflowInstanceTransitionService.mark_queued(inst)
                save_instance_status(inst)
                dispatch.continue_instance(instance=inst, drain=False)

            worker = Workflow2DbWorker(
                runtime=WorkflowRuntimeService(executor=WorkflowExecutor(inline=True)),
                worker_id='inline-instance-worker',
                lease_seconds=INLINE_WORKER_LEASE_SECONDS,
                batch_limit=1,
                heartbeat_enabled=False,
            )
            deadline = time.monotonic() + MAX_INLINE_DRAIN_SECONDS
            for _tick in range(200):
                if time.monotonic() >= deadline:
                    break
                stats = worker.tick(instance_id=instance_id, deadline=deadline)
                if stats.claimed == 0:
                    break
                current = Workflow2Instance.objects.get(id=instance_id)
                if current.status not in {Workflow2Instance.STATUS_QUEUED, Workflow2Instance.STATUS_RUNNING}:
                    break
            messages.success(request, _('Instance executed inline.'))
        except Exception as e:  # noqa: BLE001
            messages.error(
                request,
                _('Inline run failed: %(type)s: %(error)s') % {'type': type(e).__name__, 'error': e},
            )

        return redirect('workflows2:instances-detail', instance_id=instance_id)


class Workflow2InstanceCancelView(WF2DefPermReqMixin, LoginRequiredMixin, View):
    """Cancel a workflow instance and its queued/running jobs."""

    def post(self, request: HttpRequest, instance_id: UUID) -> HttpResponse:
        """Cancel the selected instance."""
        get_object_or_404(Workflow2Instance, id=instance_id)
        if cancel_instance(instance_id) == NOT_CANCELLABLE:
            messages.info(request, _('Only an instance that has not ended can be cancelled.'))
        else:
            messages.success(request, _('Instance cancelled.'))
        return redirect('workflows2:instances-detail', instance_id=instance_id)


class Workflow2InstanceStopView(WF2DefPermReqMixin, LoginRequiredMixin, View):
    """Stop an errored or paused workflow instance without resuming it."""

    def post(self, request: HttpRequest, instance_id: UUID) -> HttpResponse:
        """Stop the selected instance and preserve useful error context."""
        get_object_or_404(Workflow2Instance, id=instance_id)
        if stop_instance(instance_id) == NOT_STOPPABLE:
            messages.info(request, _('Only errored or paused instances can be stopped.'))
        else:
            messages.success(request, _('Instance stopped.'))
        return redirect('workflows2:instances-detail', instance_id=instance_id)


class Workflow2InstanceResumeView(WF2DefPermReqMixin, LoginRequiredMixin, View):
    """Resume an errored or paused instance from its current step."""

    def post(self, request: HttpRequest, instance_id: UUID) -> HttpResponse:
        """Resume an errored or paused instance by queueing another run."""
        try:
            outcome = resume_instance(instance_id)
            if outcome == NOT_RESUMABLE:
                messages.info(request, _('Instance is not errored or paused; nothing to resume.'))
            elif outcome == RESUMED_INLINE:
                messages.success(request, _('Instance resumed inline.'))
            else:
                messages.success(request, _('Resume job enqueued.'))
        except Exception as e:  # noqa: BLE001
            messages.error(
                request,
                _('Resume failed: %(type)s: %(error)s') % {'type': type(e).__name__, 'error': e},
            )

        return redirect('workflows2:instances-detail', instance_id=instance_id)
