# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Shared workflow instance actions for the browser views and the REST API."""

from __future__ import annotations

from typing import TYPE_CHECKING

from django.db import transaction
from django.utils import timezone

from management.models.workflows2 import WorkflowExecutionConfig
from workflows2.engine.executor import WorkflowExecutor
from workflows2.models import Workflow2Approval, Workflow2Instance, Workflow2Job, Workflow2StepRun
from workflows2.services.runtime import WorkflowRuntimeService
from workflows2.services.transitions import WorkflowInstanceTransitionService, save_instance_status

if TYPE_CHECKING:
    from uuid import UUID

RESUMED_INLINE = 'resumed_inline'
RESUMED_QUEUED = 'resumed_queued'
NOT_RESUMABLE = 'not_resumable'
STOPPED = 'stopped'
NOT_STOPPABLE = 'not_stoppable'
CANCELLED = 'cancelled'
NOT_CANCELLABLE = 'not_cancellable'


def resume_instance(instance_id: UUID) -> str:
    """Queue an errored or paused instance again, running it inline when that is the configured mode.

    Returns:
        ``RESUMED_INLINE``, ``RESUMED_QUEUED`` or ``NOT_RESUMABLE``.
    """
    executor = WorkflowExecutor()
    runtime = WorkflowRuntimeService(executor=executor)

    with transaction.atomic():
        instance = Workflow2Instance.objects.select_for_update().get(id=instance_id)
        if not WorkflowInstanceTransitionService.is_resumable(instance.status):
            return NOT_RESUMABLE
        WorkflowInstanceTransitionService.mark_queued(instance)
        save_instance_status(instance)
        Workflow2Job.get_or_create_active(instance=instance, kind=Workflow2Job.KIND_RUN, run_after=timezone.now())

    config = WorkflowExecutionConfig.load()
    if str(config.mode).lower() == WorkflowExecutionConfig.Mode.INLINE:
        runtime.run_instance(Workflow2Instance.objects.get(id=instance_id))
        return RESUMED_INLINE
    return RESUMED_QUEUED


def stop_instance(instance_id: UUID) -> str:
    """Stop an errored or paused instance and keep the error context that explains why.

    Returns:
        ``STOPPED`` or ``NOT_STOPPABLE``.
    """
    with transaction.atomic():
        instance = Workflow2Instance.objects.select_for_update().get(id=instance_id)
        if instance.status not in {Workflow2Instance.STATUS_ERROR, Workflow2Instance.STATUS_PAUSED}:
            return NOT_STOPPABLE

        Workflow2Job.objects.filter(
            instance=instance,
            status__in=[Workflow2Job.STATUS_QUEUED, Workflow2Job.STATUS_RUNNING],
        ).update(status=Workflow2Job.STATUS_CANCELLED, locked_until=None, locked_by='')
        latest_error = (
            Workflow2StepRun.objects.filter(instance=instance)
            .exclude(error='')
            .order_by('-run_index')
            .values_list('error', flat=True)
            .first()
        )
        latest_job_error = (
            Workflow2Job.objects.filter(instance=instance)
            .exclude(last_error='')
            .order_by('-updated_at')
            .values_list('last_error', flat=True)
            .first()
        )
        reason = 'stopped_after_error' if instance.status == Workflow2Instance.STATUS_ERROR else 'stopped_by_operator'
        message = instance.status_message or latest_error or latest_job_error or 'Stopped by operator.'
        WorkflowInstanceTransitionService.mark_stopped(instance, reason=reason, message=str(message))
        save_instance_status(instance)

        if instance.run_id:
            WorkflowRuntimeService(executor=WorkflowExecutor()).recompute_run_status(instance.run)
    return STOPPED


def cancel_instance(instance_id: UUID) -> str:
    """Cancel an instance together with its queued jobs and pending approvals.

    Returns:
        ``CANCELLED``, or ``NOT_CANCELLABLE`` for an instance that already ended.
    """
    with transaction.atomic():
        instance = Workflow2Instance.objects.select_for_update().get(id=instance_id)
        if WorkflowInstanceTransitionService.is_terminal(instance.status):
            return NOT_CANCELLABLE
        Workflow2Job.objects.filter(
            instance=instance,
            status__in=[Workflow2Job.STATUS_QUEUED, Workflow2Job.STATUS_RUNNING],
        ).update(status=Workflow2Job.STATUS_CANCELLED, locked_until=None, locked_by='')
        Workflow2Approval.objects.filter(
            instance=instance,
            status=Workflow2Approval.STATUS_PENDING,
        ).update(status=Workflow2Approval.STATUS_EXPIRED, decided_at=timezone.now())

        WorkflowInstanceTransitionService.mark_cancelled(instance)
        save_instance_status(instance)

        if instance.run_id:
            WorkflowRuntimeService(executor=WorkflowExecutor()).recompute_run_status(instance.run)
    return CANCELLED
