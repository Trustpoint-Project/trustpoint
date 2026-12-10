# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Shared approval resolution for the browser view and the REST API."""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

from django.db import transaction

from workflows2.engine.executor import WorkflowExecutor
from workflows2.models import Workflow2Approval, Workflow2Instance
from workflows2.services.dispatch import WorkflowDispatchService
from workflows2.services.runtime import WorkflowRuntimeService

if TYPE_CHECKING:
    from uuid import UUID

VALID_DECISIONS = frozenset({'approved', 'rejected'})


@dataclass(frozen=True)
class ApprovalResolutionOutcome:
    """What resolving one approval did, in the terms the callers report."""

    decision: str
    expired: bool
    continued: bool
    continued_inline: bool
    instance_status: str


def resolve_approval(
    *,
    approval_id: UUID,
    decision: str,
    decided_by: str | None,
    comment: str = '',
) -> ApprovalResolutionOutcome:
    """Resolve one approval and continue the workflow when it can proceed.

    Raises:
        ValueError: the decision is invalid or the approval/instance is no longer awaiting.
        Workflow2Approval.DoesNotExist: the approval id is unknown.
    """
    normalized = decision.strip().lower()
    if normalized not in VALID_DECISIONS:
        msg = "decision must be 'approved' or 'rejected'"
        raise ValueError(msg)

    executor = WorkflowExecutor()
    runtime = WorkflowRuntimeService(executor=executor)
    dispatch = WorkflowDispatchService(executor=executor)
    continue_inline = dispatch.runs_inline()

    with transaction.atomic():
        approval = Workflow2Approval.objects.select_for_update().select_related('instance').get(id=approval_id)
        resolution = runtime.resolve_approval(
            approval=approval,
            decision=normalized,
            decided_by=decided_by,
            comment=comment or None,
        )
        instance = Workflow2Instance.objects.select_for_update().get(id=approval.instance_id)
        status_before_continue = instance.status
        if instance.status == Workflow2Instance.STATUS_RUNNING and instance.current_step:
            dispatch.continue_instance(instance=instance)

    return ApprovalResolutionOutcome(
        decision=normalized,
        expired=resolution.expired,
        continued=resolution.continued,
        continued_inline=continue_inline,
        instance_status=status_before_continue,
    )
