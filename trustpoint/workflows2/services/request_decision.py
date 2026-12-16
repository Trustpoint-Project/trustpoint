# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Resolve request-facing decisions from Workflow 2 runtime state."""

from __future__ import annotations

from enum import Enum
from typing import Any

from workflows2.models import Workflow2Approval, Workflow2Run
from workflows2.services.transitions import WorkflowRunTransitionService


class Workflow2RequestDecision(Enum):
    """Describe what one request should do after consulting Workflow 2."""

    CONTINUE = 'continue'
    WAIT = 'wait'
    REJECT = 'reject'
    FAIL = 'fail'


def resolve_request_decision(run: Workflow2Run | Any) -> Workflow2RequestDecision:
    """Return the request-facing decision represented by one workflow run.

    Approved requests may finish as ``approved`` or ``finished`` depending on
    whether an explicit approval decision was the terminal business result.
    """
    run_status = str(getattr(run, 'status', '') or '')
    if run_status in {Workflow2Run.STATUS_APPROVED, Workflow2Run.STATUS_FINISHED}:
        return Workflow2RequestDecision.CONTINUE
    if run_status == Workflow2Run.STATUS_REJECTED:
        return Workflow2RequestDecision.REJECT
    if run_status in {
        *WorkflowRunTransitionService.ACTIVE_STATUSES,
        *WorkflowRunTransitionService.BLOCKED_STATUSES,
    }:
        return Workflow2RequestDecision.WAIT
    if (
        isinstance(run, Workflow2Run)
        and run.pk is not None
        and not run.finalized
        and Workflow2Approval.objects.filter(instance__run=run, status=Workflow2Approval.STATUS_PENDING).exists()
    ):
        return Workflow2RequestDecision.WAIT
    return Workflow2RequestDecision.FAIL
