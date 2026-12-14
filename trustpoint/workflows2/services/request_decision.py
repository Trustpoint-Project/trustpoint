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
    approval_statuses = _approval_statuses_for_run(run)

    # A terminal run state wins over the history: an approval that was rejected
    # before an escalation may still sit in the table of a finished run.
    if run_status in {Workflow2Run.STATUS_APPROVED, Workflow2Run.STATUS_FINISHED}:
        return Workflow2RequestDecision.CONTINUE
    if run_status == Workflow2Run.STATUS_REJECTED:
        return Workflow2RequestDecision.REJECT
    if run_status in {
        Workflow2Run.STATUS_TIMED_OUT,
        Workflow2Run.STATUS_CANCELLED,
        Workflow2Run.STATUS_STOPPED,
    }:
        return Workflow2RequestDecision.FAIL
    if Workflow2Approval.STATUS_PENDING in approval_statuses or run_status in {
        *WorkflowRunTransitionService.ACTIVE_STATUSES,
        *WorkflowRunTransitionService.BLOCKED_STATUSES,
    }:
        return Workflow2RequestDecision.WAIT
    # No active or terminal run state recorded: fall back to the approval history.
    if Workflow2Approval.STATUS_REJECTED in approval_statuses:
        return Workflow2RequestDecision.REJECT
    return Workflow2RequestDecision.FAIL


def _approval_statuses_for_run(run: Workflow2Run | Any) -> set[str]:
    """Return all approval statuses recorded for one persisted workflow run."""
    if not isinstance(run, Workflow2Run) or run.pk is None:
        return set()

    return set(Workflow2Approval.objects.filter(instance__run=run).values_list('status', flat=True))
