# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Orchestrate issuance, job snapshots, and Django-Q2 execution."""

from __future__ import annotations

import datetime as dt
from typing import TYPE_CHECKING, cast

from django.conf import settings
from django.core.exceptions import ValidationError
from django.db import transaction
from django.db.models import Q
from django.utils import timezone
from django.utils.translation import gettext_lazy as _
from django_q.tasks import async_task

from web_ui_automation.issuance import get_issuance_adapter
from web_ui_automation.models import AutomationOperation, JobStatus, WebUiAutomationAssignedProfile, WebUiAutomationJob
from web_ui_automation.services import create_job, record_job_failure

if TYPE_CHECKING:
    from django.contrib.auth.models import AbstractBaseUser

STALE_JOB_AGE = dt.timedelta(hours=6)
STALE_RUNNING_JOB_AGE = dt.timedelta(seconds=cast('int', settings.Q_CLUSTER['timeout']) + 60)


class ActiveJobConflictError(ValidationError):
    """Another automation job is already queued or running for this assignment."""


@transaction.atomic
def recover_stale_jobs(assignment: WebUiAutomationAssignedProfile) -> None:
    """Mark work abandoned by the queue or worker failed before checking for conflicts."""
    assignment = WebUiAutomationAssignedProfile.objects.select_for_update().get(pk=assignment.pk)
    now = timezone.now()
    stale_jobs = assignment.jobs.filter(
        Q(status=JobStatus.RUNNING, started_at__lt=now - STALE_RUNNING_JOB_AGE)
        | Q(status=JobStatus.QUEUED, created_at__lt=now - STALE_JOB_AGE)
    )
    for stale_job in stale_jobs:
        record_job_failure(
            stale_job,
            failed_step_id='',
            failure_category='StaleJob',
            error_message=str(_('The worker stopped before this job finished.')),
        )


def queue_operation(
    assignment: WebUiAutomationAssignedProfile,
    operation: str,
    *,
    actor: AbstractBaseUser | None = None,
    is_automatic: bool = False,
) -> WebUiAutomationJob:
    """Recover abandoned work, then prepare and enqueue a new job."""
    recover_stale_jobs(assignment)
    with transaction.atomic():
        assignment = WebUiAutomationAssignedProfile.objects.select_for_update().get(pk=assignment.pk)
        return _queue_operation(assignment, operation, actor=actor, is_automatic=is_automatic)


def _queue_operation(
    assignment: WebUiAutomationAssignedProfile,
    operation: str,
    *,
    actor: AbstractBaseUser | None,
    is_automatic: bool,
) -> WebUiAutomationJob:
    """Prepare and enqueue while the assignment is locked."""
    if is_automatic and (not assignment.automatic_renewal_enabled or not assignment.is_due_for_renewal):
        raise ActiveJobConflictError(_('This assignment is no longer due for automatic renewal.'))

    active_statuses = [JobStatus.QUEUED, JobStatus.RUNNING]
    if is_automatic:
        active_statuses.append(JobStatus.AWAITING_CONFIRMATION)
    if assignment.jobs.filter(status__in=active_statuses).exists():
        raise ActiveJobConflictError(_('Complete the current automation job before starting another.'))

    assignment.automation_device.validate_https_endpoints()
    prepared = None
    if operation in {AutomationOperation.ONBOARD, AutomationOperation.RENEW}:
        adapter = get_issuance_adapter()
        prepared = (
            adapter.prepare_onboarding(assignment)
            if operation == AutomationOperation.ONBOARD
            else adapter.prepare_renewal(assignment)
        )

    job = create_job(
        assignment,
        operation,
        actor=actor,
        prepared=prepared,
        is_automatic=is_automatic,
    )

    transaction.on_commit(lambda: async_task('web_ui_automation.tasks.execute_web_ui_automation_job', job.pk))

    return job
