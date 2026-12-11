# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Django-Q2 tasks for Web UI automation execution and maintenance."""

from __future__ import annotations

from django.core.exceptions import ImproperlyConfigured, ValidationError

from onboarding.enums import OnboardingStatus
from web_ui_automation.executor import execute_job
from web_ui_automation.models import AutomationOperation, WebUiAutomationAssignedProfile
from web_ui_automation.orchestration import ActiveJobConflictError, queue_operation


def execute_web_ui_automation_job(job_id: int) -> None:
    """Django-Q2 entry point for executing one queued automation job."""
    execute_job(job_id)


def enqueue_due_renewals() -> int:
    """Queue all eligible automatic renewals that are currently due."""
    queued = 0
    assignments = WebUiAutomationAssignedProfile.objects.filter(
        enabled=True,
        automatic_renewal_enabled=True,
        onboarding_status=OnboardingStatus.ONBOARDED,
    ).select_related('workflow_definition', 'issued_credential__credential__certificate')
    for assignment in assignments:
        if not assignment.is_due_for_renewal:
            continue
        try:
            queue_operation(assignment, AutomationOperation.RENEW, is_automatic=True)
        except ActiveJobConflictError:
            # Another job won the race; the assignment stays eligible for the next run.
            continue
        except (ImproperlyConfigured, ValidationError, ValueError):
            assignment.disable_automatic_renewal()
            continue
        queued += 1
    return queued
