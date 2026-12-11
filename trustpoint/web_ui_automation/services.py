# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Application services for Web UI automation lifecycle management."""

from __future__ import annotations

import copy
from typing import TYPE_CHECKING

from django.core.exceptions import ValidationError
from django.db import transaction
from django.utils import timezone
from django.utils.translation import gettext_lazy as _
from django_q.models import Schedule

from management.models.audit_log import AuditLog
from onboarding.enums import OnboardingStatus
from pki.models.certificate import RevokedCertificateModel
from pki.services.revocation import revoke_primary_certificate
from web_ui_automation.audit import WebUiAuditOperation, write_audit_entry
from web_ui_automation.models import (
    AutomationOperation,
    JobResult,
    JobStatus,
    WebUiAutomationAssignedProfile,
    WebUiAutomationJob,
)
from web_ui_automation.notifications import create_job_attention_notification
from web_ui_automation.schema import profile_supports_operation

if TYPE_CHECKING:
    from django.contrib.auth.models import AbstractBaseUser

    from web_ui_automation.issuance import PreparedCredential


@transaction.atomic
def create_job(
    assignment: WebUiAutomationAssignedProfile,
    operation: str,
    *,
    actor: AbstractBaseUser | None = None,
    prepared: PreparedCredential | None = None,
    is_automatic: bool = False,
) -> WebUiAutomationJob:
    """Create an immutable job snapshot after validating execution preconditions."""
    if not assignment.enabled:
        raise ValidationError(_('The assigned profile is disabled.'))
    if not profile_supports_operation(assignment.workflow_definition.profile, operation):
        raise ValidationError(_('The profile does not define operation %(operation)s.') % {'operation': operation})
    if operation in {AutomationOperation.ONBOARD, AutomationOperation.RENEW} and prepared is None:
        raise ValidationError(_('A candidate certificate is required for this operation.'))
    if operation == AutomationOperation.RENEW and is_automatic:
        assignment.validate_automatic_renewal_eligibility()

    assignment.workflow_definition.validate_before_execution()
    profile_snapshot = copy.deepcopy(assignment.workflow_definition.profile)
    job = WebUiAutomationJob.objects.create(
        assignment=assignment,
        operation=operation,
        profile_snapshot=profile_snapshot,
        profile_checksum=assignment.workflow_definition.checksum,
        configuration_checksum=assignment.execution_configuration_checksum(),
        candidate_credential=prepared.issued_credential if prepared else None,
        candidate_certificate=prepared.candidate_certificate if prepared else None,
        initiated_by=actor,  # type: ignore[misc]
        is_automatic=is_automatic,
    )
    audit_operation = (
        WebUiAuditOperation.ONBOARDING_STARTED
        if operation == AutomationOperation.ONBOARD
        else WebUiAuditOperation.RENEWAL_STARTED
    )
    if operation != AutomationOperation.INVENTORY:
        write_audit_entry(
            audit_operation,
            assignment,
            actor=actor,
            details={'job_id': job.pk, 'profile_checksum': job.profile_checksum},
        )
    return job


@transaction.atomic
def record_job_failure(
    job: WebUiAutomationJob,
    *,
    failed_step_id: str,
    failure_category: str,
    error_message: str,
) -> None:
    """Persist a failed result, notify the user, and disable automatic renewal."""
    assignment = (
        WebUiAutomationAssignedProfile.objects.select_for_update().filter(pk=job.assignment_id).order_by('pk').first()
    )
    if assignment is None:
        return
    updated = WebUiAutomationJob.objects.filter(
        pk=job.pk,
        status=job.status,
        status__in=[JobStatus.QUEUED, JobStatus.RUNNING],
    ).update(
        status=JobStatus.FAILED,
        result=JobResult.FAILED,
        failed_step_id=failed_step_id,
        failure_category=failure_category,
        error_message=error_message,
        finished_at=timezone.now(),
    )
    if not updated:
        return
    job.refresh_from_db()
    job.assignment = assignment

    if job.operation == AutomationOperation.RENEW:
        job.assignment.disable_automatic_renewal()
        write_audit_entry(
            WebUiAuditOperation.RENEWAL_FAILED,
            job.assignment,
            details={'job_id': job.pk, 'failed_step_id': failed_step_id},
        )
    elif job.operation == AutomationOperation.ONBOARD:
        job.assignment.onboarding_status = OnboardingStatus.PENDING
        job.assignment.save(update_fields=['onboarding_status', 'updated_at'])
        write_audit_entry(
            WebUiAuditOperation.ONBOARDING_FAILED,
            job.assignment,
            details={'job_id': job.pk, 'failed_step_id': failed_step_id},
        )
    create_job_attention_notification(job)


@transaction.atomic
def record_job_success(
    job: WebUiAutomationJob,
    *,
    result: str,
    verification_status: str,
    candidate_verified: bool,
) -> None:
    """Persist a successful execution and apply automatic results when permitted."""
    if result not in {JobResult.SUCCESSFUL, JobResult.PARTIALLY_SUCCESSFUL}:
        msg = 'A successful job must have a successful or partially successful result.'
        raise ValueError(msg)

    assignment = (
        WebUiAutomationAssignedProfile.objects.select_for_update().filter(pk=job.assignment_id).order_by('pk').first()
    )
    if assignment is None:
        return
    job.assignment = assignment
    automatic_renewal = job.is_automatic and job.operation == AutomationOperation.RENEW
    if not job.matches_execution_configuration() or (automatic_renewal and not assignment.automatic_renewal_enabled):
        record_job_failure(
            job,
            failed_step_id='',
            failure_category='ConfigurationChanged',
            error_message=str(_('The device or renewal configuration changed while this job was running.')),
        )
        return
    if automatic_renewal and not candidate_verified:
        result = JobResult.PARTIALLY_SUCCESSFUL

    job.result = result
    job.verification_status = verification_status
    job.finished_at = timezone.now()

    requires_confirmation = (
        result == JobResult.PARTIALLY_SUCCESSFUL
        or job.operation == AutomationOperation.ONBOARD
        or (job.operation == AutomationOperation.RENEW and not job.is_automatic)
    )
    status = JobStatus.AWAITING_CONFIRMATION if requires_confirmation else JobStatus.COMPLETED
    if not WebUiAutomationJob.objects.filter(pk=job.pk, status=JobStatus.RUNNING).update(
        result=job.result,
        verification_status=job.verification_status,
        finished_at=job.finished_at,
        status=status,
    ):
        return
    job.status = status

    if result == JobResult.PARTIALLY_SUCCESSFUL:
        if job.operation == AutomationOperation.RENEW:
            job.assignment.disable_automatic_renewal()
        job.error_message = str(
            _('The live endpoint did not verify the issued certificate.')
            if automatic_renewal and not candidate_verified
            else _('One or more verification postconditions did not pass.')
        )
        job.save(update_fields=['error_message'])
        create_job_attention_notification(job)
    elif automatic_renewal:
        _activate_candidate_certificate(job, job.assignment)
        _mark_assignment_certificate_updated(job.assignment, job.profile_checksum)
        write_audit_entry(
            WebUiAuditOperation.RENEWAL_CONFIRMED,
            job.assignment,
            details={'job_id': job.pk, 'automatic': True},
        )


@transaction.atomic
def confirm_job(job: WebUiAutomationJob, *, actor: AbstractBaseUser | None = None) -> None:
    """Apply explicit user confirmation for onboarding or a manual renewal."""
    assignment = WebUiAutomationAssignedProfile.objects.select_for_update().get(pk=job.assignment_id)
    job = WebUiAutomationJob.objects.select_for_update().get(pk=job.pk)
    if job.status != JobStatus.AWAITING_CONFIRMATION:
        raise ValidationError(_('This job is not awaiting confirmation.'))
    if job.result not in {JobResult.SUCCESSFUL, JobResult.PARTIALLY_SUCCESSFUL}:
        raise ValidationError(_('Only a successful execution can be confirmed.'))
    job.assignment = assignment
    if job.configuration_checksum and not job.matches_execution_configuration():
        raise ValidationError(_('The device or profile configuration changed after this job was queued.'))

    if assignment.jobs.filter(pk__gt=job.pk).exclude(operation=AutomationOperation.INVENTORY).exists():
        raise ValidationError(_('A newer certificate operation superseded this job.'))

    if job.operation == AutomationOperation.ONBOARD:
        _activate_candidate_certificate(job, assignment)
        assignment.onboarding_status = OnboardingStatus.ONBOARDED
        _mark_assignment_certificate_updated(assignment, job.profile_checksum, save=False)
        assignment.save(
            update_fields=[
                'onboarding_status',
                'last_certificate_update',
                'next_certificate_update_scheduled',
                'confirmed_profile_checksum',
                'updated_at',
            ]
        )
        write_audit_entry(
            WebUiAuditOperation.ONBOARDING_CONFIRMED,
            assignment,
            actor=actor,
            details={'job_id': job.pk},
        )
    elif job.operation == AutomationOperation.RENEW:
        _activate_candidate_certificate(job, assignment)
        _mark_assignment_certificate_updated(assignment, job.profile_checksum)
        write_audit_entry(
            WebUiAuditOperation.RENEWAL_CONFIRMED,
            assignment,
            actor=actor,
            details={'job_id': job.pk},
        )
    else:
        raise ValidationError(_('Inventory jobs do not require confirmation.'))

    job.status = JobStatus.COMPLETED
    job.save(update_fields=['status'])


@transaction.atomic
def enable_automatic_renewal(
    assignment: WebUiAutomationAssignedProfile,
    *,
    actor: AbstractBaseUser | None = None,
) -> None:
    """Explicitly enable automatic renewal after validating eligibility."""
    assignment.validate_automatic_renewal_eligibility()
    Schedule.objects.get_or_create(
        name='Web UI automation renewals',
        func='web_ui_automation.tasks.enqueue_due_renewals',
        defaults={'schedule_type': Schedule.HOURLY},
    )
    assignment.automatic_renewal_enabled = True
    assignment.save(update_fields=['automatic_renewal_enabled', 'updated_at'])
    write_audit_entry(WebUiAuditOperation.RENEWAL_ENABLED, assignment, actor=actor)


@transaction.atomic
def disable_automatic_renewal(
    assignment: WebUiAutomationAssignedProfile,
    *,
    actor: AbstractBaseUser | None = None,
    reason: str = '',
) -> None:
    """Explicitly disable automatic renewal and write an audit entry."""
    assignment.disable_automatic_renewal()
    write_audit_entry(
        WebUiAuditOperation.RENEWAL_DISABLED,
        assignment,
        actor=actor,
        details={'reason': reason},
    )


@transaction.atomic
def revoke_assignment_certificate(
    assignment: WebUiAutomationAssignedProfile,
    *,
    actor: AbstractBaseUser | None = None,
) -> tuple[bool, str]:
    """Revoke the current certificate and prevent automatic renewal."""
    assignment = WebUiAutomationAssignedProfile.objects.select_for_update().get(pk=assignment.pk)
    if assignment.issued_credential_id is None:
        return False, str(_('No certificate to revoke.'))

    revoked, message = revoke_primary_certificate(
        assignment.issued_credential_id,
        RevokedCertificateModel.ReasonCode.UNSPECIFIED,
    )
    if revoked:
        if assignment.automatic_renewal_enabled:
            disable_automatic_renewal(assignment, actor=actor, reason='Certificate revoked')
        write_audit_entry(
            AuditLog.OperationType.CREDENTIAL_REVOKED,
            assignment,
            actor=actor,
            details={'issued_credential_id': assignment.issued_credential_id},
        )
    return revoked, message


def _activate_candidate_certificate(
    job: WebUiAutomationJob,
    assignment: WebUiAutomationAssignedProfile,
) -> None:
    """Switch the assignment to the credential that was installed by the job."""
    if job.candidate_credential is None:
        raise ValidationError(_('The job has no candidate credential.'))
    assignment.issued_credential = job.candidate_credential
    assignment.save(update_fields=['issued_credential', 'updated_at'])


def _mark_assignment_certificate_updated(
    assignment: WebUiAutomationAssignedProfile,
    profile_checksum: str,
    *,
    save: bool = True,
) -> None:
    """Update renewal timestamps and confirmed checksum after a successful operation."""
    assignment.last_certificate_update = timezone.now()
    assignment.next_certificate_update_scheduled = None
    assignment.confirmed_profile_checksum = profile_checksum
    if save:
        assignment.save(
            update_fields=[
                'last_certificate_update',
                'next_certificate_update_scheduled',
                'confirmed_profile_checksum',
                'updated_at',
            ]
        )
