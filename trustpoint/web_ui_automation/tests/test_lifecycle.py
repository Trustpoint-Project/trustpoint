# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Verify Web UI automation against Trustpoint's device issuance pipeline."""

import datetime as dt
import time
from http import HTTPStatus
from pathlib import Path
from typing import Any
from unittest.mock import Mock, create_autospec

import pytest
from cryptography import x509
from cryptography.hazmat.primitives.serialization import pkcs12
from django.core.exceptions import ValidationError
from django.core.management import call_command
from django.test import Client
from django.urls import reverse
from django.utils import timezone
from django_q.exceptions import TimeoutException
from django_q.models import Schedule
from playwright.sync_api import Browser

from devices.models import DeviceModel
from management.models import SecurityConfig
from onboarding.enums import NoOnboardingPkiProtocol
from pki.models.cert_profile import CertificateProfileModel
from pki.models.certificate import RevokedCertificateModel
from pki.models.domain import DomainAllowedCertificateProfileModel
from web_ui_automation.executor import (
    ExecutionContext,
    VerificationSummary,
    _create_browser_context,
    _execute_step,
    execute_job,
)
from web_ui_automation.forms import WebUiAutomationDeviceCreateForm, WebUiAutomationDeviceUpdateForm
from web_ui_automation.models import (
    AutomationOperation,
    AuthenticationType,
    JobStatus,
    WebUiAutomationAssignedProfile,
    WebUiAutomationJob,
    WebUiAutomationProfileDefinition,
)
from web_ui_automation.orchestration import STALE_JOB_AGE, STALE_RUNNING_JOB_AGE, queue_operation
from web_ui_automation.services import confirm_job, enable_automatic_renewal, revoke_assignment_certificate
from web_ui_automation.tasks import enqueue_due_renewals


@pytest.fixture
def assignment(
    domain_instance: dict[str, Any],
    monkeypatch: pytest.MonkeyPatch,
) -> WebUiAutomationAssignedProfile:
    """Create a Web UI device paired with the bundled certificate workflow."""
    domain = domain_instance['domain']
    SecurityConfig.objects.update_or_create(
        pk=1,
        defaults={'permitted_no_onboarding_pki_protocols': [NoOnboardingPkiProtocol.WEB_UI]},
    )
    monkeypatch.setattr(
        'request.template_vars._tls_ip_variables', lambda: {'tls_certificate.ip_address.1': '192.0.2.1'}
    )
    call_command('create_default_cert_profiles')
    call_command('create_default_web_ui_profile_definitions')
    cert_profile = CertificateProfileModel.objects.get(unique_name='tls_server')
    DomainAllowedCertificateProfileModel.objects.get_or_create(domain=domain, certificate_profile=cert_profile)
    definition = WebUiAutomationProfileDefinition.objects.get(name='Nginx Proxy Manager Custom Certificate Upload')

    form = WebUiAutomationDeviceCreateForm(
        data={
            'common_name': 'web-ui.example.test',
            'domain': domain.pk,
            'base_url': 'https://web-ui.example.test',
            'authentication_type': 'FORM_LOGIN',
            'username': 'fixture-user',
            'password': 'fixture-password',
        }
    )
    assert form.is_valid(), form.errors
    automation_device = form.save()
    assert automation_device.device.device_type == DeviceModel.DeviceType.WEB_UI_AUTOMATION
    assert automation_device.device.no_onboarding_config is not None
    assert automation_device.device.no_onboarding_config.get_pki_protocols() == [NoOnboardingPkiProtocol.WEB_UI]
    return WebUiAutomationAssignedProfile.objects.create(
        automation_device=automation_device,
        workflow_definition=definition,
    )


def test_onboarding_and_renewal_keep_the_current_credential_until_confirmation(
    assignment: WebUiAutomationAssignedProfile,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Issue and package real certificates while substituting the browser interaction."""
    definition = assignment.workflow_definition

    def verify_artifact(job: WebUiAutomationJob, runtime: ExecutionContext) -> VerificationSummary:
        cert = x509.load_pem_x509_certificate(runtime.artifacts['certificate_pem'].read_bytes())
        assert job.candidate_certificate is not None
        assert cert == job.candidate_certificate.get_certificate_serializer().as_crypto()
        return VerificationSummary()

    monkeypatch.setattr('web_ui_automation.executor._execute_browser_profile', verify_artifact)
    onboard = queue_operation(assignment, AutomationOperation.ONBOARD)
    with pytest.raises(ValidationError, match='Complete the current automation job'):
        queue_operation(assignment, AutomationOperation.ONBOARD)
    execute_job(onboard.pk)
    onboard.refresh_from_db()
    assignment.refresh_from_db()
    assert onboard.status == JobStatus.AWAITING_CONFIRMATION
    assert assignment.issued_credential_id is None
    confirm_job(onboard)
    assignment.refresh_from_db()
    assert assignment.issued_credential_id == onboard.candidate_credential_id
    assert assignment.current_certificate is not None
    initial_certificate = assignment.current_certificate.get_certificate_serializer().as_crypto()

    def verify_pkcs12(job: WebUiAutomationJob, runtime: ExecutionContext) -> VerificationSummary:
        key, cert, _chain = pkcs12.load_key_and_certificates(
            runtime.artifacts['pkcs12_p12'].read_bytes(),
            None,
        )
        assert cert is not None
        assert key is not None
        assert cert.public_key() == initial_certificate.public_key()
        assert job.candidate_certificate is not None
        assert cert == job.candidate_certificate.get_certificate_serializer().as_crypto()
        return VerificationSummary()

    definition.profile = {**definition.profile, 'encoding': 'PKCS12'}
    definition.save()
    monkeypatch.setattr('web_ui_automation.executor._execute_browser_profile', verify_pkcs12)
    renew = queue_operation(assignment, AutomationOperation.RENEW)
    execute_job(renew.pk)
    renew.refresh_from_db()
    assignment.refresh_from_db()
    assert renew.status == JobStatus.AWAITING_CONFIRMATION
    assert assignment.issued_credential_id == onboard.candidate_credential_id
    confirm_job(renew)
    assignment.refresh_from_db()
    assert assignment.issued_credential_id == renew.candidate_credential_id
    assert assignment.current_certificate == renew.candidate_certificate

    enable_automatic_renewal(assignment)
    assert Schedule.objects.filter(
        func='web_ui_automation.tasks.enqueue_due_renewals',
        schedule_type=Schedule.HOURLY,
    ).exists()
    revoked, _message = revoke_assignment_certificate(assignment)
    assert revoked
    assignment.refresh_from_db()
    assert not assignment.automatic_renewal_enabled
    assert RevokedCertificateModel.objects.filter(certificate=renew.candidate_certificate).exists()


def test_web_ui_pages_render_for_device_managers(
    assignment: WebUiAutomationAssignedProfile,
    admin_client: Client,
) -> None:
    """Check that the imported templates resolve on the current URL configuration."""
    device_id = assignment.automation_device_id
    pages = (
        ('devices', {}),
        ('device-clm', {'pk': device_id}),
        ('assignments', {'device_id': device_id}),
        ('profile-create', {}),
        ('profile-edit', {'pk': assignment.workflow_definition_id}),
        ('renewal-config', {'device_id': device_id, 'pk': assignment.pk}),
    )
    for name, kwargs in pages:
        response = admin_client.get(reverse(f'web_ui_automation:{name}', kwargs=kwargs))
        assert response.status_code == HTTPStatus.OK

    # The renewal toggle must redirect instead of raising NoReverseMatch.
    response = admin_client.post(reverse('web_ui_automation:renewal-enable', kwargs={'pk': assignment.pk}))
    assert response.status_code == HTTPStatus.FOUND


def _onboard(assignment: WebUiAutomationAssignedProfile, monkeypatch: pytest.MonkeyPatch) -> None:
    """Run onboarding with the browser substituted and confirm the job."""
    monkeypatch.setattr(
        'web_ui_automation.executor._execute_browser_profile',
        lambda _job, _runtime: VerificationSummary(),
    )
    job = queue_operation(assignment, AutomationOperation.ONBOARD)
    execute_job(job.pk)
    confirm_job(job)
    assignment.refresh_from_db()


def test_renewal_config_page_enables_the_hourly_schedule(
    assignment: WebUiAutomationAssignedProfile,
    admin_client: Client,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Enabling renewal through the config page must create the queue schedule."""
    _onboard(assignment, monkeypatch)

    response = admin_client.post(
        reverse(
            'web_ui_automation:renewal-config',
            kwargs={'device_id': assignment.automation_device_id, 'pk': assignment.pk},
        ),
        {
            'renewal_days': 30,
            'renewal_mode': 'BEFORE_EXPIRY',
            'automatic_renewal_enabled': 'on',
        },
    )

    assert response.status_code == HTTPStatus.FOUND
    assignment.refresh_from_db()
    assert assignment.automatic_renewal_enabled
    assert Schedule.objects.filter(
        func='web_ui_automation.tasks.enqueue_due_renewals',
        schedule_type=Schedule.HOURLY,
    ).exists()


def test_unexpected_error_fails_the_job_instead_of_leaving_it_running(
    assignment: WebUiAutomationAssignedProfile,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An unexpected exception type must fail the job so the assignment stays usable."""

    def raise_type_error(_job: WebUiAutomationJob, _runtime: ExecutionContext) -> VerificationSummary:
        msg = 'malformed step'
        raise TypeError(msg)

    monkeypatch.setattr('web_ui_automation.executor._execute_browser_profile', raise_type_error)
    job = queue_operation(assignment, AutomationOperation.ONBOARD)
    execute_job(job.pk)

    job.refresh_from_db()
    assert job.status == JobStatus.FAILED
    assert job.failure_category == 'TypeError'


def test_stale_running_job_is_failed_before_the_next_job_is_queued(
    assignment: WebUiAutomationAssignedProfile,
) -> None:
    """A job left RUNNING by a dead worker must not block the assignment forever."""
    job = queue_operation(assignment, AutomationOperation.ONBOARD)
    WebUiAutomationJob.objects.filter(pk=job.pk).update(
        status=JobStatus.RUNNING,
        started_at=timezone.now() - STALE_JOB_AGE,
    )

    next_job = queue_operation(assignment, AutomationOperation.ONBOARD)

    job.refresh_from_db()
    assert job.status == JobStatus.FAILED
    assert job.failed_step_id == ''
    assert next_job.pk != job.pk


def test_stale_queued_job_is_failed_before_the_next_job_is_queued(
    assignment: WebUiAutomationAssignedProfile,
) -> None:
    """A job left QUEUED by a lost queue task must not block the assignment forever."""
    job = queue_operation(assignment, AutomationOperation.ONBOARD)
    WebUiAutomationJob.objects.filter(pk=job.pk).update(
        status=JobStatus.QUEUED,
        created_at=timezone.now() - STALE_JOB_AGE,
    )

    next_job = queue_operation(assignment, AutomationOperation.ONBOARD)

    job.refresh_from_db()
    assert job.status == JobStatus.FAILED
    assert next_job.pk != job.pk


def test_due_renewal_is_skipped_while_another_job_is_active(
    assignment: WebUiAutomationAssignedProfile,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A conflict must skip the renewal for now instead of switching it off."""
    _onboard(assignment, monkeypatch)
    assignment.automatic_renewal_enabled = True
    assignment.next_certificate_update_scheduled = timezone.now() - dt.timedelta(hours=1)
    assignment.save()
    WebUiAutomationJob.objects.create(
        assignment=assignment,
        operation=AutomationOperation.INVENTORY,
        profile_snapshot=assignment.workflow_definition.profile,
        profile_checksum=assignment.workflow_definition.checksum,
    )

    assert enqueue_due_renewals() == 0
    assignment.refresh_from_db()
    assert assignment.automatic_renewal_enabled


def test_retry_recovers_stale_job_through_start_view(
    assignment: WebUiAutomationAssignedProfile, admin_client: Client
) -> None:
    """A stale job should be failed and replaced through the regular retry endpoint."""
    job = queue_operation(assignment, AutomationOperation.ONBOARD)
    WebUiAutomationJob.objects.filter(pk=job.pk).update(
        status=JobStatus.RUNNING,
        started_at=timezone.now() - STALE_RUNNING_JOB_AGE,
    )
    response = admin_client.post(
        reverse('web_ui_automation:operation-run', kwargs={'pk': assignment.pk, 'operation': 'onboard'})
    )
    job.refresh_from_db()
    replacement = assignment.jobs.exclude(pk=job.pk).get()
    assert job.status == JobStatus.FAILED
    assert response.url == reverse('web_ui_automation:job-detail', kwargs={'pk': replacement.pk})


def test_scheduler_records_stale_renewal(
    assignment: WebUiAutomationAssignedProfile,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An abandoned renewal must enter the normal failure and notification path."""
    _onboard(assignment, monkeypatch)
    assignment.next_certificate_update_scheduled = timezone.now() - dt.timedelta(hours=1)
    assignment.save(update_fields=['next_certificate_update_scheduled'])
    enable_automatic_renewal(assignment)
    job = queue_operation(assignment, AutomationOperation.RENEW, is_automatic=True)
    WebUiAutomationJob.objects.filter(pk=job.pk).update(
        status=JobStatus.RUNNING,
        started_at=timezone.now() - STALE_RUNNING_JOB_AGE,
    )

    assert enqueue_due_renewals() == 0
    job.refresh_from_db()
    assignment.refresh_from_db()
    assert job.status == JobStatus.FAILED
    assert not assignment.automatic_renewal_enabled


def test_worker_timeout_records_failure(
    assignment: WebUiAutomationAssignedProfile,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A Django-Q2 timeout must update the lifecycle job before returning to the queue."""
    monkeypatch.setattr('web_ui_automation.executor._execute_browser_profile', Mock(side_effect=TimeoutException()))
    job = queue_operation(assignment, AutomationOperation.ONBOARD)
    execute_job(job.pk)
    job.refresh_from_db()
    assert job.status == JobStatus.FAILED
    assert job.failure_category == 'TimeoutException'


def test_browser_step_timeout_is_bounded_by_job_budget() -> None:
    """A profile cannot request a step that extends beyond the browser deadline."""
    assert 0 < ExecutionContext().remaining_timeout(300_000) < 120_000
    with pytest.raises(TimeoutError):
        ExecutionContext(deadline=time.monotonic() - 1).remaining_timeout()


@pytest.mark.parametrize('change_credentials', [False, True])
def test_job_fails_before_browser_when_device_settings_change(
    assignment: WebUiAutomationAssignedProfile,
    monkeypatch: pytest.MonkeyPatch,
    *,
    change_credentials: bool,
) -> None:
    """Queued jobs must stay bound to the endpoint and credentials they were approved for."""
    job = queue_operation(assignment, AutomationOperation.ONBOARD)
    device = assignment.automation_device
    if change_credentials:
        device.set_credentials('fixture-user', 'replacement-password')
    else:
        device.base_url = 'https://replacement.example.test'
        device.save(update_fields=['base_url'])
    browser = Mock()
    monkeypatch.setattr('web_ui_automation.executor._execute_browser_profile', browser)
    execute_job(job.pk)

    browser.assert_not_called()
    job.refresh_from_db()
    assert job.status == JobStatus.FAILED


@pytest.mark.parametrize('matches', [False, True])
def test_unattended_renewal_requires_live_candidate(
    assignment: WebUiAutomationAssignedProfile,
    monkeypatch: pytest.MonkeyPatch,
    *,
    matches: bool,
) -> None:
    """A finished browser workflow can promote the candidate only after a live match."""
    device = assignment.automation_device
    device.verification_url = 'https://service.example.test:8443'
    device.save(update_fields=['verification_url'])
    _onboard(assignment, monkeypatch)
    before = assignment.issued_credential_id
    assignment.next_certificate_update_scheduled = timezone.now() - dt.timedelta(hours=1)
    assignment.save(update_fields=['next_certificate_update_scheduled'])
    enable_automatic_renewal(assignment)
    probe = Mock(side_effect=None if matches else ValueError('Live certificate still differs'))
    monkeypatch.setattr('web_ui_automation.executor._verify_tls_fingerprint', probe)
    job = queue_operation(assignment, AutomationOperation.RENEW, is_automatic=True)
    execute_job(job.pk)

    job.refresh_from_db()
    assignment.refresh_from_db()
    assert job.candidate_certificate is not None
    assert probe.call_args.args == (device.verification_url, job.candidate_certificate.sha256_fingerprint)
    assert job.status == (JobStatus.COMPLETED if matches else JobStatus.AWAITING_CONFIRMATION)
    assert assignment.issued_credential_id == (job.candidate_credential_id if matches else before)
    assert assignment.automatic_renewal_enabled is matches


def test_management_url_requires_https(assignment: WebUiAutomationAssignedProfile) -> None:
    """The create and edit forms must reject unencrypted management endpoints."""
    data = {
        'common_name': assignment.automation_device.device.common_name,
        'base_url': 'http://web-ui.example.test',
        'authentication_type': 'FORM_LOGIN',
        'username': 'fixture-user',
        'password': 'fixture-password',
    }
    assert 'base_url' in WebUiAutomationDeviceCreateForm(data=data).errors
    assert 'base_url' in WebUiAutomationDeviceUpdateForm(assignment.automation_device, data=data).errors


def test_browser_uses_https_validation_and_scopes_basic_credentials(assignment: WebUiAutomationAssignedProfile) -> None:
    """Chromium must use its normal TLS checks and scope Basic auth to the configured origin."""
    device = assignment.automation_device
    device.authentication_type = AuthenticationType.HTTP_BASIC
    device.save(update_fields=['authentication_type'])
    job = queue_operation(assignment, AutomationOperation.ONBOARD)
    browser = create_autospec(Browser)
    runtime = ExecutionContext(values={'device_username': 'fixture-user', 'device_password': 'fixture-password'})
    _create_browser_context(browser, job, runtime)

    options = browser.new_context.call_args.kwargs
    assert not options.get('ignore_https_errors', False)
    assert options['http_credentials']['origin'] == device.base_url


def test_upload_uses_generated_artifact_even_if_an_output_has_the_same_name(
    assignment: WebUiAutomationAssignedProfile,
    tmp_path: Path,
) -> None:
    """Keep browser output and the generated upload paths separate at execution."""
    job = queue_operation(assignment, AutomationOperation.ONBOARD)
    artifact = tmp_path / 'certificate.pem'
    runtime = ExecutionContext(
        artifacts={'certificate_pem': artifact},
        output_values={'certificate_pem': str(tmp_path / 'other.pem')},
    )
    page = Mock(url=assignment.automation_device.base_url)
    _execute_step(
        job,
        page,
        {'action': 'upload', 'selector': 'input[type=file]', 'artifact': '{{ certificate_pem }}'},
        runtime,
    )

    upload = page.locator.return_value.first.set_input_files
    assert upload.call_args.args == (artifact,)
