# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Device-scoped workflow templates and lifecycle triggers."""

from __future__ import annotations

from datetime import timedelta
from io import StringIO
from typing import Any
from unittest.mock import Mock

import pytest
from django.core.management import call_command
from django.utils import timezone, translation
from django_q.models import Schedule

from management.models import NotificationConfig, NotificationModel
from pki.models import CertificateModel
from pki.tests.credential_helpers import issue_test_credential
from workflows2.events.triggers import Triggers
from workflows2.integrations.expiry import check_workflow_expiry
from workflows2.models import Workflow2Definition, Workflow2Run
from workflows2.services.definitions import WorkflowDefinitionService
from workflows2.services.dispatch import EventSource, WorkflowDispatchService
from workflows2.services.device_templates import (
    WorkflowScope,
    get_workflow_template,
    workflow_templates,
    workflow_templates_for,
    workflow_trigger_options,
)

pytestmark = pytest.mark.django_db


def _scope(device: Any) -> WorkflowScope:
    return WorkflowScope(kind='device', pk=device.pk, name=device.common_name)


def _create_from_template(
    scope: WorkflowScope, key: str, recipient: str = 'ops@example.com', webhook_url: str = ''
) -> list[Workflow2Definition]:
    template = get_workflow_template(key)
    assert template is not None
    service = WorkflowDefinitionService()
    created = []
    for _name, yaml_text in template.builder(
        scope,
        recipient if template.requires_recipient else '',
        webhook_url if template.requires_webhook_url else '',
    ):
        definition, result = service.create_definition(enabled=True, yaml_text=yaml_text)
        assert result.ok, result.error
        assert definition is not None
        created.append(definition)
    return created


def test_workflow_templates_compile_and_scope(device_instance: dict[str, Any]) -> None:
    """Every topology template compiles, is enabled, and targets only its scope."""
    device = device_instance['device']
    scope = _scope(device)
    keys = {template.key for template in workflow_templates()}
    assert {'approval_enrollment', 'email_issued', 'email_revoked', 'email_expiring', 'onboarding_handover'} <= keys
    for template in workflow_templates_for('device'):
        definitions = template.builder(
            scope,
            'ops@example.com' if template.requires_recipient else '',
            'http://10.0.0.5/hook' if template.requires_webhook_url else '',
        )
        assert definitions
        for name, yaml_text in definitions:
            result = WorkflowDefinitionService().compile_yaml(yaml_text)
            assert result.ok, result.error
            assert result.ir is not None
            assert result.ir['name'] == name
            sources = result.ir['trigger']['sources']
            assert sources['trustpoint'] is False
            assert sources['device_ids'] == [str(device.pk)]

    for kind, source_key in (('domain', 'domain_ids'), ('ca', 'ca_ids')):
        scoped = WorkflowScope(kind=kind, pk=42, name=f'{kind}-name')
        _name, yaml_text = get_workflow_template('email_issued').builder(scoped, 'ops@example.com')[0]
        result = WorkflowDefinitionService().compile_yaml(yaml_text)
        assert result.ok, result.error
        assert result.ir is not None
        assert result.ir['trigger']['sources'][source_key] == [42]

    approvals = _create_from_template(scope, 'approval_enrollment')
    assert {definition.trigger_on for definition in approvals} == {
        Triggers.CMP_INITIALIZATION,
        Triggers.CMP_CERTIFICATION,
        Triggers.EST_SIMPLEENROLL,
        Triggers.REST_ENROLL,
    }


def test_device_shortcut_offers_webhook_tools() -> None:
    """Credential and onboarding triggers expose Mail and Webhook actions for device scope."""
    triggers = {item['key']: item for item in workflow_trigger_options(workflow_templates_for('device'))}
    for trigger_key in ('email_issued', 'email_revoked', 'email_expiring', 'onboarding_handover'):
        tools = {tool['key']: tool for tool in triggers[trigger_key]['tools']}
        assert 'webhook' in tools
        assert tools['webhook']['requires_webhook_url'] is True
        assert any(tool['key'] != 'webhook' for tool in tools.values())


def test_device_webhook_templates_compile_and_target_scope(device_instance: dict[str, Any]) -> None:
    """Each scoped webhook shortcut compiles and targets only its device."""
    device = device_instance['device']
    scope = _scope(device)
    expected = {
        'webhook_issued': Triggers.CERTIFICATE_ISSUED,
        'webhook_revoked': Triggers.CERTIFICATE_REVOKED,
        'webhook_expiring': Triggers.CERTIFICATE_EXPIRING,
        'webhook_onboarding_handover': Triggers.CERTIFICATE_ISSUED,
    }
    for key, trigger_on in expected.items():
        (definition,) = _create_from_template(scope, key, webhook_url='http://10.0.0.5/hook')
        assert definition.enabled
        assert definition.trigger_on == trigger_on
        assert definition.ir_json['trigger']['sources']['device_ids'] == [str(device.pk)]
        assert 'http://10.0.0.5/hook' in definition.yaml_text
        assert definition.ir_json['workflow']['steps']['call']['type'] == 'webhook'


@pytest.mark.parametrize('trigger', [Triggers.CMP_INITIALIZATION, Triggers.CMP_CERTIFICATION])
def test_cmp_shortcut_dispatches_review(device_instance: dict[str, Any], trigger: str) -> None:
    """Both CMP enrollment requests select exactly one approval for the chosen device."""
    device = device_instance['device']
    _create_from_template(_scope(device), 'approval_enrollment')
    service = WorkflowDispatchService()
    event = {'phase': 'before_issuance'}
    assert not service.emit_event(on=trigger, event=event, source=EventSource(device_id=device.pk + 1))
    instances = service.emit_event(on=trigger, event=event, source=EventSource(device_id=device.pk))
    assert len(instances) == 1
    assert instances[0].current_step == 'review'


def test_expiry_schedule_tracks_subscriptions(device_instance: dict[str, Any]) -> None:
    """Disable the fallback job with the last expiry definition and restore it on re-enable."""
    scope = _scope(device_instance['device'])
    (definition,) = _create_from_template(scope, 'email_expiring')
    jobs = Schedule.objects.filter(func='workflows2.integrations.expiry.check_workflow_expiry')
    assert jobs.count() == 1
    definition.enabled = False
    definition.save(update_fields=['enabled'])
    assert not jobs.exists()
    definition.enabled = True
    definition.save(update_fields=['enabled'])
    assert jobs.count() == 1
    definition.delete()
    assert not jobs.exists()


def test_expiry_restore_tolerates_partial_schema(monkeypatch: pytest.MonkeyPatch) -> None:
    """Post-migrate restoration must not break partial migrations with missing tables."""
    from django.apps import apps
    from django.db import DatabaseError

    from workflows2.integrations import expiry

    monkeypatch.setattr(expiry, 'sync_expiry_schedule', Mock(side_effect=DatabaseError('missing table')))
    expiry.restore_expiry_schedule(apps.get_app_config('workflows2'), apps=apps)


def test_expiry_sweep_emits_expiring_event_once(tls_client_credential_instance: dict[str, Any]) -> None:
    """The certificate expiry sweep starts a certificate.expiring workflow run without duplicates."""
    data = tls_client_credential_instance
    device, issued = data['device'], data['issued_credential']
    _create_from_template(_scope(device), 'email_expiring')
    now = timezone.now()
    CertificateModel.objects.filter(pk=issued.credential.certificate_id).update(
        not_valid_before=now - timedelta(days=1),
        not_valid_after=now + timedelta(days=3),
    )
    config = NotificationConfig.get()
    config.cert_expiry_warning_days = 7
    config.save(update_fields=['cert_expiry_warning_days'])

    assert not config.enabled
    assert Schedule.objects.filter(func='workflows2.integrations.expiry.check_workflow_expiry').exists()
    check_workflow_expiry()
    call_command('run_all_notifications', stdout=StringIO())
    assert not NotificationModel.objects.filter(event='CERTIFICATE_EXPIRING').exists()
    assert Workflow2Run.objects.filter(trigger_on=Triggers.CERTIFICATE_EXPIRING).count() == 1
    call_command('check_certificate_validity', stdout=StringIO())

    runs = Workflow2Run.objects.filter(trigger_on=Triggers.CERTIFICATE_EXPIRING)
    assert runs.count() == 1
    run = runs.get()
    assert run.event_json['certificate']['id'] == issued.credential.certificate_id
    assert run.event_json['device']['id'] == device.pk


def test_onboarding_handover_matches_only_first_domain_credential(
    tls_client_credential_instance: dict[str, Any],
) -> None:
    """The handover template filters issued events to the first device domain credential."""
    device = tls_client_credential_instance['device']
    _create_from_template(_scope(device), 'onboarding_handover')

    with translation.override('de'):
        issue_test_credential(device, 'domain_credential', common_name='First domain credential')
    issue_test_credential(device, 'domain_credential', common_name='Second domain credential')

    runs = Workflow2Run.objects.filter(trigger_on=Triggers.CERTIFICATE_ISSUED)
    assert runs.count() == 1
    event = runs.get().event_json
    assert event['certificate']['issued_credential_type'] == 'domain_credential'
    assert event['certificate']['first_domain_credential'] is True
