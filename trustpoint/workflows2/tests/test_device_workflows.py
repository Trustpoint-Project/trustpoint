# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Device-scoped workflow templates and lifecycle triggers."""

from __future__ import annotations

from datetime import timedelta
from io import StringIO
from typing import Any

import pytest
from django.core.management import call_command
from django.utils import timezone

from management.models import NotificationConfig
from pki.models import CertificateModel
from pki.tests.credential_helpers import issue_test_credential
from workflows2.events.triggers import Triggers
from workflows2.models import Workflow2Definition, Workflow2Run
from workflows2.services.definitions import WorkflowDefinitionService
from workflows2.services.device_templates import WorkflowScope, get_workflow_template, workflow_templates, workflow_templates_for

pytestmark = pytest.mark.django_db


def _scope(device: Any) -> WorkflowScope:
    return WorkflowScope(kind='device', pk=device.pk, name=device.common_name)


def _create_from_template(
    scope: WorkflowScope, key: str, recipient: str = 'ops@example.com'
) -> list[Workflow2Definition]:
    template = get_workflow_template(key)
    assert template is not None
    service = WorkflowDefinitionService()
    created = []
    for _name, yaml_text in template.builder(scope, recipient if template.requires_recipient else ''):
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
        Triggers.EST_SIMPLEENROLL,
        Triggers.REST_ENROLL,
    }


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

    for _ in range(2):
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

    issue_test_credential(device, 'domain_credential', common_name='First domain credential')
    issue_test_credential(device, 'domain_credential', common_name='Second domain credential')

    runs = Workflow2Run.objects.filter(trigger_on=Triggers.CERTIFICATE_ISSUED)
    assert runs.count() == 1
    event = runs.get().event_json
    assert event['certificate']['issued_credential_type'] == 'domain_credential'
    assert event['certificate']['first_domain_credential'] is True
