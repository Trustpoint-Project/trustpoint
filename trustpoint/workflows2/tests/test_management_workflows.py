# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Management, access and system workflow shortcuts and events."""

from __future__ import annotations

from io import StringIO
from typing import Any

import pytest
from django.contrib.auth import get_user_model
from django.contrib.auth.models import Group
from django.contrib.auth.signals import user_logged_in, user_login_failed
from django.core.management import call_command
from django.urls import reverse
from django.utils import timezone

from management.models import NotificationConfig
from management.models.organization import OrganizationModel
from pki.models import CaModel, CrlModel, DomainModel
from pki.tests.managed_ca_helpers import create_managed_root_ca
from pki.util.x509 import CertificateGenerator
from workflows2.events.triggers import Triggers
from workflows2.models import Workflow2Definition, Workflow2Run
from workflows2.services.definitions import WorkflowDefinitionService
from workflows2.services.device_templates import (
    EVENT_WORKFLOW_TEMPLATES,
    WorkflowScope,
    get_workflow_template,
    workflow_templates_for,
)

pytestmark = pytest.mark.django_db


def _create_from_scope(scope: WorkflowScope, key: str, recipient: str = 'ops@example.com') -> list[Workflow2Definition]:
    template = get_workflow_template(key)
    assert template is not None
    definitions = []
    for _name, yaml_text in template.builder(
        scope,
        recipient if template.requires_recipient else '',
        'http://10.0.0.5/hook' if template.requires_webhook_url else '',
    ):
        definition, result = WorkflowDefinitionService().create_definition(enabled=True, yaml_text=yaml_text)
        assert result.ok, result.error
        assert definition is not None
        definitions.append(definition)
    return definitions


def test_event_templates_all_compile() -> None:
    """Every management shortcut template compiles for Trustpoint scope."""
    scope = WorkflowScope('trustpoint', None, 'Trustpoint')
    for template in EVENT_WORKFLOW_TEMPLATES:
        for _name, yaml_text in template.builder(scope, 'ops@example.com', 'http://10.0.0.5/hook'):
            result = WorkflowDefinitionService().compile_yaml(yaml_text)
            assert result.ok, f'{template.key}: {result.error}'


def test_management_shortcut_creates_email_notification_webhook(admin_client):
    """A management page shortcut creates definitions for the selected action."""
    page = admin_client.get(reverse('home:new_workflow'), {'scope': 'trustpoint', 'group': 'settings-mcp'})
    assert page.status_code == 200
    form_url = reverse('home:new_workflow') + '?scope=trustpoint&group=settings-mcp'
    template = get_workflow_template('settings_mcp_activated_email')
    assert template is not None
    response = admin_client.post(
        form_url,
        {
            'scope': 'trustpoint',
            'template': 'settings_mcp_activated_email',
            'recipient': 'ops@example.com',
        },
    )
    assert response.status_code == 302
    definition = Workflow2Definition.objects.get(trigger_on=Triggers.SETTINGS_MCP_ACTIVATED)
    assert definition.enabled
    assert definition.ir_json['trigger']['sources']['trustpoint'] is True

    webhook_before = Workflow2Definition.objects.count()
    invalid = admin_client.post(
        form_url,
        {
            'scope': 'trustpoint',
            'template': 'settings_mcp_deactivated_webhook',
            'webhook_url': 'http://127.0.0.1/hook',
        },
    )
    assert invalid.status_code == 302
    assert Workflow2Definition.objects.count() == webhook_before

    webhook_response = admin_client.post(
        form_url,
        {
            'scope': 'trustpoint',
            'template': 'settings_mcp_deactivated_webhook',
            'webhook_url': 'http://10.0.0.5/hook',
        },
    )
    assert webhook_response.status_code == 302
    webhook = Workflow2Definition.objects.get(trigger_on=Triggers.SETTINGS_MCP_DEACTIVATED)
    assert 'http://10.0.0.5/hook' in webhook.yaml_text


def test_central_shortcut_lists_all_options(admin_client):
    """The centralized shortcut page lets the user pick scope and any template."""
    response = admin_client.get(reverse('home:new_workflow'))
    assert response.status_code == 200
    content = response.content.decode()
    assert 'name="target"' in content
    assert 'settings_mcp_activated_email' in content
    assert 'ca_crl_expired_notification' in content


def test_domain_and_ca_created_events(admin_client):
    """Creating a domain or CA emits created events with role filters for CAs."""
    manager = WorkflowScope('trustpoint', None, 'Trustpoint')
    _create_from_scope(manager, 'domain_created_notification')
    _create_from_scope(manager, 'ca_created_issuing_notification')
    _create_from_scope(manager, 'ca_created_management_notification')

    domain = DomainModel.objects.create(unique_name='workflow-created-domain')
    issuing_cert, issuing_key = create_managed_root_ca('Workflow issuing CA')
    issuing = CertificateGenerator.save_issuing_ca(
        issuing_ca_cert=issuing_cert,
        chain=[],
        private_key=issuing_key,
        unique_name='workflow-created-issuing',
        ca_role=CaModel.CaRole.ISSUING,
    )
    management_cert, management_key = create_managed_root_ca('Workflow management CA')
    management = CertificateGenerator.save_issuing_ca(
        issuing_ca_cert=management_cert,
        chain=[],
        private_key=management_key,
        unique_name='workflow-created-management',
        ca_role=CaModel.CaRole.MANAGEMENT,
    )

    assert Workflow2Run.objects.filter(trigger_on=Triggers.DOMAIN_CREATED, event_json__domain__id=domain.pk).exists()
    assert Workflow2Run.objects.filter(trigger_on=Triggers.CA_CREATED, event_json__ca__id=issuing.pk).exists()
    assert Workflow2Run.objects.filter(trigger_on=Triggers.CA_CREATED, event_json__ca__id=management.pk).exists()


def test_user_role_organization_events() -> None:
    """User and organization signals emit scoped lifecycle events; role helper too."""
    from workflows2.integrations.management import emit_role_event

    user_model = get_user_model()
    manager = WorkflowScope('trustpoint', None, 'Trustpoint')
    _create_from_scope(manager, 'user_created_notification')
    _create_from_scope(manager, 'user_updated_notification')
    _create_from_scope(manager, 'organization_created_notification')
    _create_from_scope(manager, 'role_created_notification')

    user = user_model.objects.create_user(username='workflow-user', password='x')
    assert Workflow2Run.objects.filter(trigger_on=Triggers.USER_CREATED, event_json__user__id=user.pk).exists()
    user.email = 'workflow-user@example.com'
    user.save()
    assert Workflow2Run.objects.filter(trigger_on=Triggers.USER_UPDATED, event_json__user__id=user.pk).exists()

    org = OrganizationModel.objects.create(name='Workflow Org')
    assert Workflow2Run.objects.filter(
        trigger_on=Triggers.ORGANIZATION_CREATED, event_json__organization__id=org.pk
    ).exists()

    group = Group.objects.create(name='Workflow Role')
    emit_role_event('created', group)
    assert Workflow2Run.objects.filter(trigger_on=Triggers.ROLE_CREATED, event_json__role__id=group.pk).exists()


def test_crl_expired_event_is_idempotent(issuing_ca_instance: dict[str, Any]) -> None:
    """The CRL sweep emits ca.crl_expired once per CRL validity period."""
    ca = issuing_ca_instance['issuing_ca']
    CaModel.objects.filter(pk=ca.pk).update(crl_cycle_enabled=True)
    CrlModel.objects.filter(ca=ca).delete()
    now = timezone.now()
    CrlModel.objects.create(
        ca=ca,
        crl_number=7,
        this_update=now - timezone.timedelta(days=2),
        next_update=now - timezone.timedelta(days=1),
        is_active=True,
        crl_pem='test',
    )
    manager = WorkflowScope('ca', ca.pk, ca.unique_name)
    _create_from_scope(manager, 'ca_crl_expired_notification')
    for _ in range(2):
        call_command('check_crl_validity', stdout=StringIO())
    assert Workflow2Run.objects.filter(trigger_on=Triggers.CA_CRL_EXPIRED).count() == 1


def test_tls_expired_and_login_events(
    tls_client_credential_instance: dict[str, Any], admin_client, django_user_model
) -> None:
    """TLS expiry and login signals emit their events."""
    from workflows2.integrations.management import (
        emit_security_changed,
        emit_settings_toggle,
        emit_tls_expired,
        emit_user_authentication_changed,
    )

    manager = WorkflowScope('trustpoint', None, 'Trustpoint')
    _create_from_scope(manager, 'auth_login_failed_notification')
    _create_from_scope(manager, 'auth_login_succeeded_notification')
    _create_from_scope(manager, 'admin_login_succeeded_notification')
    _create_from_scope(manager, 'settings_mcp_activated_notification')
    _create_from_scope(manager, 'settings_security_changed_notification')
    _create_from_scope(manager, 'user_authentication_changed_notification')
    _create_from_scope(manager, 'tls_expired_notification')
    user = django_user_model.objects.create_user(username='login-workflow', password='secret-pass')
    user_login_failed.send(sender=object, credentials={'username': 'login-workflow'}, request=None)
    assert Workflow2Run.objects.filter(trigger_on=Triggers.AUTH_LOGIN_FAILED).exists()
    user_logged_in.send(sender=object, request=None, user=user)
    assert Workflow2Run.objects.filter(trigger_on=Triggers.AUTH_LOGIN_SUCCEEDED).exists()
    assert (
        not Workflow2Run.objects.filter(trigger_on=Triggers.AUTH_LOGIN_SUCCEEDED)
        .filter(event_json__user__is_admin=True)
        .exists()
    )

    emit_settings_toggle('mcp', enabled=True, actor=user)
    assert Workflow2Run.objects.filter(trigger_on=Triggers.SETTINGS_MCP_ACTIVATED).exists()
    emit_security_changed(previous_mode='1', new_mode='2', changed_fields=['security_mode'], actor=user)
    assert Workflow2Run.objects.filter(trigger_on=Triggers.SETTINGS_SECURITY_CHANGED).exists()
    emit_user_authentication_changed('oidc', ['enabled'], actor=user)
    assert Workflow2Run.objects.filter(trigger_on=Triggers.USER_AUTHENTICATION_CHANGED).exists()

    from pki.models import CredentialModel

    credential = CredentialModel.objects.filter(
        credential_type=CredentialModel.CredentialTypeChoice.TRUSTPOINT_TLS_SERVER
    ).first()
    if credential is None:
        credential = (
            django_user_model._meta.apps.get_model('pki', 'CredentialModel')
            .objects.filter(credential_type=CredentialModel.CredentialTypeChoice.ISSUING_CA)
            .first()
        )
    if credential is not None:
        emit_tls_expired(credential)
        emit_tls_expired(credential)
        assert Workflow2Run.objects.filter(trigger_on=Triggers.TLS_EXPIRED).count() == 1


def test_system_started_emits_once_per_process() -> None:
    """The startup hook emits one trustpoint-wide event per process."""
    from workflows2.integrations import management as integration

    manager = WorkflowScope('trustpoint', None, 'Trustpoint')
    _create_from_scope(manager, 'system_started_notification')
    try:
        integration._SYSTEM_STARTED_EMITTED = False  # noqa: SLF001
        integration.emit_system_started_once()
        integration.emit_system_started_once()
        assert Workflow2Run.objects.filter(trigger_on=Triggers.SYSTEM_STARTED).count() == 1
    finally:
        integration._SYSTEM_STARTED_EMITTED = True  # noqa: SLF001
