# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Management, access and system workflow shortcuts and events."""

from __future__ import annotations

from io import StringIO
from typing import Any

import pytest
from django.contrib.auth import get_user_model
from django.contrib.auth.models import Group, Permission
from django.contrib.auth.signals import user_logged_in, user_login_failed
from django.core.management import call_command
from django.urls import reverse
from django.utils import timezone
from rest_framework.test import APIClient

from management.models import NotificationConfig, PrometheusConfig
from management.models.organization import OrganizationModel
from pki.models import CaModel, CertificateModel, CrlModel, CredentialModel, DomainModel
from pki.models.truststore import ActiveTrustpointTlsServerCredentialModel
from pki.tests.managed_ca_helpers import create_managed_root_ca
from pki.util.x509 import CertificateGenerator
from users.models import GroupProfile
from workflows2.events.triggers import Triggers
from workflows2.integrations.expiry import check_workflow_expiry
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
    response = admin_client.post(
        form_url,
        {
            'scope': 'trustpoint',
            'trigger': 'settings_mcp_activated',
            'tool': 'email',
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
            'trigger': 'settings_mcp_deactivated',
            'tool': 'webhook',
            'webhook_url': 'http://127.0.0.1/hook',
        },
    )
    assert invalid.status_code == 302
    assert Workflow2Definition.objects.count() == webhook_before

    webhook_response = admin_client.post(
        form_url,
        {
            'scope': 'trustpoint',
            'trigger': 'settings_mcp_deactivated',
            'tool': 'webhook',
            'webhook_url': 'http://10.0.0.5/hook',
        },
    )
    assert webhook_response.status_code == 302
    webhook = Workflow2Definition.objects.get(trigger_on=Triggers.SETTINGS_MCP_DEACTIVATED)
    assert 'http://10.0.0.5/hook' in webhook.yaml_text


def test_shortcuts_follow_scope_identity(admin_client):
    """Same-name targets can each have a shortcut and a rename cannot duplicate one."""
    first = OrganizationModel.objects.create(pk=41, name='Shared')
    second = OrganizationModel.objects.create(pk=42, name='Shared')
    url = reverse('home:new_workflow')
    for target in (first, second):
        admin_client.post(
            url, {'scope': 'organization', 'pk': target.pk, 'template': 'organization_updated_notification'}
        )
    first.name = 'Renamed'
    first.save()
    admin_client.post(url, {'scope': 'organization', 'pk': first.pk, 'template': 'organization_updated_notification'})
    definitions = Workflow2Definition.objects.filter(trigger_on=Triggers.ORGANIZATION_UPDATED)
    assert definitions.count() == 2
    assert {item.ir_json['trigger']['sources']['organization_ids'][0] for item in definitions} == {first.pk, second.pk}


def test_legacy_shortcut_without_key_still_blocks_duplicate(admin_client):
    """Shortcut rows created before shortcut_key existed still prevent duplicates."""
    organization = OrganizationModel.objects.create(pk=43, name='Legacy')
    scope = WorkflowScope('organization', organization.pk, organization.name)
    _create_from_scope(scope, 'organization_updated_notification')
    before = Workflow2Definition.objects.count()
    response = admin_client.post(
        reverse('home:new_workflow'),
        {'scope': 'organization', 'pk': organization.pk, 'template': 'organization_updated_notification'},
    )
    assert response.status_code == 302
    assert Workflow2Definition.objects.count() == before


def test_shortcut_scope_requires_related_permission(admin_client, client, django_user_model, device_instance):
    """A workflow-only operator cannot list or target device scopes."""
    role = Group.objects.create(name='Workflow only scope test')
    role.permissions.add(Permission.objects.get(codename='manage_workflows'))
    user = django_user_model.objects.create_user(username='workflow-scope-test', password='x')
    user.role = role
    user.save(update_fields=['role'])
    client.force_login(user)

    page = client.get(reverse('home:new_workflow'))
    assert page.status_code == 200
    assert f'device:{device_instance["device"].pk}' not in page.content.decode()

    denied = client.post(
        f'{reverse("home:new_workflow")}?scope=device&pk={device_instance["device"].pk}',
        {'template': 'approval_enrollment'},
    )
    assert denied.status_code == 403


def test_central_shortcut_lists_all_options(admin_client):
    """The centralized shortcut page lets the user pick scope and any template."""
    response = admin_client.get(reverse('home:new_workflow'))
    assert response.status_code == 200
    content = response.content.decode()
    assert 'name="target"' in content
    assert 'name="trigger"' in content
    assert 'name="tool"' in content
    assert 'User added' in content
    assert 'settings_mcp_activated_email' in content
    assert 'ca_crl_expired_notification' in content
    assert '"requires_recipient": true' in content
    assert '"requires_webhook_url": true' in content
    assert 'data-template-field="recipient"' in content
    assert 'data-template-field="webhook_url"' in content


def test_management_workflow_shortcuts_are_visible(admin_client) -> None:
    """Management pages expose their workflow shortcut in the page header."""
    from django.test import Client

    assert isinstance(admin_client, Client)
    pages = {
        reverse('management:tls'): 'group=tls',
        reverse('management:role_management'): 'group=roles',
        reverse('management:organization'): 'group=organizations',
        reverse('management:user_management'): 'group=users',
        reverse('management:user_authentication'): 'group=user-authentication',
    }
    for url, query in pages.items():
        page = admin_client.get(url)
        assert page.status_code == 200
        content = page.content.decode()
        assert reverse('home:new_workflow') in content
        assert query in content


def test_domain_and_ca_created_events(issuing_ca_instance):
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

    org = OrganizationModel.objects.create(pk=42, name='Workflow Org')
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
    check_workflow_expiry()
    assert Workflow2Run.objects.filter(trigger_on=Triggers.CA_CRL_EXPIRED).count() == 1
    call_command('check_crl_validity', stdout=StringIO())
    assert Workflow2Run.objects.filter(trigger_on=Triggers.CA_CRL_EXPIRED).count() == 1


def test_tls_expired_and_login_events(
    tls_client_credential_instance: dict[str, Any], admin_client, django_user_model
) -> None:
    """TLS expiry and login signals emit their events."""
    from workflows2.integrations.management import (
        emit_security_changed,
        emit_settings_toggle,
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

    credential = tls_client_credential_instance['issued_credential'].credential
    ActiveTrustpointTlsServerCredentialModel.objects.create(credential=credential)
    CertificateModel.objects.filter(pk=credential.certificate_id).update(not_valid_after=timezone.now())
    check_workflow_expiry()
    check_workflow_expiry()
    assert Workflow2Run.objects.filter(trigger_on=Triggers.TLS_EXPIRED).count() == 1


def test_system_started_emits_once_per_process() -> None:
    """The startup hook emits one trustpoint-wide event per process."""
    from workflows2.integrations import management as integration

    manager = WorkflowScope('trustpoint', None, 'Trustpoint')
    _create_from_scope(manager, 'system_started_notification')
    try:
        integration._SYSTEM_STARTED_EMITTED = False  # noqa: SLF001
        integration.emit_system_started_once(process='worker')
        integration.emit_system_started_once(process='worker')
        runs = Workflow2Run.objects.filter(trigger_on=Triggers.SYSTEM_STARTED)
        assert runs.count() == 1
        assert runs.get().event_json['system']['process'] == 'worker'
    finally:
        integration._SYSTEM_STARTED_EMITTED = True  # noqa: SLF001


def test_api_token_login_emits_success_event(django_user_model) -> None:
    """Successful human JWT login must emit the same auth.login_succeeded event as web login."""
    manager = WorkflowScope('trustpoint', None, 'Trustpoint')
    _create_from_scope(manager, 'auth_login_succeeded_notification')
    user = django_user_model.objects.create_superuser(username='api-login', password='StrongPass123!')
    response = APIClient().post(
        reverse('token_obtain_pair'),
        {'username': user.username, 'password': 'StrongPass123!'},
        format='json',
    )
    assert response.status_code == 200
    run = Workflow2Run.objects.filter(trigger_on=Triggers.AUTH_LOGIN_SUCCEEDED, event_json__user__id=user.pk).first()
    assert run is not None
    assert run.event_json['auth']['method'] == 'api_token'


def test_role_api_and_web_noop_events(admin_client, django_user_model) -> None:
    """Role API mutations emit events and an unchanged web role save does not."""
    manager = WorkflowScope('trustpoint', None, 'Trustpoint')
    _create_from_scope(manager, 'role_created_notification')
    _create_from_scope(manager, 'role_updated_notification')
    _create_from_scope(manager, 'role_deleted_notification')

    superuser = django_user_model.objects.create_superuser(username='role-api-admin', password='StrongPass123!')
    api = APIClient()
    api.force_authenticate(user=superuser)
    created = api.post(reverse('roles-list'), {'name': 'API workflow role'}, format='json')
    assert created.status_code == 201, created.data
    group = Group.objects.get(name='API workflow role')
    assert Workflow2Run.objects.filter(trigger_on=Triggers.ROLE_CREATED, event_json__role__id=group.pk).exists()
    updated = api.patch(reverse('roles-detail', args=[group.pk]), {'name': 'API workflow role 2'}, format='json')
    assert updated.status_code == 200, updated.data
    assert Workflow2Run.objects.filter(trigger_on=Triggers.ROLE_UPDATED, event_json__role__id=group.pk).exists()
    GroupProfile.objects.update_or_create(group=group, defaults={'grants_staff': True})
    group.permissions.add(Permission.objects.get(codename='manage_devices'))
    deleted = api.delete(reverse('roles-detail', args=[group.pk]))
    assert deleted.status_code == 204
    role = Workflow2Run.objects.get(trigger_on=Triggers.ROLE_DELETED, event_json__role__id=group.pk).event_json['role']
    assert role['grants_staff'] and 'users.manage_devices' in role['permissions']

    # Web form no-op must not emit another update run.
    web_group, _ = Group.objects.get_or_create(name='Web workflow role')
    GroupProfile.objects.get_or_create(group=web_group)
    before = Workflow2Run.objects.filter(trigger_on=Triggers.ROLE_UPDATED).count()
    response = admin_client.post(
        reverse('management:edit_role', args=[web_group.pk]),
        {'name': web_group.name, 'grants_staff': '', 'grants_superuser': '', 'permissions': []},
    )
    assert response.status_code == 302
    assert Workflow2Run.objects.filter(trigger_on=Triggers.ROLE_UPDATED).count() == before


def test_user_details_sso_update_emits_updated_event() -> None:
    """Changes to tracked account fields like OIDC identity emit user.updated."""
    manager = WorkflowScope('trustpoint', None, 'Trustpoint')
    _create_from_scope(manager, 'user_updated_notification')
    user = get_user_model().objects.create_user(username='sso-workflow-user', password='x')
    user.oidc_subject = 'subject-123'
    user.oidc_issuer = 'https://idp.example'
    user.save(update_fields=['oidc_subject', 'oidc_issuer'])
    run = Workflow2Run.objects.filter(trigger_on=Triggers.USER_UPDATED, event_json__user__id=user.pk).first()
    assert run is not None
    assert 'oidc_subject' in run.event_json['changed_fields']


def test_settings_metrics_view_emits_toggle(admin_client) -> None:
    """Posting the metrics settings view emits settings.metrics_activated."""
    manager = WorkflowScope('trustpoint', None, 'Trustpoint')
    _create_from_scope(manager, 'settings_metrics_activated_notification')
    response = admin_client.post(reverse('management:settings-metrics'), {'enabled': 'on'})
    assert response.status_code == 302
    assert PrometheusConfig.get().enabled is True
    assert Workflow2Run.objects.filter(trigger_on=Triggers.SETTINGS_METRICS_ACTIVATED).exists()


def test_certificate_auth_noop_does_not_emit(admin_client) -> None:
    """Saving the certificate authentication form without changes must not emit a change."""
    from unittest.mock import Mock, patch

    from django.contrib.messages.storage.fallback import FallbackStorage
    from django.test import RequestFactory

    from management.views.user_authentication import CertificateAuthenticationConfigureView

    manager = WorkflowScope('trustpoint', None, 'Trustpoint')
    _create_from_scope(manager, 'user_authentication_changed_notification')
    request = RequestFactory().post('/management/user-authentication/certificate/')
    request.user = admin_client.session.get('_auth_user_id')
    user = get_user_model().objects.get(pk=request.user)
    request.user = user
    request.session = {}
    request._messages = FallbackStorage(request)
    form = Mock()
    form.cleaned_data = {'selected_ca_id': 1, 'certificate_profile': Mock(pk=2)}
    form.changed_data = []
    form.add_error = Mock()
    view = CertificateAuthenticationConfigureView()
    view.request = request
    with (
        patch('management.views.user_authentication.ManagementCAService.select_issuing_ca') as select,
        patch('management.views.user_authentication.user_client_certificate_request'),
        patch('management.views.user_authentication.CertificateAuthenticationConfig.objects.get') as get_config,
        patch('management.views.user_authentication.record_operational_settings_change'),
    ):
        select.return_value = Mock(pk=1)
        config = Mock()
        config.certificate_profile_id = None
        get_config.return_value = config
        response = view.form_valid(form)
    assert response.status_code == 302
    assert not Workflow2Run.objects.filter(trigger_on=Triggers.USER_AUTHENTICATION_CHANGED).exists()


def test_every_shortcut_template_has_trigger_and_tool() -> None:
    """Every shortcut template is grouped under a trigger with one selectable tool."""
    from workflows2.services.device_templates import workflow_trigger_options, workflow_templates

    templates = workflow_templates()
    triggers = workflow_trigger_options(templates)
    template_keys = {template.key for template in templates}
    seen: set[str] = set()
    for trigger in triggers:
        assert trigger['key']
        assert trigger['label']
        tools = trigger['tools']
        assert tools
        assert len({tool['key'] for tool in tools}) == len(tools)
        for tool in tools:
            assert tool['key']
            assert tool['label']
            assert tool['template_key'] in template_keys
            seen.add(tool['template_key'])
    assert seen == template_keys
    for trigger in triggers:
        for tool in trigger['tools']:
            assert tool['scope_kinds']


def test_all_shortcut_groups_use_trigger_and_tool_selectors(admin_client) -> None:
    """Every page shortcut group renders the two-selector trigger/tool form."""
    groups = (
        'cas',
        'domains',
        'settings-mcp',
        'settings-metrics',
        'settings-notifications',
        'settings-security',
        'tls',
        'user-authentication',
        'users',
        'roles',
        'organizations',
        'devices',
        'login',
        'system',
    )
    for group in groups:
        response = admin_client.get(reverse('home:new_workflow'), {'scope': 'trustpoint', 'group': group})
        assert response.status_code == 200
        content = response.content.decode()
        assert 'name="trigger"' in content
        assert 'name="tool"' in content
        assert 'workflow-trigger-options' in content


def test_pending_tls_credential_does_not_emit_changed() -> None:
    """Creating a TLS key without a certificate must not emit tls.changed."""
    manager = WorkflowScope('trustpoint', None, 'Trustpoint')
    _create_from_scope(manager, 'tls_changed_notification')
    CredentialModel.objects.create(
        credential_type=CredentialModel.CredentialTypeChoice.TRUSTPOINT_TLS_SERVER,
        private_key='pending-key',
    )
    assert not Workflow2Run.objects.filter(trigger_on=Triggers.TLS_CHANGED).exists()
