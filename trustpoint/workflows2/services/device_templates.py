# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Scoped Workflow 2 template definitions for the topology UI."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Literal

from django.utils.translation import gettext_lazy as _

from workflows2.compiler.yaml_format import dump_yaml_text

if TYPE_CHECKING:
    from collections.abc import Callable

WorkflowScopeKind = Literal['device', 'domain', 'ca', 'trustpoint', 'user', 'role', 'organization', 'tls']


@dataclass(frozen=True)
class WorkflowScope:
    """Identify the topology record or system scope a workflow trigger is scoped to."""

    kind: WorkflowScopeKind
    pk: int | None
    name: str

    @property
    def label(self) -> str:
        """Return the human-readable scope kind."""
        return {
            'device': 'Device',
            'domain': 'Domain',
            'ca': 'CA',
            'trustpoint': 'Trustpoint',
            'user': 'User',
            'role': 'Role',
            'organization': 'Organization',
            'tls': 'TLS credential',
        }[self.kind]

    @property
    def source_key(self) -> str:
        """Return the trigger source key for this scope kind."""
        return {
            'device': 'device_ids',
            'domain': 'domain_ids',
            'ca': 'ca_ids',
            'user': 'user_ids',
            'role': 'role_ids',
            'organization': 'organization_ids',
            'tls': 'tls_ids',
        }.get(self.kind, 'trustpoint')


@dataclass(frozen=True)
class WorkflowTemplate:
    """Describe one template that creates scoped workflow definitions."""

    key: str
    title: Any
    description: Any
    requires_recipient: bool
    builder: Callable[[WorkflowScope, str, str], list[tuple[str, str]]]
    trigger_key: str
    trigger_label: Any
    tool_key: str
    tool_label: Any
    scope_kinds: tuple[WorkflowScopeKind, ...] = ('device', 'domain', 'ca')
    group: str = ''
    requires_webhook_url: bool = False


def _yaml(definition: dict[str, Any]) -> str:
    return dump_yaml_text(definition)


def _workflow_name(scope: WorkflowScope, label: str) -> str:
    prefix = f'[{scope.label}] '
    suffix = f': {label}'
    return prefix + scope.name[: 200 - len(prefix) - len(suffix)] + suffix


def _sources(scope: WorkflowScope) -> dict[str, Any]:
    if scope.kind == 'trustpoint':
        return {'trustpoint': True}
    return {'trustpoint': False, scope.source_key: [str(scope.pk) if scope.kind == 'device' else scope.pk]}


def _approval_definition(scope: WorkflowScope, trigger_on: str, protocol: str) -> tuple[str, str]:
    name = _workflow_name(scope, f'Approval before {protocol} enrollment')
    definition = {
        'schema': 'trustpoint.workflow.v2',
        'name': name,
        'enabled': True,
        'trigger': {'on': trigger_on, 'sources': _sources(scope)},
        'workflow': {
            'start': 'review',
            'steps': {
                'review': {
                    'type': 'approval',
                    'title': f'Review {protocol} enrollment for {scope.name}',
                    'timeout_seconds': 3600,
                },
                'accept': {
                    'type': 'set_status',
                    'status': 'approved',
                    'reason': 'enrollment_approved',
                    'message': 'Enrollment approved.',
                },
                'deny': {
                    'type': 'set_status',
                    'status': 'rejected',
                    'reason': 'enrollment_rejected',
                    'message': 'Enrollment rejected.',
                },
                'expire': {
                    'type': 'set_status',
                    'status': 'timed_out',
                    'reason': 'approval_timed_out',
                    'message': 'Approval timed out.',
                },
            },
            'flow': [
                {'from': 'review', 'on': 'approved', 'to': 'accept'},
                {'from': 'review', 'on': 'rejected', 'to': 'deny'},
                {'from': 'review', 'on': 'timed_out', 'to': 'expire'},
            ],
        },
    }
    return name, _yaml(definition)


def _approval_builder(scope: WorkflowScope, _recipient: str, _webhook_url: str = '') -> list[tuple[str, str]]:
    return [
        _approval_definition(scope, 'cmp.initialization', 'CMP'),
        _approval_definition(scope, 'cmp.certification', 'CMP certification'),
        _approval_definition(scope, 'est.simpleenroll', 'EST'),
        _approval_definition(scope, 'rest.enroll', 'REST'),
    ]


def _email_builder(
    *,
    label: str,
    trigger_on: str,
    subject: str,
    body: str,
    apply: list[dict[str, Any]] | None = None,
) -> Callable[[WorkflowScope, str, str], list[tuple[str, str]]]:
    def build(scope: WorkflowScope, recipient: str, _webhook_url: str = '') -> list[tuple[str, str]]:
        name = _workflow_name(scope, label)
        definition: dict[str, Any] = {
            'schema': 'trustpoint.workflow.v2',
            'name': name,
            'enabled': True,
            'trigger': {'on': trigger_on, 'sources': _sources(scope)},
            'workflow': {
                'start': 'email',
                'steps': {
                    'email': {
                        'type': 'email',
                        'title': label,
                        'to': [recipient],
                        'subject': subject,
                        'body': body,
                    }
                },
                'flow': [],
            },
        }
        if apply:
            definition['apply'] = apply
        return [(name, _yaml(definition))]

    return build


def _expiry_builder(scope: WorkflowScope, recipient: str, _webhook_url: str = '') -> list[tuple[str, str]]:
    name = _workflow_name(scope, 'Credential expiry reminder')
    definition = {
        'schema': 'trustpoint.workflow.v2',
        'name': name,
        'enabled': True,
        'trigger': {'on': 'certificate.expiring', 'sources': _sources(scope)},
        'workflow': {
            'start': 'email',
            'steps': {
                'email': {
                    'type': 'email',
                    'title': 'Send credential expiry reminder',
                    'to': [recipient],
                    'subject': 'Credential for ${event.device.common_name} expires soon',
                    'body': (
                        'Credential: ${event.certificate.common_name}\n'
                        'Serial number: ${event.certificate.serial_number}\n'
                        'Profile: ${event.certificate.cert_profile}\n'
                        'Valid until: ${event.certificate.not_valid_after}\n'
                        'Device: ${event.device.common_name}\n\n'
                        'Renew or replace this credential before it expires.'
                    ),
                },
                'alert': {
                    'type': 'notification',
                    'title': 'Create expiry warning',
                    'severity': 'warning',
                    'source': 'certificate',
                    'short': 'Credential for ${event.device.common_name} expires soon',
                    'long': (
                        'The credential for ${event.device.common_name} expires on '
                        '${event.certificate.not_valid_after}. Renew or replace it before it expires.'
                    ),
                    'event': 'workflow.credential_expiring',
                    'related': {
                        'device_id': '${event.device.id}',
                        'certificate_id': '${event.certificate.id}',
                    },
                },
            },
            'flow': [{'from': 'email', 'to': 'alert'}],
        },
    }
    return [(name, _yaml(definition))]


_ONBOARDING_HANDOVER_APPLY: list[dict[str, Any]] = [
    {
        'compare': {
            'left': '${event.certificate.issued_credential_type}',
            'op': '==',
            'right': 'domain_credential',
        }
    },
    {
        'compare': {
            'left': '${event.certificate.first_domain_credential}',
            'op': '==',
            'right': True,
        }
    },
]


def _webhook_builder(
    *,
    label: str,
    trigger_on: str,
    apply: list[dict[str, Any]] | None = None,
) -> Callable[[WorkflowScope, str, str], list[tuple[str, str]]]:
    def build(scope: WorkflowScope, _recipient: str, webhook_url: str) -> list[tuple[str, str]]:
        name = _workflow_name(scope, label)
        definition: dict[str, Any] = {
            'schema': 'trustpoint.workflow.v2',
            'name': name,
            'enabled': True,
            'trigger': {'on': trigger_on, 'sources': _sources(scope)},
            'workflow': {
                'start': 'call',
                'steps': {
                    'call': {
                        'type': 'webhook',
                        'title': label,
                        'method': 'POST',
                        'url': webhook_url,
                        'timeout_seconds': 10,
                        'headers': {'Content-Type': 'application/json'},
                        'body': '${json(event)}',
                    }
                },
                'flow': [],
            },
        }
        if apply:
            definition['apply'] = [dict(item) for item in apply]
        return [(name, _yaml(definition))]

    return build


WORKFLOW_TEMPLATES: tuple[WorkflowTemplate, ...] = (
    WorkflowTemplate(
        key='approval_enrollment',
        title=_('Approval before enrollment'),
        description=_('Require approval before CMP, EST, or REST enrollment in this scope.'),
        requires_recipient=False,
        builder=_approval_builder,
        trigger_key='approval_enrollment',
        trigger_label=_('Enrollment requested'),
        tool_key='approval',
        tool_label=_('Approval'),
    ),
    WorkflowTemplate(
        key='email_issued',
        title=_('Email on credential issued'),
        description=_('Email certificate details whenever a credential is issued in this scope.'),
        requires_recipient=True,
        builder=_email_builder(
            label='Email on credential issued',
            trigger_on='certificate.issued',
            subject='Credential issued for ${event.device.common_name}',
            body=(
                'A credential was issued for ${event.device.common_name}.\n\n'
                'Certificate: ${event.certificate.common_name}\n'
                'Serial number: ${event.certificate.serial_number}\n'
                'Profile: ${event.certificate.cert_profile}\n'
                'Type: ${event.certificate.issued_credential_type}\n'
                'Valid until: ${event.certificate.not_valid_after}'
            ),
        ),
        trigger_key='email_issued',
        trigger_label=_('Credential issued'),
        tool_key='email',
        tool_label=_('Mail'),
    ),
    WorkflowTemplate(
        key='email_revoked',
        title=_('Email on credential revoked'),
        description=_('Email certificate details whenever a credential is revoked in this scope.'),
        requires_recipient=True,
        builder=_email_builder(
            label='Email on credential revoked',
            trigger_on='certificate.revoked',
            subject='Credential revoked for ${event.device.common_name}',
            body=(
                'A credential was revoked for ${event.device.common_name}.\n\n'
                'Certificate: ${event.certificate.common_name}\n'
                'Serial number: ${event.certificate.serial_number}\n'
                'Profile: ${event.certificate.cert_profile}\n'
                'Revocation reason: ${event.certificate.revocation_reason}'
            ),
        ),
        trigger_key='email_revoked',
        trigger_label=_('Credential revoked'),
        tool_key='email',
        tool_label=_('Mail'),
    ),
    WorkflowTemplate(
        key='email_expiring',
        title=_('Credential expiry reminder'),
        description=_('Email a reminder and create a warning notification when a credential is expiring.'),
        requires_recipient=True,
        builder=_expiry_builder,
        trigger_key='email_expiring',
        trigger_label=_('Credential expiring'),
        tool_key='email_notification',
        tool_label=_('Mail + notification'),
    ),
    WorkflowTemplate(
        key='onboarding_handover',
        title=_('Onboarding handover email'),
        description=_('Email onboarding handover details after the first domain credential is issued in this scope.'),
        requires_recipient=True,
        builder=_email_builder(
            label='Onboarding handover email',
            trigger_on='certificate.issued',
            subject='Onboarding complete for ${event.device.common_name}',
            body=(
                'Onboarding completed for ${event.device.common_name}.\n\n'
                'Domain credential: ${event.certificate.common_name}\n'
                'Serial number: ${event.certificate.serial_number}\n'
                'Valid until: ${event.certificate.not_valid_after}\n'
                'Device serial number: ${event.device.serial_number}'
            ),
            apply=_ONBOARDING_HANDOVER_APPLY,
        ),
        trigger_key='onboarding_handover',
        trigger_label=_('Onboarding completed'),
        tool_key='email',
        tool_label=_('Mail'),
    ),
    WorkflowTemplate(
        key='webhook_issued',
        title=_('Webhook on credential issued'),
        description=_('Send credential details to a webhook whenever a credential is issued in this scope.'),
        requires_recipient=False,
        builder=_webhook_builder(label='Webhook on credential issued', trigger_on='certificate.issued'),
        trigger_key='email_issued',
        trigger_label=_('Credential issued'),
        tool_key='webhook',
        tool_label=_('Webhook'),
        requires_webhook_url=True,
    ),
    WorkflowTemplate(
        key='webhook_revoked',
        title=_('Webhook on credential revoked'),
        description=_('Send credential details to a webhook whenever a credential is revoked in this scope.'),
        requires_recipient=False,
        builder=_webhook_builder(label='Webhook on credential revoked', trigger_on='certificate.revoked'),
        trigger_key='email_revoked',
        trigger_label=_('Credential revoked'),
        tool_key='webhook',
        tool_label=_('Webhook'),
        requires_webhook_url=True,
    ),
    WorkflowTemplate(
        key='webhook_expiring',
        title=_('Webhook on credential expiring'),
        description=_('Send credential details to a webhook when a credential is expiring in this scope.'),
        requires_recipient=False,
        builder=_webhook_builder(label='Webhook on credential expiring', trigger_on='certificate.expiring'),
        trigger_key='email_expiring',
        trigger_label=_('Credential expiring'),
        tool_key='webhook',
        tool_label=_('Webhook'),
        requires_webhook_url=True,
    ),
    WorkflowTemplate(
        key='webhook_onboarding_handover',
        title=_('Onboarding handover webhook'),
        description=_('Send onboarding handover details to a webhook after the first domain credential is issued.'),
        requires_recipient=False,
        builder=_webhook_builder(
            label='Onboarding handover webhook',
            trigger_on='certificate.issued',
            apply=_ONBOARDING_HANDOVER_APPLY,
        ),
        trigger_key='onboarding_handover',
        trigger_label=_('Onboarding completed'),
        tool_key='webhook',
        tool_label=_('Webhook'),
        requires_webhook_url=True,
    ),
)


@dataclass(frozen=True)
class EventTemplateSpec:
    """Describe one event exposed by the management shortcut catalog."""

    base_key: str
    label: str
    trigger_on: str
    group: str
    scope_kinds: tuple[WorkflowScopeKind, ...]
    subject: str
    short: str
    severity: str = 'info'
    notification_source: str = 'system'
    apply: tuple[dict[str, Any], ...] = ()
    related: dict[str, str] = field(default_factory=dict)


def _build_event_template(
    spec: EventTemplateSpec, action: str
) -> Callable[[WorkflowScope, str, str], list[tuple[str, str]]]:
    def build(scope: WorkflowScope, recipient: str, webhook_url: str = '') -> list[tuple[str, str]]:
        label = f'{spec.label} ({action})'
        name = _workflow_name(scope, label)
        trigger: dict[str, Any] = {'on': spec.trigger_on, 'sources': _sources(scope)}
        definition: dict[str, Any] = {
            'schema': 'trustpoint.workflow.v2',
            'name': name,
            'enabled': True,
            'trigger': trigger,
        }
        if spec.apply:
            definition['apply'] = [dict(item) for item in spec.apply]
        long_text = spec.short + '\n\nDetails:\n${json(event)}'
        steps: dict[str, dict[str, Any]]
        if action == 'email':
            steps = {
                'email': {
                    'type': 'email',
                    'title': spec.label,
                    'to': [recipient],
                    'subject': spec.subject,
                    'body': spec.short + '\n\nDetails:\n${json(event)}',
                }
            }
            flow: list[dict[str, Any]] = []
        elif action == 'notification':
            step: dict[str, Any] = {
                'type': 'notification',
                'title': spec.label,
                'severity': spec.severity,
                'source': spec.notification_source,
                'short': spec.short,
                'long': long_text,
                'event': 'workflow.' + spec.trigger_on,
            }
            if spec.related:
                step['related'] = spec.related
            steps = {'notify': step}
            flow = []
        else:
            steps = {
                'call': {
                    'type': 'webhook',
                    'title': spec.label,
                    'method': 'POST',
                    'url': webhook_url,
                    'timeout_seconds': 10,
                    'headers': {'Content-Type': 'application/json'},
                    'body': '${json(event)}',
                }
            }
            flow = []
        definition['workflow'] = {'start': next(iter(steps)), 'steps': steps, 'flow': flow}
        return [(name, _yaml(definition))]

    return build


EVENT_TEMPLATE_SPECS: tuple[EventTemplateSpec, ...] = (
    EventTemplateSpec(
        'ca_crl_expired',
        'CRL outdated - no longer valid',
        'ca.crl_expired',
        'cas',
        ('ca', 'trustpoint'),
        'CRL outdated for ${event.ca.unique_name}',
        'The active CRL for ${event.ca.unique_name} is no longer valid.',
        'warning',
        'issuing_ca',
        related={'issuing_ca_id': '${event.ca.id}'},
    ),
    EventTemplateSpec(
        'domain_created',
        'New domain added',
        'domain.created',
        'domains',
        ('trustpoint',),
        'New domain added: ${event.domain.unique_name}',
        'A new domain was added: ${event.domain.unique_name}.',
    ),
    EventTemplateSpec(
        'ca_created_issuing',
        'New issuing CA added',
        'ca.created',
        'cas',
        ('trustpoint',),
        'New issuing CA added: ${event.ca.unique_name}',
        'A new issuing CA was added: ${event.ca.unique_name}.',
        apply=({'compare': {'left': '${event.ca.ca_role}', 'op': '==', 'right': 'issuing'}},),
    ),
    EventTemplateSpec(
        'ca_created_management',
        'New management CA added',
        'ca.created',
        'cas',
        ('trustpoint',),
        'New management CA added: ${event.ca.unique_name}',
        'A new management CA was added: ${event.ca.unique_name}.',
        apply=({'compare': {'left': '${event.ca.ca_role}', 'op': '==', 'right': 'management'}},),
    ),
    EventTemplateSpec(
        'settings_mcp_activated',
        'MCP activated',
        'settings.mcp_activated',
        'settings-mcp',
        ('trustpoint',),
        'Trustpoint MCP server activated',
        'The MCP server was activated.',
    ),
    EventTemplateSpec(
        'settings_mcp_deactivated',
        'MCP deactivated',
        'settings.mcp_deactivated',
        'settings-mcp',
        ('trustpoint',),
        'Trustpoint MCP server deactivated',
        'The MCP server was deactivated.',
    ),
    EventTemplateSpec(
        'settings_metrics_activated',
        'Prometheus activated',
        'settings.metrics_activated',
        'settings-metrics',
        ('trustpoint',),
        'Prometheus metrics export activated',
        'The Prometheus metrics endpoint was activated.',
    ),
    EventTemplateSpec(
        'settings_metrics_deactivated',
        'Prometheus deactivated',
        'settings.metrics_deactivated',
        'settings-metrics',
        ('trustpoint',),
        'Prometheus metrics export deactivated',
        'The Prometheus metrics endpoint was deactivated.',
    ),
    EventTemplateSpec(
        'settings_notifications_activated',
        'Notifications activated',
        'settings.notifications_activated',
        'settings-notifications',
        ('trustpoint',),
        'Notifications activated',
        'Trustpoint notifications were activated.',
    ),
    EventTemplateSpec(
        'settings_notifications_deactivated',
        'Notifications deactivated',
        'settings.notifications_deactivated',
        'settings-notifications',
        ('trustpoint',),
        'Notifications deactivated',
        'Trustpoint notifications were deactivated.',
    ),
    EventTemplateSpec(
        'settings_security_changed',
        'Security settings changed',
        'settings.security_changed',
        'settings-security',
        ('trustpoint',),
        'Security settings changed',
        'Security mode or security settings changed.',
        'warning',
    ),
    EventTemplateSpec(
        'tls_changed',
        'TLS server credential changed',
        'tls.changed',
        'tls',
        ('tls', 'trustpoint'),
        'TLS server credential changed: ${event.tls.common_name}',
        'A TLS server credential was changed, added or activated.',
    ),
    EventTemplateSpec(
        'tls_expired',
        'TLS server credential expired',
        'tls.expired',
        'tls',
        ('tls', 'trustpoint'),
        'TLS server credential expired: ${event.tls.common_name}',
        'The active TLS server credential has expired.',
        'critical',
    ),
    EventTemplateSpec(
        'user_authentication_changed',
        'User authentication changed',
        'user_authentication.changed',
        'user-authentication',
        ('trustpoint',),
        'User authentication settings changed',
        'User authentication settings were changed.',
        'warning',
    ),
    EventTemplateSpec(
        'user_created',
        'User added',
        'user.created',
        'users',
        ('trustpoint',),
        'User added: ${event.user.username}',
        'A new user account was added: ${event.user.username}.',
    ),
    EventTemplateSpec(
        'user_updated',
        'User changed',
        'user.updated',
        'users',
        ('user', 'trustpoint'),
        'User changed: ${event.user.username}',
        'A user account was changed: ${event.user.username}.',
    ),
    EventTemplateSpec(
        'user_deleted',
        'User deleted',
        'user.deleted',
        'users',
        ('user', 'trustpoint'),
        'User deleted: ${event.user.username}',
        'A user account was deleted: ${event.user.username}.',
        'warning',
    ),
    EventTemplateSpec(
        'role_created',
        'Role added',
        'role.created',
        'roles',
        ('trustpoint',),
        'Role added: ${event.role.name}',
        'A new role was added: ${event.role.name}.',
    ),
    EventTemplateSpec(
        'role_updated',
        'Role changed',
        'role.updated',
        'roles',
        ('role', 'trustpoint'),
        'Role changed: ${event.role.name}',
        'A role was changed: ${event.role.name}.',
    ),
    EventTemplateSpec(
        'role_deleted',
        'Role deleted',
        'role.deleted',
        'roles',
        ('role', 'trustpoint'),
        'Role deleted: ${event.role.name}',
        'A role was deleted: ${event.role.name}.',
        'warning',
    ),
    EventTemplateSpec(
        'organization_created',
        'Organization added',
        'organization.created',
        'organizations',
        ('trustpoint',),
        'Organization added: ${event.organization.name}',
        'A new organization was added: ${event.organization.name}.',
    ),
    EventTemplateSpec(
        'organization_updated',
        'Organization changed',
        'organization.updated',
        'organizations',
        ('organization', 'trustpoint'),
        'Organization changed: ${event.organization.name}',
        'An organization was changed: ${event.organization.name}.',
    ),
    EventTemplateSpec(
        'organization_deleted',
        'Organization deleted',
        'organization.deleted',
        'organizations',
        ('organization', 'trustpoint'),
        'Organization deleted: ${event.organization.name}',
        'An organization was deleted: ${event.organization.name}.',
        'warning',
    ),
    EventTemplateSpec(
        'device_created',
        'New device added',
        'device.created',
        'devices',
        ('trustpoint',),
        'New device added: ${event.device.common_name}',
        'A new device was added: ${event.device.common_name}.',
    ),
    EventTemplateSpec(
        'auth_login_succeeded',
        'User login succeeded',
        'auth.login_succeeded',
        'login',
        ('user', 'trustpoint'),
        'User login succeeded: ${event.auth.username}',
        'A user login succeeded for ${event.auth.username}.',
    ),
    EventTemplateSpec(
        'auth_login_failed',
        'User login failed',
        'auth.login_failed',
        'login',
        ('user', 'trustpoint'),
        'User login failed: ${event.auth.username}',
        'A user login failed for ${event.auth.username}.',
        'warning',
    ),
    EventTemplateSpec(
        'admin_login_succeeded',
        'Admin login succeeded',
        'auth.login_succeeded',
        'login',
        ('user', 'trustpoint'),
        'Admin login succeeded: ${event.auth.username}',
        'An administrator login succeeded for ${event.auth.username}.',
        apply=({'compare': {'left': '${event.user.is_admin}', 'op': '==', 'right': True}},),
    ),
    EventTemplateSpec(
        'admin_login_failed',
        'Admin login failed',
        'auth.login_failed',
        'login',
        ('user', 'trustpoint'),
        'Admin login failed: ${event.auth.username}',
        'An administrator login failed for ${event.auth.username}.',
        'warning',
        apply=({'compare': {'left': '${event.user.is_admin}', 'op': '==', 'right': True}},),
    ),
    EventTemplateSpec(
        'system_started',
        'Trustpoint started',
        'system.started',
        'system',
        ('trustpoint',),
        'Trustpoint started',
        'A Trustpoint process started.',
        'info',
    ),
)


def _event_workflow_templates() -> tuple[WorkflowTemplate, ...]:
    templates: list[WorkflowTemplate] = []
    for spec in EVENT_TEMPLATE_SPECS:
        for action, suffix, requires_recipient, requires_webhook in (
            ('email', 'Email', True, False),
            ('notification', 'Notification', False, False),
            ('webhook', 'Webhook', False, True),
        ):
            templates.append(
                WorkflowTemplate(
                    key=f'{spec.base_key}_{action}',
                    title=f'{spec.label} - {suffix}',
                    description=spec.short,
                    requires_recipient=requires_recipient,
                    builder=_build_event_template(spec, action),
                    trigger_key=spec.base_key,
                    trigger_label=spec.label,
                    tool_key=action,
                    tool_label={
                        'email': _('Mail'),
                        'notification': _('Notification'),
                        'webhook': _('Webhook'),
                    }[action],
                    scope_kinds=spec.scope_kinds,
                    group=spec.group,
                    requires_webhook_url=requires_webhook,
                )
            )
    return tuple(templates)


EVENT_WORKFLOW_TEMPLATES = _event_workflow_templates()


def workflow_templates() -> tuple[WorkflowTemplate, ...]:
    """Return the workflow templates offered in topology shortcuts."""
    return WORKFLOW_TEMPLATES + EVENT_WORKFLOW_TEMPLATES


def workflow_templates_for(scope_kind: WorkflowScopeKind, group: str = '') -> tuple[WorkflowTemplate, ...]:
    """Return templates compatible with one scope kind, optionally filtered by page group."""
    return tuple(
        template
        for template in workflow_templates()
        if scope_kind in template.scope_kinds and (not group or template.group == group)
    )


def workflow_trigger_options(templates: tuple[WorkflowTemplate, ...]) -> list[dict[str, Any]]:
    """Group templates into trigger choices, each with its available tools."""
    triggers: dict[str, dict[str, Any]] = {}
    for template in templates:
        trigger = triggers.get(template.trigger_key)
        if trigger is None:
            trigger = {
                'key': template.trigger_key,
                'label': str(template.trigger_label),
                'tools': [],
            }
            triggers[template.trigger_key] = trigger
        trigger['tools'].append(
            {
                'key': template.tool_key,
                'label': str(template.tool_label),
                'requires_recipient': template.requires_recipient,
                'requires_webhook_url': template.requires_webhook_url,
                'template_key': template.key,
                'scope_kinds': list(template.scope_kinds),
            }
        )
    return list(triggers.values())


def get_workflow_template(key: str) -> WorkflowTemplate | None:
    """Return one workflow template by its stable key."""
    return next((template for template in workflow_templates() if template.key == key), None)


def get_workflow_template_for_trigger(trigger_key: str, tool_key: str) -> WorkflowTemplate | None:
    """Return the template matching one trigger and tool selection."""
    return next(
        (
            template
            for template in workflow_templates()
            if template.trigger_key == trigger_key and template.tool_key == tool_key
        ),
        None,
    )
