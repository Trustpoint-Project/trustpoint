# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Scoped Workflow 2 template definitions for the topology UI."""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Literal

from django.utils.translation import gettext_lazy as _

from workflows2.compiler.yaml_format import dump_yaml_text

if TYPE_CHECKING:
    from collections.abc import Callable

WorkflowScopeKind = Literal['device', 'domain', 'ca']


@dataclass(frozen=True)
class WorkflowScope:
    """Identify the topology record a workflow trigger is scoped to."""

    kind: WorkflowScopeKind
    pk: int
    name: str

    @property
    def label(self) -> str:
        """Return the human-readable scope kind."""
        return {'device': 'Device', 'domain': 'Domain', 'ca': 'CA'}[self.kind]

    @property
    def source_key(self) -> str:
        """Return the trigger source key for this scope kind."""
        return {'device': 'device_ids', 'domain': 'domain_ids', 'ca': 'ca_ids'}[self.kind]


@dataclass(frozen=True)
class WorkflowTemplate:
    """Describe one template that creates scoped workflow definitions."""

    key: str
    title: Any
    description: Any
    requires_recipient: bool
    builder: Callable[[WorkflowScope, str], list[tuple[str, str]]]


def _yaml(definition: dict[str, Any]) -> str:
    return dump_yaml_text(definition)


def _workflow_name(scope: WorkflowScope, label: str) -> str:
    return f'[{scope.label}] {scope.name}: {label}'


def _sources(scope: WorkflowScope) -> dict[str, Any]:
    return {'trustpoint': False, scope.source_key: [scope.pk]}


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


def _approval_builder(scope: WorkflowScope, _recipient: str) -> list[tuple[str, str]]:
    return [
        _approval_definition(scope, 'cmp.initialization', 'CMP'),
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
) -> Callable[[WorkflowScope, str], list[tuple[str, str]]]:
    def build(scope: WorkflowScope, recipient: str) -> list[tuple[str, str]]:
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


def _expiry_builder(scope: WorkflowScope, recipient: str) -> list[tuple[str, str]]:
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


WORKFLOW_TEMPLATES: tuple[WorkflowTemplate, ...] = (
    WorkflowTemplate(
        key='approval_enrollment',
        title=_('Approval before enrollment'),
        description=_('Require approval before CMP, EST, or REST enrollment in this scope.'),
        requires_recipient=False,
        builder=_approval_builder,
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
    ),
    WorkflowTemplate(
        key='email_expiring',
        title=_('Credential expiry reminder'),
        description=_('Email a reminder and create a warning notification when a credential is expiring.'),
        requires_recipient=True,
        builder=_expiry_builder,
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
            apply=[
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
            ],
        ),
    ),
)


def workflow_templates() -> tuple[WorkflowTemplate, ...]:
    """Return the workflow templates offered in topology shortcuts."""
    return WORKFLOW_TEMPLATES


def get_workflow_template(key: str) -> WorkflowTemplate | None:
    """Return one workflow template by its stable key."""
    return next((template for template in WORKFLOW_TEMPLATES if template.key == key), None)
