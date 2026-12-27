# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Operator-facing SPIFFE visibility for a domain detail page."""

from __future__ import annotations

from collections import defaultdict
from typing import TYPE_CHECKING, Any

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from django.conf import settings
from django.db.models import F
from django.urls import reverse
from django.utils import timezone
from django.utils.translation import gettext as _

from pki.models import IssuedCredentialModel, RemoteIssuedCredentialModel
from pki.models.ca_rollover import CaRolloverState
from pki.services.ca_rollover import CaRolloverError, CaRolloverService
from pki.services.spiffe import assignments_with_holders
from pki.services.trust_bundle import domain_anchors

if TYPE_CHECKING:
    from pki.models.domain import DomainModel

_URI_FIELD = (
    'credential__certificate__subject_alternative_name_extension__subject_alt_name__uniform_resource_identifiers__value'
)


def _active_spiffe_certificates(domain: DomainModel) -> list[dict[str, Any]]:
    now = timezone.now()
    certificates: list[dict[str, Any]] = []
    for model in (IssuedCredentialModel, RemoteIssuedCredentialModel):
        credentials = (
            model.objects.filter(
                domain=domain,
                credential__certificate__not_valid_before__lte=now,
                credential__certificate__not_valid_after__gt=now,
                credential__certificate__revoked_certificate__isnull=True,
            )
            .annotate(spiffe_uri=F(_URI_FIELD))
            .filter(spiffe_uri__startswith='spiffe://')
            .select_related('credential__certificate', 'device', 'certificate_profile')
        )
        for credential in credentials:
            certificate = credential.credential.certificate
            if certificate is None:
                continue
            holder = credential.device
            profile = credential.certificate_profile
            certificates.append(
                {
                    'spiffe_id': credential.spiffe_uri,
                    'device_id': holder.pk if holder is not None else None,
                    'holder': holder.common_name if holder is not None else credential.common_name,
                    'profile_id': profile.pk if profile is not None else None,
                    'profile': profile.display_name or profile.unique_name if profile is not None else '',
                    'certificate_id': certificate.pk,
                    'not_after': certificate.not_valid_after,
                    'sha256_fingerprint': certificate.sha256_fingerprint,
                }
            )
    certificates.sort(key=lambda item: item['not_after'], reverse=True)
    return certificates


def _anchor_fingerprints(domain: DomainModel) -> list[dict[str, str]]:
    if domain.issuing_ca is None:
        return []
    anchors = []
    for index, certificate in enumerate(domain_anchors(domain)):
        cn_values = certificate.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
        anchors.append(
            {
                'label': _('Current issuing CA') if index == 0 else _('Rollover replacement CA'),
                'fingerprint': certificate.fingerprint(hashes.SHA256()).hex().upper(),
                'common_name': str(cn_values[0].value) if cn_values else '',
            }
        )
    return anchors


def _agent_assignments(domain: DomainModel) -> list[dict[str, Any]]:
    rows = []
    for assignment in CaRolloverService.managed_spiffe_consumer_assignments([domain], include_inactive=True):
        agent = assignment.agent
        workflow = assignment.workflow_definition
        active = assignment.enabled and agent.is_active and workflow.is_active
        failed = bool(assignment.failure_count or assignment.last_error or assignment.last_reload_verified is False)
        rows.append(
            {
                'device': agent.device.common_name if agent.device is not None else '',
                'workflow': workflow.name,
                'enabled': assignment.enabled,
                'active': active,
                'failed': failed,
                'next_renewal': assignment.next_certificate_update_scheduled if active else None,
                'last_update': assignment.last_certificate_update,
                'failure_count': assignment.failure_count,
                'last_error': assignment.last_error,
                'observed_spiffe_id': assignment.last_observed_spiffe_id,
                'observed_fingerprint': assignment.last_observed_certificate_fingerprint,
                'bundle_sequences': sorted(assignment.last_trust_bundle_sequences.items()),
                'reload_verified': assignment.last_reload_verified,
            }
        )
    return rows


def _rollover_status(domain: DomainModel, *, include_agents: bool) -> dict[str, object]:
    if domain.issuing_ca is None:
        return {}
    rollover = CaRolloverService.get_active_rollover(domain.issuing_ca)
    if rollover is None or rollover.state not in {CaRolloverState.PREPARATION, CaRolloverState.TRANSITION}:
        return {}
    status: dict[str, object] = {'spiffe_active_rollover': rollover}
    try:
        status['spiffe_rollover_dependencies'] = CaRolloverService.get_unexpired_spiffe_dependencies(rollover)
    except CaRolloverError:
        status['spiffe_dependencies_unavailable'] = True
    if rollover.state == CaRolloverState.PREPARATION:
        try:
            status['spiffe_transition_gates'] = CaRolloverService.get_transition_gates(
                rollover, include_consumers=include_agents
            )
        except CaRolloverError:
            status['spiffe_gates_unavailable'] = True
    return status


def get_domain_spiffe_visibility(domain: DomainModel, *, include_agents: bool = False) -> dict[str, object]:
    """Collect domain SPIFFE status, including agent data only for authorized viewers."""
    certificates = _active_spiffe_certificates(domain)
    by_identity: dict[tuple[int, int, str], list[dict[str, Any]]] = defaultdict(list)
    for cert in certificates:
        by_identity[cert['device_id'], cert['profile_id'], cert['spiffe_id']].append(cert)
    enabled, disabled = [], []
    for assignment, holders in assignments_with_holders(domain):
        key = (assignment.device_id, assignment.certificate_profile_id, assignment.spiffe_id)
        matching = by_identity.get(key, [])
        entry = {'assignment': assignment, 'holders': holders, 'active_certificates': matching}
        if assignment.enabled:
            enabled.append(entry)
        elif matching:
            disabled.append(entry)

    origin = settings.TRUSTPOINT_PUBLIC_ORIGIN.rstrip('/')
    context: dict[str, object] = {
        'spiffe_assignments': enabled,
        'disabled_spiffe_assignments': disabled,
        'spiffe_active_certificates': certificates,
        'spiffe_bundle_url': origin + reverse('spiffe-bundle', kwargs={'slug': domain.unique_name}),
        'spiffe_bundle_sequence': domain.margo_bundle_sequence,
        'spiffe_show_agents': include_agents,
        **_rollover_status(domain, include_agents=include_agents),
    }
    if include_agents:
        context['spiffe_agent_assignments'] = _agent_assignments(domain)
    try:
        context['spiffe_anchors'] = _anchor_fingerprints(domain)
    except (ValueError, x509.ExtensionNotFound, x509.DuplicateExtension, UnsupportedAlgorithm):
        context['spiffe_anchors_unavailable'] = True
    return context
