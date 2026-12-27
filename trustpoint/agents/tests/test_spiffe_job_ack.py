# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Agent acknowledgement validation for SPIFFE certificate jobs."""

from __future__ import annotations

import uuid
from datetime import timedelta
from typing import Any
from unittest.mock import patch

import pytest
from django.core.management import call_command
from django.utils import timezone
from rest_framework.test import APIClient

from agents.models import AgentAssignedProfile, AgentProfileDefinition, TrustpointAgent
from management.models import SecurityConfig
from onboarding.models import OnboardingProtocol
from pki.models import CertificateProfileModel, SpiffeIdentityAssignmentModel
from pki.tests.credential_helpers import issue_test_credential

pytestmark = pytest.mark.django_db


@pytest.fixture
def spiffe_assignment(domain_instance: dict[str, Any], device_instance: dict[str, Any]):
    domain = domain_instance['domain']
    device = device_instance['device']
    domain.spiffe_enabled = True
    domain.save()
    call_command('create_default_cert_profiles')
    profile = CertificateProfileModel.objects.get(unique_name='spiffe_x509_svid')
    return SpiffeIdentityAssignmentModel.objects.create(
        device=device,
        trust_domain=domain.unique_name,
        path='gateway/gateway-01',
        certificate_profile=profile,
    )


@pytest.fixture
def spiffe_agent(spiffe_assignment: SpiffeIdentityAssignmentModel):
    SecurityConfig.objects.update_or_create(
        pk=1,
        defaults={'permitted_onboarding_protocols': [OnboardingProtocol.AGENT.value]},
    )
    device = spiffe_assignment.device
    agent = TrustpointAgent.objects.create(
        agent_id='spiffe-agent',
        device=device,
        is_active=True,
        poll_interval_seconds=300,
    )
    definition = AgentProfileDefinition.objects.create(
        name='SPIFFE SVID',
        profile={
            'metadata': {'agent_type': '1-to-1', 'version': '1.0'},
            'device': {'vendor': 'TestVendor'},
            'certificate_request': {
                'certificate_profile': 'spiffe_x509_svid',
                'url': 'https://trustpoint.local',
                'path': '/enroll/',
            },
            'steps': [],
        },
        is_active=True,
    )
    assigned = AgentAssignedProfile.objects.create(
        agent=agent,
        workflow_definition=definition,
        enabled=True,
        next_certificate_update_scheduled=timezone.now() - timedelta(hours=1),
    )
    credential = issue_test_credential(device, 'spiffe_x509_svid')
    return agent, assigned, credential.credential.certificate, spiffe_assignment


@pytest.fixture
def api_client() -> APIClient:
    return APIClient()


def _claim(assigned: AgentAssignedProfile) -> str:
    token = uuid.uuid4()
    AgentAssignedProfile.objects.filter(pk=assigned.pk).update(claim_token=token)
    return str(token)


def _payload(
    assigned: AgentAssignedProfile, fingerprint: str, spiffe_id: str, token: str, **extra: Any
) -> dict[str, Any]:
    return {
        'profile_id': assigned.pk,
        'success': True,
        'job_token': token,
        'observed_certificate_sha256': fingerprint,
        'observed_spiffe_id': spiffe_id,
        'reload_verified': True,
        'trust_bundle_sequences': {'plant.example': 3},
        **extra,
    }


def test_spiffe_success_requires_matching_observed_certificate(
    spiffe_agent: tuple[TrustpointAgent, AgentAssignedProfile, Any, SpiffeIdentityAssignmentModel],
    api_client: APIClient,
) -> None:
    agent, assigned, certificate, assignment = spiffe_agent
    token = _claim(assigned)
    payload = _payload(assigned, certificate.sha256_fingerprint, assignment.spiffe_id, token)
    with patch('agents.api_views.AgentCertificateAuthentication.authenticate', return_value=(agent, None)):
        response = api_client.post('/api/agents/jobs/result/', payload, format='json')

    assert response.status_code == 200
    assigned.refresh_from_db()
    assert assigned.last_certificate_update is not None
    assert assigned.last_observed_certificate_fingerprint == certificate.sha256_fingerprint
    assert assigned.last_observed_spiffe_id == assignment.spiffe_id
    assert assigned.last_trust_bundle_sequences == {'plant.example': 3}
    assert assigned.last_reload_verified is True
    assert assigned.failure_count == 0


def test_spiffe_mismatched_fingerprint_is_not_recorded_as_success(
    spiffe_agent: tuple[TrustpointAgent, AgentAssignedProfile, Any, SpiffeIdentityAssignmentModel],
    api_client: APIClient,
) -> None:
    agent, assigned, certificate, assignment = spiffe_agent
    assert certificate.sha256_fingerprint != '0' * 64
    token = _claim(assigned)
    payload = _payload(assigned, '0' * 64, assignment.spiffe_id, token)
    with patch('agents.api_views.AgentCertificateAuthentication.authenticate', return_value=(agent, None)):
        response = api_client.post('/api/agents/jobs/result/', payload, format='json')

    assert response.status_code == 200
    assigned.refresh_from_db()
    assert assigned.last_certificate_update is None
    assert assigned.failure_count == 1
    assert 'does not match the issued certificate' in assigned.last_error
    assert assigned.claim_token is None


@pytest.mark.parametrize(
    ('extra', 'message'),
    [
        ({'reload_verified': False}, 'reload verification failed'),
        ({'reload_verified': None}, 'requires reload_verified=true'),
        ({'observed_spiffe_id': 'spiffe://example.invalid/gateway/other'}, 'SPIFFE ID does not match'),
    ],
)
def test_spiffe_invalid_acknowledgement_becomes_failed_job(
    spiffe_agent: tuple[TrustpointAgent, AgentAssignedProfile, Any, SpiffeIdentityAssignmentModel],
    api_client: APIClient,
    extra: dict[str, Any],
    message: str,
) -> None:
    agent, assigned, certificate, assignment = spiffe_agent
    token = _claim(assigned)
    payload = _payload(
        assigned,
        certificate.sha256_fingerprint,
        assignment.spiffe_id,
        token,
        **extra,
    )
    with patch('agents.api_views.AgentCertificateAuthentication.authenticate', return_value=(agent, None)):
        response = api_client.post('/api/agents/jobs/result/', payload, format='json')

    assert response.status_code == 200
    assigned.refresh_from_db()
    assert assigned.last_certificate_update is None
    assert assigned.failure_count == 1
    assert message in assigned.last_error
