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
from django.test import Client
from django.urls import reverse
from django.utils import timezone
from rest_framework.test import APIClient

from agents.api_views import AgentJobResultRequestSerializer
from agents.models import AgentAssignedProfile, AgentProfileDefinition, TrustpointAgent
from devices.models import DeviceModel
from management.models import SecurityConfig
from onboarding.models import OnboardingProtocol
from pki.models import CertificateProfileModel, SpiffeIdentityAssignmentModel
from pki.services.ca_rollover import CaRolloverService
from pki.tests.credential_helpers import issue_test_credential
from pki.util.spiffe import make_spiffe_id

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


def test_longest_assignment_can_be_acknowledged() -> None:
    identity = make_spiffe_id('a' * 255, 'b' * 512)
    data = {'profile_id': 1, 'success': True, 'job_token': str(uuid.uuid4()), 'observed_spiffe_id': identity}
    serializer = AgentJobResultRequestSerializer(data=data)
    assert serializer.is_valid(), serializer.errors
    with pytest.raises(ValueError, match='path'):
        make_spiffe_id('a', 'b' * 513)


def test_other_device_assignment_does_not_require_spiffe_ack(
    spiffe_agent: tuple[TrustpointAgent, AgentAssignedProfile, Any, SpiffeIdentityAssignmentModel],
    api_client: APIClient,
) -> None:
    agent, assigned, _, assignment = spiffe_agent
    device = assignment.device
    other = DeviceModel.objects.create(
        common_name='other-holder', domain=device.domain, no_onboarding_config=device.no_onboarding_config
    )
    profile = CertificateProfileModel.objects.get(unique_name='tls_client')
    SpiffeIdentityAssignmentModel.objects.create(
        device=other, trust_domain=assignment.trust_domain, path='other/device', certificate_profile=profile
    )
    issue_test_credential(device, profile.unique_name, profile_data=profile.profile)
    definition = assigned.workflow_definition
    definition.profile['certificate_request']['certificate_profile'] = profile.unique_name
    definition.save(update_fields=['profile'])
    payload = {'profile_id': assigned.pk, 'success': True, 'job_token': _claim(assigned)}
    with patch('agents.api_views.AgentCertificateAuthentication.authenticate', return_value=(agent, None)):
        response = api_client.post('/api/agents/jobs/result/', payload, format='json')
    assert response.status_code == 200
    assigned.refresh_from_db()
    assert assigned.last_certificate_update is not None
    assert CaRolloverService.missing_managed_spiffe_consumer_acks([device.domain]) == []


def test_custom_svid_still_requires_ack_after_assignment_removal(
    spiffe_agent: tuple[TrustpointAgent, AgentAssignedProfile, Any, SpiffeIdentityAssignmentModel],
    api_client: APIClient,
) -> None:
    agent, assigned, _, assignment = spiffe_agent
    profile = assignment.certificate_profile
    assignment.delete()
    profile.unique_name = 'custom_svid'
    profile.save(update_fields=['unique_name'])
    definition = assigned.workflow_definition
    definition.profile['certificate_request']['certificate_profile'] = profile.unique_name
    definition.save(update_fields=['profile'])
    payload = {'profile_id': assigned.pk, 'success': True, 'job_token': _claim(assigned)}
    with patch('agents.api_views.AgentCertificateAuthentication.authenticate', return_value=(agent, None)):
        response = api_client.post('/api/agents/jobs/result/', payload, format='json')
    assert response.status_code == 200
    assigned.refresh_from_db()
    assert 'requires observed_certificate_sha256' in assigned.last_error


@pytest.mark.parametrize('verification', [{'reload_verified': True}, {'reload_verified': None}, {}])
def test_spiffe_success_requires_matching_observed_certificate(
    verification: dict[str, bool | None],
    admin_client: Client,
    spiffe_agent: tuple[TrustpointAgent, AgentAssignedProfile, Any, SpiffeIdentityAssignmentModel],
    api_client: APIClient,
) -> None:
    agent, assigned, certificate, assignment = spiffe_agent
    token = _claim(assigned)
    payload = _payload(assigned, certificate.sha256_fingerprint, assignment.spiffe_id, token)
    payload.pop('reload_verified')
    payload.update(verification)
    with patch('agents.api_views.AgentCertificateAuthentication.authenticate', return_value=(agent, None)):
        response = api_client.post('/api/agents/jobs/result/', payload, format='json')

    assert response.status_code == 200
    assigned.refresh_from_db()
    assert assigned.last_certificate_update is not None
    assert assigned.last_observed_certificate_fingerprint == certificate.sha256_fingerprint
    assert assigned.last_observed_spiffe_id == assignment.spiffe_id
    assert assigned.last_trust_bundle_sequences == {'plant.example': 3}
    assert assigned.last_reload_verified is verification.get('reload_verified')
    assert assigned.failure_count == 0
    page = admin_client.get(reverse('agents:assigned-profiles-list', kwargs={'agent_id': agent.pk}))
    assert (b'Reload verified' if assigned.last_reload_verified else b'Reload not checked') in page.content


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
        ({'reload_verified': None, 'observed_spiffe_id': ''}, 'requires observed_certificate_sha256'),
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


def test_resolved_spiffe_profile_contains_delivery_settings(
    spiffe_agent: tuple[TrustpointAgent, AgentAssignedProfile, Any, SpiffeIdentityAssignmentModel],
) -> None:
    from agents.api_views import _build_resolved_profile

    agent, assigned, _certificate, _assignment = spiffe_agent
    domain = agent.device.domain
    assert domain is not None
    resolved = _build_resolved_profile(
        agent,
        {
            'certificate_request': {'certificate_profile': 'spiffe_x509_svid', 'path': '/enroll/'},
            'spiffe': {
                'credential_folder': '{{ credential_folder }}',
                'reload_command': ['reload', '{{ trust_domain }}'],
            },
        },
        assigned,
    )
    assert resolved['spiffe']['trust_domain'] == domain.unique_name
    assert resolved['spiffe']['credential_folder'].startswith(f'{agent.os_path}/spiffe/spiffe_x509_svid-')
    assert resolved['spiffe']['reload_command'] == ['reload', domain.unique_name]


def test_short_lived_renewal_has_jitter(
    spiffe_agent: tuple[TrustpointAgent, AgentAssignedProfile, Any, SpiffeIdentityAssignmentModel],
) -> None:
    from agents.api_views import next_update_after_success

    _agent, assigned_profile, _certificate, _assignment = spiffe_agent
    now = timezone.now()
    assigned_profile.renewal_threshold_days = 1
    with patch.object(AgentAssignedProfile, 'certificate_not_after', return_value=now + timedelta(days=1)):
        result = next_update_after_success(assigned_profile, now)
    delay = result - now
    assert timedelta(hours=10, minutes=48) <= delay <= timedelta(hours=13, minutes=12)


def test_poll_reports_installed_trust_bundle_sequence(
    spiffe_agent: tuple[TrustpointAgent, AgentAssignedProfile, Any, SpiffeIdentityAssignmentModel],
    api_client: APIClient,
) -> None:
    import json

    agent, assigned, certificate, assignment = spiffe_agent
    definition = AgentProfileDefinition.objects.create(
        name='Other folder', profile=assigned.workflow_definition.profile
    )
    other = AgentAssignedProfile.objects.create(agent=agent, workflow_definition=definition)
    with patch('agents.api_views.AgentCertificateAuthentication.authenticate', return_value=(agent, None)):
        response = api_client.get(
            '/api/agents/jobs/',
            {'bundle_sequences': json.dumps({assigned.pk: {'plant.example': 4}})},
        )
    assert response.status_code == 200
    assigned.refresh_from_db()
    assert assigned.last_trust_bundle_sequences['plant.example'] == 4
    other.refresh_from_db()
    assert other.last_trust_bundle_sequences == {}
    with (
        patch.object(AgentAssignedProfile.objects, 'bulk_update') as writes,
        patch('agents.api_views.AgentCertificateAuthentication.authenticate', return_value=(agent, None)),
    ):
        api_client.get('/api/agents/jobs/', {'bundle_sequences': json.dumps({assigned.pk: {'plant.example': 4}})})
        writes.assert_not_called()
    payload = _payload(assigned, certificate.sha256_fingerprint, assignment.spiffe_id, _claim(assigned))
    del payload['trust_bundle_sequences']
    with patch('agents.api_views.AgentCertificateAuthentication.authenticate', return_value=(agent, None)):
        response = api_client.post('/api/agents/jobs/result/', payload, format='json')
    assert response.status_code == 200
    assigned.refresh_from_db()
    assert assigned.failure_count == 0
    assert assigned.last_trust_bundle_sequences == {'plant.example': 4}
