# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Tests for SPIFFE domain opt-in, assignments and issuance validation."""

from __future__ import annotations

from datetime import timedelta
from http import HTTPStatus
from typing import Any
from unittest.mock import patch

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from django.contrib.auth.models import Group, Permission
from django.core.exceptions import ValidationError
from django.core.management import call_command
from django.test import Client
from django.urls import reverse
from django.utils import timezone

from agents.models import AgentAssignedProfile, AgentProfileDefinition, TrustpointAgent
from devices.models import DeviceModel
from management.i18n_context import reset_current_user, set_current_user
from management.models import AuditLog, SecurityConfig
from onboarding.models import OnboardingProtocol
from pki.admin import SpiffeIdentityAssignmentAdminForm
from pki.forms.cert_profiles import CertificateIssuanceForm
from pki.models import (
    CaModel,
    CertificateProfileModel,
    DomainModel,
    SpiffeIdentityAssignmentModel,
)
from pki.models.ca_rollover import CaRolloverModel, CaRolloverState, CaRolloverStrategyType
from pki.models.domain import DomainAllowedCertificateProfileModel
from pki.models.issued_credential import IssuedCredentialModel
from pki.services.ca_rollover import CaRolloverError, CaRolloverService
from pki.services.spiffe import create_spiffe_assignment, enforce_spiffe_identity, suggest_spiffe_path
from pki.tests.credential_helpers import issue_test_credential
from pki.util.spiffe import is_margo_identity_path, parse_spiffe_id
from request.profile_validator import ProfileValidator
from request.request_context import ManualCredentialRequestContext
from users.models import TrustpointUser

pytestmark = pytest.mark.django_db


def _csr(uri: str | None = None) -> x509.CertificateSigningRequest:
    key = ec.generate_private_key(ec.SECP256R1())
    builder = x509.CertificateSigningRequestBuilder().subject_name(x509.Name([]))
    if uri is not None:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.UniformResourceIdentifier(uri)]),
            critical=True,
        )
    return builder.sign(key, hashes.SHA256())


@pytest.fixture
def spiffe_profile() -> CertificateProfileModel:
    call_command('create_default_cert_profiles')
    return CertificateProfileModel.objects.get(unique_name='spiffe_x509_svid')


@pytest.fixture
def spiffe_domain(issuing_ca_instance: dict[str, Any]) -> DomainModel:
    return DomainModel.objects.create(
        unique_name='plant.example',
        issuing_ca=issuing_ca_instance['issuing_ca'],
        spiffe_enabled=True,
    )


@pytest.fixture
def spiffe_device(spiffe_domain: DomainModel, device_instance: dict[str, Any]) -> DeviceModel:
    device = device_instance['device']
    device.domain = spiffe_domain
    device.save()
    return device


@pytest.fixture
def assignment(
    spiffe_device: DeviceModel,
    spiffe_profile: CertificateProfileModel,
) -> SpiffeIdentityAssignmentModel:
    return SpiffeIdentityAssignmentModel.objects.create(
        device=spiffe_device,
        trust_domain='plant.example',
        path='gateway/gateway-01',
        certificate_profile=spiffe_profile,
    )


def test_domain_must_validate_as_spiffe_trust_domain(issuing_ca_instance: dict[str, Any]) -> None:
    domain = DomainModel(
        unique_name='Invalid.Domain',
        issuing_ca=issuing_ca_instance['issuing_ca'],
        spiffe_enabled=True,
    )
    with pytest.raises(ValidationError, match='trust domain'):
        domain.clean()


def test_active_trust_domain_cannot_be_renamed(spiffe_domain: DomainModel) -> None:
    spiffe_domain.unique_name = 'renamed.example'
    with pytest.raises(ValidationError, match='identity migration'):
        spiffe_domain.save()


def test_assignment_validates_path_and_profile(
    spiffe_device: DeviceModel,
    spiffe_profile: CertificateProfileModel,
) -> None:
    with pytest.raises(ValidationError, match='path'):
        SpiffeIdentityAssignmentModel.objects.create(
            device=spiffe_device,
            trust_domain='plant.example',
            path='gateway/../other',
            certificate_profile=spiffe_profile,
        )
    domain_profile = CertificateProfileModel.objects.create(
        unique_name='domain_profile',
        credential_type=CertificateProfileModel.ProfileCredentialType.DOMAIN,
        profile_json={'type': 'cert_profile'},
    )
    with pytest.raises(ValidationError, match='application credential profile'):
        SpiffeIdentityAssignmentModel.objects.create(
            device=spiffe_device,
            trust_domain='plant.example',
            path='gateway/gateway-01',
            certificate_profile=domain_profile,
        )


def test_duplicate_assignment_for_device_profile_is_rejected(assignment: SpiffeIdentityAssignmentModel) -> None:
    with pytest.raises(ValidationError):
        SpiffeIdentityAssignmentModel.objects.create(
            device=assignment.device,
            trust_domain='plant.example',
            path='gateway/other',
            certificate_profile=assignment.certificate_profile,
        )


def test_device_domain_move_disables_assignments(
    assignment: SpiffeIdentityAssignmentModel,
    issuing_ca_instance: dict[str, Any],
) -> None:
    other_domain = DomainModel.objects.create(
        unique_name='staging.example',
        issuing_ca=issuing_ca_instance['issuing_ca'],
    )
    device = assignment.device
    device.domain = other_domain
    device.save()
    assignment.refresh_from_db()
    assert not assignment.enabled
    event = AuditLog.objects.get(operation_type=AuditLog.OperationType.SPIFFE_ASSIGNMENT_UPDATED)
    assert event.details['changed_fields']['enabled'] == {'before': True, 'after': False}
    assert assignment.spiffe_id == 'spiffe://plant.example/gateway/gateway-01'


def test_generic_profile_issues_only_assigned_identity(
    spiffe_domain: DomainModel,
    spiffe_device: DeviceModel,
    assignment: SpiffeIdentityAssignmentModel,
) -> None:
    profile = assignment.certificate_profile
    assert not profile.is_default
    identity = assignment.spiffe_id
    context = ManualCredentialRequestContext(
        device=spiffe_device,
        domain=spiffe_domain,
        certificate_profile_model=profile,
        cert_requested=_csr(identity),
        csr_strict=True,
    )

    ProfileValidator.validate(context)

    builder = context.cert_requested_profile_validated
    assert builder is not None
    san = next(ext.value for ext in builder._extensions if isinstance(ext.value, x509.SubjectAlternativeName))
    assert list(san) == [x509.UniformResourceIdentifier(identity)]


def test_generic_profile_rejects_conflicting_csr_and_missing_or_disabled_assignment(
    spiffe_domain: DomainModel,
    spiffe_device: DeviceModel,
    assignment: SpiffeIdentityAssignmentModel,
) -> None:
    profile = assignment.certificate_profile
    context = ManualCredentialRequestContext(
        device=spiffe_device,
        domain=spiffe_domain,
        certificate_profile_model=profile,
        cert_requested=_csr('spiffe://plant.example/gateway/other'),
        csr_strict=True,
    )
    with pytest.raises(ValueError, match='not mutable'):
        ProfileValidator.validate(context)

    assignment.enabled = False
    assignment.save()
    context = ManualCredentialRequestContext(
        device=spiffe_device,
        domain=spiffe_domain,
        certificate_profile_model=profile,
        cert_requested=_csr(assignment.spiffe_id),
        csr_strict=True,
    )
    with pytest.raises(ValueError, match='disabled'):
        ProfileValidator.validate(context)

    assignment.delete()
    context = ManualCredentialRequestContext(
        device=spiffe_device,
        domain=spiffe_domain,
        certificate_profile_model=profile,
        cert_requested=_csr(),
        csr_strict=True,
    )
    with pytest.raises(ValueError, match='No SPIFFE identity assignment'):
        ProfileValidator.validate(context)


def test_other_device_cannot_request_assigned_identity(
    spiffe_domain: DomainModel,
    assignment: SpiffeIdentityAssignmentModel,
) -> None:
    other_device = DeviceModel.objects.create(
        common_name='other-device',
        domain=spiffe_domain,
        no_onboarding_config=assignment.device.no_onboarding_config,
    )
    context = ManualCredentialRequestContext(
        device=other_device,
        domain=spiffe_domain,
        certificate_profile_model=assignment.certificate_profile,
        cert_requested=_csr(assignment.spiffe_id),
        csr_strict=True,
    )
    with pytest.raises(ValueError, match='No SPIFFE identity assignment'):
        ProfileValidator.validate(context)


@pytest.mark.parametrize(
    ('path', 'allowed'),
    [
        ('margo/wfm/wfm', True),
        ('margo/wfm/line2', True),
        ('margo/wfm/line2/client/device-1', True),
        ('margo/other/wfm', False),
    ],
)
def test_margo_namespace_accepts_shipped_and_custom_wfm_paths(path: str, allowed: bool) -> None:
    assert is_margo_identity_path(path) is allowed


def test_custom_literal_profile_must_match_assignment_and_margo_namespace(
    spiffe_domain: DomainModel,
    spiffe_device: DeviceModel,
    assignment: SpiffeIdentityAssignmentModel,
) -> None:
    custom = CertificateProfileModel.objects.create(
        unique_name='custom_spiffe',
        profile_json={
            'type': 'cert_profile',
            'credential_type': 'application',
            'subj': {'allow': '*'},
            'ext': {
                'subject_alternative_name': {
                    'uris': {'value': [assignment.spiffe_id], 'mutable': False},
                    'critical': True,
                },
            },
            'validity': {'days': 1},
        },
    )
    SpiffeIdentityAssignmentModel.objects.create(
        device=spiffe_device,
        trust_domain='plant.example',
        path='gateway/gateway-01',
        certificate_profile=custom,
    )
    context = ManualCredentialRequestContext(
        device=spiffe_device,
        domain=spiffe_domain,
        certificate_profile_model=custom,
        cert_requested=_csr(assignment.spiffe_id),
        csr_strict=True,
    )
    ProfileValidator.validate(context)

    spiffe_domain.spiffe_enabled = False
    with pytest.raises(ValueError, match='not enabled'):
        ProfileValidator.validate(context)

    bad = {'extensions': {'subject_alternative_name': {'uris': ['spiffe://plant.example/margo/other']}}}
    with pytest.raises(ValueError, match='reserved'):
        enforce_spiffe_identity(context, bad)


def test_assignment_template_variable_resolves_for_generic_profile(
    spiffe_device: DeviceModel,
    assignment: SpiffeIdentityAssignmentModel,
) -> None:
    assert parse_spiffe_id(assignment.spiffe_id) == ('plant.example', 'gateway/gateway-01')

    form = CertificateIssuanceForm(
        assignment.certificate_profile.profile,
        device=spiffe_device,
        domain=spiffe_device.domain,
        spiffe_assignment=assignment,
        data={},
    )
    assert form['uris'].value() == assignment.spiffe_id


def test_partial_device_save_preserves_assignment(assignment: SpiffeIdentityAssignmentModel) -> None:
    device = assignment.device
    device.domain = None
    device.save(update_fields=['ip_address'])
    assignment.refresh_from_db()
    assert assignment.enabled
    assert assignment.device.domain_id is not None


def test_assignment_lifecycle_audit(assignment: SpiffeIdentityAssignmentModel, admin_user: Any) -> None:
    token = set_current_user(admin_user)
    try:
        assignment.path = 'gateway/new'
        assignment.save()
        SpiffeIdentityAssignmentModel.objects.filter(pk=assignment.pk).delete()
    finally:
        reset_current_user(token)
    events = AuditLog.objects.filter(operation_type__startswith='SPIFFE_ASSIGNMENT_').order_by('pk')
    assert [event.details['action'] for event in events] == ['created', 'updated', 'deleted']
    assert events[1].actor == events[2].actor == admin_user
    assert events[1].details['changed_fields']['path'] == {'before': 'gateway/gateway-01', 'after': 'gateway/new'}
    assert events[2].details['changed_fields']['path']['before'] == 'gateway/new'


def test_assignment_rejects_reserved_path_and_profile_change(assignment: SpiffeIdentityAssignmentModel) -> None:
    assignment.path = 'margo/other'
    with pytest.raises(ValidationError, match='reserved'):
        assignment.save()
    with pytest.raises(ValidationError, match='application credential'):
        assignment.certificate_profile.validate_credential_type_change('domain')


@pytest.mark.parametrize(
    'uri',
    [
        'SPIFFE://plant.example/gateway/test',
        'Spiffe://plant.example/gateway/test',
        'spiffe://plant.example:443/a',
        'spiffe://user@plant.example/a',
        'spiffe://plant.example/a?',
        'spiffe://plant.example/a#',
        'spiffe://plant.example/a//b',
        'spiffe://plant.example/a/..',
    ],
)
def test_noncanonical_identity_rejected(uri: str) -> None:
    context = ManualCredentialRequestContext()
    with pytest.raises(ValueError):
        enforce_spiffe_identity(context, {'extensions': {'subject_alternative_name': {'uris': [uri]}}})


def test_manual_svid_issuance(admin_client: Client, assignment: SpiffeIdentityAssignmentModel) -> None:
    SecurityConfig.objects.get_or_create(pk=1)
    device = assignment.device
    profile = assignment.certificate_profile
    DomainAllowedCertificateProfileModel.objects.create(domain=device.domain, certificate_profile=profile)
    url = reverse(
        'devices:devices_certificate_lifecycle_management_issue_profile_credential',
        kwargs={'pk': device.pk, 'profile_id': profile.pk},
    )
    assert assignment.spiffe_id.encode() in admin_client.get(url).content
    started = timezone.now().replace(microsecond=0)
    response = admin_client.post(url, {'common_name': 'SPIFFE X.509 SVID'})
    assert response.status_code == HTTPStatus.FOUND
    issued = IssuedCredentialModel.objects.get(device=device, certificate_profile=profile)
    cert = issued.credential.get_certificate()
    cert.verify_directly_issued_by(device.domain.issuing_ca.get_certificate())
    san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
    assert san.critical and list(san.value) == [x509.UniformResourceIdentifier(assignment.spiffe_id)]
    usage = cert.extensions.get_extension_for_class(x509.KeyUsage).value
    assert usage.digital_signature and not usage.key_cert_sign and not usage.crl_sign
    assert not cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    assert set(cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value) == {
        x509.oid.ExtendedKeyUsageOID.SERVER_AUTH,
        x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH,
    }
    # The shared converter backdates the start for clock skew. Expiry is relative to issuance.
    assert cert.not_valid_before_utc <= timezone.now()
    assert started <= cert.not_valid_after_utc - timedelta(days=1) <= timezone.now()


@pytest.fixture
def visibility_agent(
    spiffe_domain: DomainModel, spiffe_device: DeviceModel, assignment: SpiffeIdentityAssignmentModel
) -> AgentAssignedProfile:
    """Create a failed renewal after a previously verified installation."""
    SecurityConfig.objects.update_or_create(
        pk=1, defaults={'permitted_onboarding_protocols': [OnboardingProtocol.AGENT.value]}
    )
    spiffe_domain.spiffe_bundle_enabled = True
    spiffe_domain.save()
    credential = issue_test_credential(spiffe_device, 'spiffe_x509_svid')
    certificate = credential.credential.certificate
    agent = TrustpointAgent.objects.create(agent_id='visibility-agent', device=spiffe_device, is_active=True)
    definition = AgentProfileDefinition.objects.create(
        name='Visibility SPIFFE',
        profile={
            'metadata': {'agent_type': '1-to-1', 'version': '1.0'},
            'device': {'vendor': 'TestVendor'},
            'certificate_request': {'certificate_profile': 'spiffe_x509_svid', 'path': '/enroll/'},
            'steps': [],
        },
        is_active=True,
    )
    return AgentAssignedProfile.objects.create(
        agent=agent,
        workflow_definition=definition,
        enabled=True,
        failure_count=2,
        last_error='reload verification failed',
        last_observed_spiffe_id=assignment.spiffe_id,
        last_observed_certificate_fingerprint=certificate.sha256_fingerprint,
        last_trust_bundle_sequences={'items': 2},
        last_certificate_update=timezone.now() - timedelta(hours=1),
        last_reload_verified=True,
    )


@pytest.mark.parametrize('device_access', [False, True])
def test_domain_agent_visibility_requires_permission_and_protocol(
    client: Client,
    spiffe_domain: DomainModel,
    visibility_agent: AgentAssignedProfile,
    second_issuing_ca_model: CaModel,
    device_access: bool,
) -> None:
    role = Group.objects.create(name='Domain viewer')
    role.permissions.add(Permission.objects.get(codename='manage_domains'))
    if device_access:
        role.permissions.add(Permission.objects.get(codename='manage_devices'))
        SecurityConfig.objects.filter(pk=1).update(permitted_onboarding_protocols=[])
    client.force_login(TrustpointUser.objects.create_user(username='domain-viewer', role=role))
    rollover = CaRolloverModel.objects.create(
        old_issuing_ca=spiffe_domain.issuing_ca,
        new_issuing_ca=second_issuing_ca_model,
        strategy_type=CaRolloverStrategyType.IMPORT_CA,
    )
    rollover.start()
    with patch.object(CaRolloverService, 'managed_spiffe_consumer_assignments') as load_agents:
        page = client.get(reverse('pki:domains-detail', args=[spiffe_domain.pk]))
        load_agents.assert_not_called()
    assert page.status_code == HTTPStatus.OK
    assert b'Earliest switch time' in page.content
    assert visibility_agent.workflow_definition.name.encode() not in page.content
    assert visibility_agent.last_error.encode() not in page.content
    assert b'Agent Renewal and Installation Status' not in page.content


def test_visibility_agent_states(
    admin_client: Client, spiffe_domain: DomainModel, visibility_agent: AgentAssignedProfile
) -> None:
    assigned = visibility_agent
    url = reverse('pki:domains-detail', args=[spiffe_domain.pk])
    assigned.failure_count = 0
    assigned.last_error = ''
    assigned.save()
    success = admin_client.get(url)
    assert b'>Verified<' in success.content
    assert b'>Successful<' in success.content
    assigned.enabled = False
    assigned.save()
    inactive = admin_client.get(url)
    assert b'>Verified<' not in inactive.content
    assert not inactive.context['spiffe_agent_assignments'][0]['active']

    assigned.enabled = True
    assigned.last_certificate_update = None
    assigned.last_reload_verified = None
    assigned.save()
    assert b'>Pending<' in admin_client.get(url).content
    assigned.agent.is_active = False
    assigned.agent.save()
    assert b'>Inactive<' in admin_client.get(url).content


def test_cross_profile_holders_and_unrelated_workflows(
    admin_client: Client,
    spiffe_domain: DomainModel,
    assignment: SpiffeIdentityAssignmentModel,
    visibility_agent: AgentAssignedProfile,
) -> None:
    other = DeviceModel.objects.create(
        common_name='replica', domain=spiffe_domain, no_onboarding_config=assignment.device.no_onboarding_config
    )
    profile = CertificateProfileModel.objects.get(unique_name='tls_client')
    create_spiffe_assignment(device=other, certificate_profile=profile, path=assignment.path, confirm_shared=True)
    workflow = visibility_agent.workflow_definition
    workflow.profile['certificate_request']['certificate_profile'] = profile.unique_name
    workflow.save()
    page = admin_client.get(reverse('pki:domains-detail', args=[spiffe_domain.pk]))
    assert len(page.context['spiffe_assignments']) == 2
    assert b'Only this device' not in page.content
    assert page.context['spiffe_agent_assignments'] == []


def test_domain_detail_shows_spiffe_operator_visibility(
    admin_client: Client,
    spiffe_domain: DomainModel,
    spiffe_device: DeviceModel,
    assignment: SpiffeIdentityAssignmentModel,
    second_issuing_ca_model: CaModel,
    visibility_agent: AgentAssignedProfile,
) -> None:
    """The domain detail page shows certs, renewals, failures, anchors, bundles, and rollover blockers."""
    rollover = CaRolloverModel.objects.create(
        old_issuing_ca=spiffe_domain.issuing_ca,
        new_issuing_ca=second_issuing_ca_model,
        state=CaRolloverState.PLANNED,
        strategy_type=CaRolloverStrategyType.IMPORT_CA,
    )
    url = reverse('pki:domains-detail', args=[spiffe_domain.pk])
    planned = admin_client.get(url)
    assert len(planned.context['spiffe_anchors']) == 1
    rollover.start()

    page = admin_client.get(url)
    assert page.status_code == HTTPStatus.OK
    content = page.content.decode()
    assert assignment.spiffe_id in content
    assert visibility_agent.last_observed_certificate_fingerprint in content
    assert spiffe_device.common_name in content
    assert '/.well-known/spiffe/plant.example/bundle.json' in content
    assert 'reload verification failed' in content
    assert 'items: 2' in content
    assert '>Verified<' not in content
    assert 'Earliest switch time' in content
    assert 'Waiting for operator confirmation' in content
    assert 'Awaiting managed consumer acknowledgment' in content
    assert len(page.context['spiffe_anchors']) == 2
    assert 'Rollover Blockers' in content
    assert 'still chain only to the retiring root' in content
    assert 'Trust anchors' in content

    with (
        patch.object(CaRolloverService, 'get_transition_gates', side_effect=CaRolloverError),
        patch.object(CaRolloverService, 'get_unexpired_spiffe_dependencies', side_effect=CaRolloverError),
    ):
        unavailable = admin_client.get(url)
        assert b'Could not check rollover readiness' in unavailable.content
        assert b'Could not check which certificates' in unavailable.content

    assignment.enabled = False
    assignment.save()
    disabled_page = admin_client.get(url)
    assert disabled_page.status_code == HTTPStatus.OK
    disabled_content = disabled_page.content.decode()
    assert 'Disabled Assignments with Valid Certificates' in disabled_content
    assert assignment.spiffe_id in disabled_content


def test_domain_config_assignment_default_path(
    admin_client: Client,
    spiffe_domain: DomainModel,
    spiffe_device: DeviceModel,
    spiffe_profile: CertificateProfileModel,
) -> None:
    """A blank path creates the default derived path while an explicit path is preserved."""
    spiffe_device.common_name = 'Gateway 01'
    spiffe_device.save()
    url = reverse('pki:domains-config', args=[spiffe_domain.pk])
    response = admin_client.post(
        url,
        {
            'spiffe_assignment_action': 'create',
            'assignment_device': spiffe_device.pk,
            'assignment_profile': spiffe_profile.pk,
            'assignment_path': '',
        },
    )
    assert response.status_code == HTTPStatus.FOUND
    assignment = SpiffeIdentityAssignmentModel.objects.get(device=spiffe_device, certificate_profile=spiffe_profile)
    assert assignment.path == suggest_spiffe_path(spiffe_device, spiffe_profile) == 'device/gateway-01'

    assignment.delete()
    admin_client.post(
        url,
        {
            'spiffe_assignment_action': 'create',
            'assignment_device': spiffe_device.pk,
            'assignment_profile': spiffe_profile.pk,
            'assignment_path': 'gateway/gateway-01',
        },
    )
    assignment = SpiffeIdentityAssignmentModel.objects.get(device=spiffe_device, certificate_profile=spiffe_profile)
    assert assignment.path == 'gateway/gateway-01'


def test_margo_exception_is_limited_to_shipped_identity(
    spiffe_device: DeviceModel, spiffe_profile: CertificateProfileModel
) -> None:
    profile = CertificateProfileModel.objects.get(unique_name='margo_wfm')
    domain = spiffe_device.domain
    context = ManualCredentialRequestContext(device=spiffe_device, domain=domain, certificate_profile_model=profile)
    uris = ['spiffe://plant.example/margo/wfm/wfm']
    request = {'extensions': {'subject_alternative_name': {'uris': uris}}}
    with pytest.raises(ValueError, match='No SPIFFE identity assignment'):
        enforce_spiffe_identity(context, request)
    domain.spiffe_enabled = False
    enforce_spiffe_identity(context, request)
    uris[0] = 'spiffe://plant.example/margo/wfm/other'
    with pytest.raises(ValueError, match='not enabled'):
        enforce_spiffe_identity(context, request)


def test_domain_settings_show_bundle_url_and_persist(admin_client: Client, spiffe_domain: DomainModel) -> None:
    url = reverse('pki:domains-config', args=[spiffe_domain.pk])
    assert b'/.well-known/spiffe/plant.example/bundle.json' in admin_client.get(url).content
    assert admin_client.post(url, {'spiffe_bundle_enabled': 'on'}).status_code == HTTPStatus.FOUND
    spiffe_domain.refresh_from_db()
    assert spiffe_domain.spiffe_bundle_enabled and not spiffe_domain.spiffe_enabled


def test_admin_derives_trust_domain_before_validation(
    spiffe_device: DeviceModel, spiffe_profile: CertificateProfileModel
) -> None:
    form = SpiffeIdentityAssignmentAdminForm(
        data={
            'device': spiffe_device.pk,
            'certificate_profile': spiffe_profile.pk,
            'path': 'gateway/a',
            'enabled': True,
        }
    )
    assert form.is_valid(), form.errors
    assert form.instance.trust_domain == 'plant.example'


def test_assignment_service_requires_shared_confirmation(
    assignment: SpiffeIdentityAssignmentModel,
    spiffe_domain: DomainModel,
    admin_user: Any,
) -> None:
    second_device = DeviceModel.objects.create(
        common_name='replica-device',
        domain=spiffe_domain,
        no_onboarding_config=assignment.device.no_onboarding_config,
    )
    token = set_current_user(admin_user)
    try:
        with pytest.raises(ValueError, match='Confirm shared identity'):
            create_spiffe_assignment(
                device=second_device,
                certificate_profile=assignment.certificate_profile,
                path=assignment.path,
            )
        assert SpiffeIdentityAssignmentModel.objects.filter(device=second_device).count() == 0

        with pytest.raises(ValueError, match='Confirm shared identity'):
            create_spiffe_assignment(
                device=second_device,
                certificate_profile=CertificateProfileModel.objects.get(unique_name='margo_wfm'),
                path=assignment.path,
            )
        shared = create_spiffe_assignment(
            device=second_device,
            certificate_profile=assignment.certificate_profile,
            path=assignment.path,
            confirm_shared=True,
        )
    finally:
        reset_current_user(token)
    assert shared.spiffe_id == assignment.spiffe_id
    event = AuditLog.objects.filter(
        target_object_id=str(shared.pk),
        operation_type=AuditLog.OperationType.SPIFFE_ASSIGNMENT_CREATED,
    ).get()
    assert event.actor == admin_user


def test_domain_config_assignment_ui(
    admin_client: Client,
    spiffe_domain: DomainModel,
    spiffe_device: DeviceModel,
    spiffe_profile: CertificateProfileModel,
) -> None:
    url = reverse('pki:domains-config', args=[spiffe_domain.pk])
    response = admin_client.post(
        url,
        {
            'spiffe_assignment_action': 'create',
            'assignment_device': spiffe_device.pk,
            'assignment_profile': spiffe_profile.pk,
            'assignment_path': 'gateway/gateway-01',
        },
    )
    assert response.status_code == HTTPStatus.FOUND
    assignment = SpiffeIdentityAssignmentModel.objects.get(device=spiffe_device, certificate_profile=spiffe_profile)
    assert assignment.spiffe_id == 'spiffe://plant.example/gateway/gateway-01'

    second_device = DeviceModel.objects.create(
        common_name='second-gateway',
        domain=spiffe_domain,
        no_onboarding_config=spiffe_device.no_onboarding_config,
    )
    admin_client.post(
        url,
        {
            'spiffe_assignment_action': 'create',
            'assignment_device': second_device.pk,
            'assignment_profile': spiffe_profile.pk,
            'assignment_path': assignment.path,
        },
    )
    assert not SpiffeIdentityAssignmentModel.objects.filter(device=second_device).exists()

    admin_client.post(
        url,
        {
            'spiffe_assignment_action': 'create',
            'assignment_device': second_device.pk,
            'assignment_profile': spiffe_profile.pk,
            'assignment_path': assignment.path,
            'assignment_confirm_shared': 'on',
        },
    )
    assert SpiffeIdentityAssignmentModel.objects.filter(device=second_device).exists()

    page = admin_client.get(url)
    assert assignment.spiffe_id.encode() in page.content
    assert b'second-gateway' in page.content

    response = admin_client.post(
        url,
        {
            'spiffe_assignment_action': 'update',
            'assignment_id': assignment.pk,
            'assignment_profile': spiffe_profile.pk,
            'assignment_path': 'gateway/gateway-02',
        },
    )
    assert response.status_code == HTTPStatus.FOUND
    assignment.refresh_from_db()
    assert assignment.path == 'gateway/gateway-02'
    assert not assignment.enabled
    updated_event = (
        AuditLog.objects.filter(
            target_object_id=str(assignment.pk),
            operation_type=AuditLog.OperationType.SPIFFE_ASSIGNMENT_UPDATED,
        )
        .order_by('-pk')
        .first()
    )
    assert updated_event is not None
    assert updated_event.details['changed_fields']['path'] == {
        'before': 'gateway/gateway-01',
        'after': 'gateway/gateway-02',
    }
