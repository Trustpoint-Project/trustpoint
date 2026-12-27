# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Tests for SPIFFE domain opt-in, assignments and issuance validation."""

from __future__ import annotations

from datetime import timedelta
from http import HTTPStatus
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from django.core.exceptions import ValidationError
from django.core.management import call_command
from django.test import Client
from django.urls import reverse
from django.utils import timezone

from devices.models import DeviceModel
from management.i18n_context import reset_current_user, set_current_user
from management.models import AuditLog, SecurityConfig
from pki.admin import SpiffeIdentityAssignmentAdminForm
from pki.forms.cert_profiles import CertificateIssuanceForm
from pki.models import CertificateProfileModel, DomainModel, SpiffeIdentityAssignmentModel
from pki.models.domain import DomainAllowedCertificateProfileModel
from pki.models.issued_credential import IssuedCredentialModel
from pki.services.spiffe import create_spiffe_assignment, enforce_spiffe_identity
from pki.util.spiffe import is_margo_identity_path, parse_spiffe_id
from request.profile_validator import ProfileValidator
from request.request_context import ManualCredentialRequestContext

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
