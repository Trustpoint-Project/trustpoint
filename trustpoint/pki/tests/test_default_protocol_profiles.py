# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Tests for the protocol-specific default certificate profiles."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID
from django.core.management import call_command

from management.models import SecurityConfig
from pki.forms.cert_profiles import CertificateIssuanceForm
from pki.models import DomainModel
from pki.models.cert_profile import CertificateProfileModel
from pki.serializer.cert_profile import CertProfileSerializer
from pki.services.management_issuance import sign_certificate_builder
from pki.util.cert_profile import CertProfileModel as CertProfilePydanticModel
from request.profile_validator import ProfileValidator
from request.request_context import ManualCredentialRequestContext

PROTOCOL_PROFILE_NAMES = {
    'bacnet_sc',
    'mqtt_server',
    'mqtt_client',
    'ipsec_ike',
    'eap_tls',
}


@pytest.mark.parametrize('unique_name', ['mqtt_server', 'user_client'])
def test_default_loader_preserves_customized_profile(unique_name: str) -> None:
    """Rerunning setup must not replace an administrator's certificate policy."""
    call_command('create_default_cert_profiles')
    profile = CertificateProfileModel.objects.get(unique_name=unique_name)
    customized = profile.profile
    customized['validity']['days'] = 17
    profile.profile_json = customized
    profile.display_name = 'Local MQTT policy'
    profile.is_default = False
    profile.save()

    call_command('create_default_cert_profiles')
    profile.refresh_from_db()

    assert profile.profile == customized
    assert profile.display_name == 'Local MQTT policy'
    assert not profile.is_default


def test_default_loader_installs_user_client_profile() -> None:
    """User authentication defaults must not become automatic device-domain profiles."""
    CertificateProfileModel.objects.filter(unique_name='user_client').delete()
    call_command('create_default_cert_profiles')
    profile = CertificateProfileModel.objects.get(unique_name='user_client')
    definition = json.loads((Path(__file__).parents[1] / 'default_certificate_profiles/user_client.json').read_text())

    assert profile.profile == definition
    assert not profile.is_default
    assert profile.credential_type == CertificateProfileModel.ProfileCredentialType.APPLICATION
    CertProfilePydanticModel.model_validate(profile.profile)


def test_default_loader_installs_traceability_profile() -> None:
    """The standard loader installs the canonical traceability certificate profile."""
    call_command('create_default_cert_profiles')
    profile = CertificateProfileModel.objects.get(unique_name='traceability_credential')
    assert profile.credential_type == CertificateProfileModel.ProfileCredentialType.EVIDENCE_SIGNING_CREDENTIAL
    CertProfilePydanticModel.model_validate(profile.profile)


def test_default_ca_profiles_are_not_limited_by_application_validity() -> None:
    """CA profiles keep their long default validity under a restrictive security policy."""
    call_command('create_default_cert_profiles')
    profile = CertificateProfileModel.objects.get(unique_name='issuing_ca')
    assert profile.credential_type == CertificateProfileModel.ProfileCredentialType.CA
    assert profile.profile['validity']['days'] == 3650

    SecurityConfig.objects.all().delete()
    SecurityConfig.objects.create(security_mode=True, max_cert_validity_days=1825)
    form = CertificateIssuanceForm(
        profile=profile.profile,
        data={
            'common_name': 'Test CA',
            'organization_name': 'Test Org',
            'country_name': 'DE',
            'state_or_province_name': 'Berlin',
        },
    )

    assert form.is_valid(), form.errors


def test_protocol_profiles_load_validate_and_are_selectable(issuing_ca_instance: dict[str, object]) -> None:
    """The default loader makes protocol profiles available to domains and the API."""
    call_command('create_default_cert_profiles')

    profiles = {
        profile.unique_name: profile
        for profile in CertificateProfileModel.objects.filter(unique_name__in=PROTOCOL_PROFILE_NAMES)
    }

    assert profiles.keys() == PROTOCOL_PROFILE_NAMES
    for profile in profiles.values():
        CertProfilePydanticModel.model_validate(profile.profile)
        assert profile.is_default
        assert profile.credential_type == CertificateProfileModel.ProfileCredentialType.APPLICATION
        assert CertProfileSerializer(profile).data['unique_name'] == profile.unique_name

    domain = DomainModel.objects.create(
        unique_name='protocol-profile-domain',
        issuing_ca=issuing_ca_instance['issuing_ca'],
    )
    assert domain.get_allowed_cert_profile_names() >= PROTOCOL_PROFILE_NAMES


def test_mqtt_profiles_have_distinct_tls_roles() -> None:
    """MQTT server and client profiles carry their respective TLS EKUs."""
    call_command('create_default_cert_profiles')
    server = CertificateProfileModel.objects.get(unique_name='mqtt_server').profile
    client = CertificateProfileModel.objects.get(unique_name='mqtt_client').profile

    assert server['ext']['extended_key_usage']['usages'] == ['server_auth']
    assert client['ext']['extended_key_usage']['usages'] == ['client_auth']


def test_ipsec_profile_uses_ipsec_ike_extended_key_usage() -> None:
    """IKE authentication uses the dedicated IPsec IKE EKU rather than TLS EKUs."""
    call_command('create_default_cert_profiles')
    profile = CertificateProfileModel.objects.get(unique_name='ipsec_ike').profile

    assert profile['ext']['extended_key_usage']['usages'] == ['ipsec_ike']


@pytest.mark.parametrize(
    ('profile_name', 'path_suffix'),
    [
        ('margo_wfm', ''),
        ('margo_wfm_client', '/client/{device_uuid}'),
    ],
)
def test_margo_profiles_issue_domain_scoped_svids(device_instance, profile_name, path_suffix):
    call_command('create_default_cert_profiles')
    profile = CertificateProfileModel.objects.get(unique_name=profile_name)
    assert not profile.is_default
    device = device_instance['device']
    domain = device.domain
    assert profile_name not in domain.get_allowed_cert_profile_names()

    path = 'margo/wfm/wfm' + path_suffix.format(device_uuid=device.rfc_4122_uuid)
    identity = f'spiffe://{domain.unique_name}/{path}'
    key = ec.generate_private_key(ec.SECP256R1())
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([]))
        .add_extension(x509.SubjectAlternativeName([x509.UniformResourceIdentifier(identity)]), critical=True)
        .sign(key, hashes.SHA256())
    )
    context = ManualCredentialRequestContext(
        device=device, domain=domain, certificate_profile_model=profile, cert_requested=csr, csr_strict=True
    )
    ProfileValidator.validate(context)
    leaf, _ = sign_certificate_builder(
        context.cert_requested_profile_validated.public_key(key.public_key()), domain.issuing_ca
    )
    san = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName)
    usage = leaf.extensions.get_extension_for_class(x509.KeyUsage)
    assert san.critical
    assert list(san.value) == [x509.UniformResourceIdentifier(identity)]
    assert usage.critical and usage.value.digital_signature
    assert not usage.value.key_cert_sign and not usage.value.crl_sign
    assert not leaf.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    assert set(leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value) == {
        ExtendedKeyUsageOID.SERVER_AUTH,
        ExtendedKeyUsageOID.CLIENT_AUTH,
    }

    form = CertificateIssuanceForm(profile=profile.profile, device=device, domain=domain, data={})
    assert form['uris'].value() == identity
    assert form.fields['uris'].disabled
    assert form.is_valid(), form.errors
    form.get_certificate_builder(request_context=ManualCredentialRequestContext(device=device, domain=domain))

    for bad_uris in (
        [identity, identity],
        [f'spiffe://other.example/{path}'],
        [identity.replace('/wfm/wfm', '/wfm/other')],
    ):
        context.cert_requested = (
            x509.CertificateSigningRequestBuilder()
            .subject_name(x509.Name([]))
            .add_extension(x509.SubjectAlternativeName([x509.UniformResourceIdentifier(uri) for uri in bad_uris]), True)
            .sign(key, hashes.SHA256())
        )
        with pytest.raises(ValueError, match="Field 'uris' is not mutable"):
            ProfileValidator.validate(context)

    mismatched_csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([]))
        .add_extension(
            x509.SubjectAlternativeName([x509.UniformResourceIdentifier(f'spiffe://other.example/{path}')]),
            critical=True,
        )
        .sign(key, hashes.SHA256())
    )
    protocol_context = ManualCredentialRequestContext(
        device=device, domain=domain, certificate_profile_model=profile, cert_requested=mismatched_csr
    )
    ProfileValidator.validate(protocol_context)
    protocol_san = next(
        extension.value
        for extension in protocol_context.cert_requested_profile_validated._extensions  # noqa: SLF001
        if isinstance(extension.value, x509.SubjectAlternativeName)
    )
    assert list(protocol_san) == [x509.UniformResourceIdentifier(identity)]


def test_opc_ua_domain_profile_loads_with_required_uri(domain_instance: dict[str, object]) -> None:
    """The dedicated domain profile can be selected and requires a URI through the standard form."""
    call_command('create_default_cert_profiles')
    profile = CertificateProfileModel.objects.get(unique_name='opc_ua_domain_credential')
    assert profile.credential_type == CertificateProfileModel.ProfileCredentialType.DOMAIN
    CertProfilePydanticModel.model_validate(profile.profile)
    domain = domain_instance['domain']
    domain.domain_credential_profile = profile
    domain.save()
    assert domain.get_domain_credential_profile() == profile
    assert domain.get_allowed_cert_profile(profile.unique_name) == profile

    form = CertificateIssuanceForm(profile=profile.profile, domain=domain)
    assert form['common_name'].value() == 'Trustpoint Domain Credential'
    assert form.fields['uris'].required
    assert not form.fields['uris'].disabled
    assert form['days'].value() == profile.profile['validity']['days']
    form = CertificateIssuanceForm(
        profile=profile.profile,
        domain=domain,
        data={
            'common_name': 'Trustpoint Domain Credential',
        },
    )
    assert not form.is_valid()
    assert 'uris' in form.errors
