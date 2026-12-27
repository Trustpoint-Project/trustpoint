# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Explicit credential renewal from the device topology."""

from http import HTTPStatus
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pytest
from bs4 import BeautifulSoup
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from django.contrib.auth.models import Permission
from django.test import Client

from devices.models import DeviceModel
from home.tests.test_topology import sign_in
from management.models import AuditLog, SecurityConfig
from pki.models import CertificateProfileModel, IssuedCredentialModel, RevokedCertificateModel
from pki.models.domain import DomainAllowedCertificateProfileModel
from pki.services.credential_renewal import credential_renewal_modes
from pki.tests.credential_helpers import issue_test_credential
from pki.util.keys import KeyGenerator

pytestmark = pytest.mark.django_db


@pytest.fixture(autouse=True)
def _security_policy() -> None:
    if not SecurityConfig.objects.exists():
        SecurityConfig.objects.create()


def _allow_profile(device: DeviceModel, profile: Any) -> None:
    DomainAllowedCertificateProfileModel.objects.get_or_create(domain=device.domain, certificate_profile=profile)


def _public_key_der(certificate: x509.Certificate) -> bytes:
    return certificate.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)


def _csr_for(
    certificate: x509.Certificate, key: Any, subject: x509.Name | None = None
) -> x509.CertificateSigningRequest:
    builder = x509.CertificateSigningRequestBuilder().subject_name(subject or certificate.subject)
    if not isinstance(subject, x509.Name):
        try:
            san = certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        except x509.ExtensionNotFound:
            pass
        else:
            builder = builder.add_extension(san.value, critical=san.critical)
    return builder.sign(key, hashes.SHA256())


@pytest.mark.parametrize('key_mode', ['reuse', 'new'])
def test_renew_generated_key_credential(
    admin_client: Client, tls_client_credential_instance: dict[str, Any], key_mode: str
) -> None:
    """Renewing a generated-key credential creates a linked replacement and preserves identity."""
    device = tls_client_credential_instance['device']
    old = tls_client_credential_instance['issued_credential']
    _allow_profile(device, old.certificate_profile)
    old_cert = old.credential.get_certificate()
    old_cert_model_pk = old.credential.certificate_id
    old_public_key = _public_key_der(old_cert)
    url = f'/home/topology/devices/{device.pk}/credentials/{old.pk}/renew/'
    page = admin_client.get(url)
    assert page.status_code == HTTPStatus.OK
    assert b'name="key_mode"' in page.content

    response = admin_client.post(url, {'key_mode': key_mode})
    assert response.status_code == HTTPStatus.FOUND, response.content.decode()
    query = parse_qs(urlsplit(response.url).query)
    replacement = IssuedCredentialModel.objects.get(pk=int(query['issuance'][0]))
    assert replacement.renewed_from_id == old.pk
    assert replacement.certificate_profile_id == old.certificate_profile_id
    assert replacement.common_name == old.common_name
    new_cert = replacement.credential.get_certificate()
    assert new_cert.subject == old_cert.subject
    assert new_cert.serial_number != old_cert.serial_number
    assert (_public_key_der(new_cert) == old_public_key) is (key_mode == 'reuse')
    old.refresh_from_db()
    assert old.credential.certificate_id == old_cert_model_pk
    assert not hasattr(old.credential.certificate, 'revoked_certificate')
    audit = AuditLog.objects.get(operation_type=AuditLog.OperationType.CREDENTIAL_RENEWED)
    assert audit.details['renewed_from_issued_credential_id'] == old.pk
    assert audit.details['issued_credential_id'] == replacement.pk

    detail = BeautifulSoup(admin_client.get(f'/home/topology/devices/{device.pk}/').content, 'html.parser')
    card = detail.select_one(f'#issuance-{replacement.pk}')
    assert card
    assert f'Renewed from · #{old.pk}' in card.get_text(' ', strip=True)
    issued_page = BeautifulSoup(
        admin_client.get(f'/home/topology/devices/{device.pk}/issuances/{replacement.pk}/').content, 'html.parser'
    )
    assert f'Renews credential · #{old.pk}' in issued_page.get_text(' ', strip=True)
    repeated = admin_client.post(url, {'key_mode': key_mode})
    assert repeated.status_code == HTTPStatus.NOT_FOUND
    assert IssuedCredentialModel.objects.filter(renewed_from=old).count() == 1


@pytest.mark.parametrize('change', ['alias', 'subject', 'san'])
@pytest.mark.parametrize('key_mode', ['new', 'reuse'])
def test_renew_rejects_profile_drift(
    admin_client: Client, tls_client_credential_instance: dict[str, Any], change: str, key_mode: str
) -> None:
    """An alias or an updated profile must never silently change a renewal."""
    old = tls_client_credential_instance['issued_credential']
    profile = old.certificate_profile
    if change == 'alias':
        other = CertificateProfileModel.objects.create(unique_name='other', profile_json=profile.profile)
        old.domain.set_allowed_cert_profiles({str(other.pk): profile.unique_name})
    else:
        _allow_profile(old.device, profile)
        data = profile.profile
        if change == 'subject':
            data['subj']['cn'] = {'value': 'Different', 'mutable': False}
        else:
            data['ext']['subject_alternative_name'] = {'dns_names': {'value': ['different.example']}}
        profile.profile_json = data
        profile.save()
    response = admin_client.post(
        f'/home/topology/devices/{old.device_id}/credentials/{old.pk}/renew/', {'key_mode': key_mode}
    )
    assert response.status_code == HTTPStatus.OK
    assert b'no longer allowed' in response.content or b'current profile changes' in response.content
    assert not IssuedCredentialModel.objects.exclude(pk=old.pk).exists()


def test_renew_preserves_opc_ua_san(admin_client: Client, device_instance: dict[str, Any]) -> None:
    """Renewing an OPC UA credential keeps its recorded subject alternative name."""
    device = device_instance['device']
    san = x509.SubjectAlternativeName([x509.UniformResourceIdentifier(f'urn:trustpoint:opcua:{device.rfc_4122_uuid}')])
    old = issue_test_credential(
        device,
        'opc_ua',
        common_name='ffsf',
        extensions=[(san, False)],
    )
    _allow_profile(device, old.certificate_profile)
    url = f'/home/topology/devices/{device.pk}/credentials/{old.pk}/renew/'
    response = admin_client.post(url, {'key_mode': 'new'})
    assert response.status_code == HTTPStatus.FOUND, response.content.decode()
    replacement = IssuedCredentialModel.objects.exclude(pk=old.pk).get()
    renewed_san = replacement.credential.get_certificate().extensions.get_extension_for_class(
        x509.SubjectAlternativeName
    )
    assert renewed_san.value == san


def test_renew_keyless_credential_with_matching_csr(admin_client: Client, device_instance: dict[str, Any]) -> None:
    """A keyless credential renews with a CSR preserving its subject and creates a linked issuance."""
    device = device_instance['device']
    key = KeyGenerator.generate_private_key(domain=device.domain)
    old = issue_test_credential(
        device,
        'tls_client',
        common_name='Keyless Renew',
        public_key=key.public_key_serializer.as_crypto(),
    )
    _allow_profile(device, old.certificate_profile)
    old_cert = old.credential.get_certificate()
    old_cert_model_pk = old.credential.certificate_id
    new_key = KeyGenerator.generate_private_key(domain=device.domain)
    csr = _csr_for(old_cert, new_key.as_crypto())
    url = f'/home/topology/devices/{device.pk}/credentials/{old.pk}/renew/'
    assert b'name="csr_text"' in admin_client.get(url).content
    response = admin_client.post(url, {'csr_text': csr.public_bytes(Encoding.PEM).decode()})
    assert response.status_code == HTTPStatus.FOUND, response.content.decode()
    replacement = IssuedCredentialModel.objects.exclude(pk=old.pk).get()
    assert replacement.renewed_from_id == old.pk
    assert replacement.credential.private_key == ''
    new_cert = replacement.credential.get_certificate()
    assert _public_key_der(new_cert) == new_key.as_crypto().public_key().public_bytes(
        Encoding.DER, PublicFormat.SubjectPublicKeyInfo
    )
    assert new_cert.subject == old_cert.subject
    old.refresh_from_db()
    assert old.credential.certificate_id == old_cert_model_pk


def test_renew_keyless_credential_rejects_changed_subject(
    admin_client: Client, device_instance: dict[str, Any]
) -> None:
    """A keyless renewal CSR cannot change the credential identity."""
    device = device_instance['device']
    key = KeyGenerator.generate_private_key(domain=device.domain)
    old = issue_test_credential(
        device,
        'tls_client',
        common_name='Keyless Renew',
        public_key=key.public_key_serializer.as_crypto(),
    )
    _allow_profile(device, old.certificate_profile)
    old_cert = old.credential.get_certificate()
    other_subject = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, 'Other Name')])
    csr = _csr_for(old_cert, KeyGenerator.generate_private_key(domain=device.domain).as_crypto(), other_subject)
    url = f'/home/topology/devices/{device.pk}/credentials/{old.pk}/renew/'
    response = admin_client.post(url, {'csr_text': csr.public_bytes(Encoding.PEM).decode()})
    assert response.status_code == HTTPStatus.OK
    assert b'must match the existing certificate' in response.content
    assert not IssuedCredentialModel.objects.exclude(pk=old.pk).exists()


def test_renew_revoked_credential_is_rejected(
    admin_client: Client, tls_client_credential_instance: dict[str, Any]
) -> None:
    """A revoked credential cannot be renewed by posting the renewal URL directly."""
    device = tls_client_credential_instance['device']
    old = tls_client_credential_instance['issued_credential']
    RevokedCertificateModel.objects.create(certificate=old.credential.certificate)
    url = f'/home/topology/devices/{device.pk}/credentials/{old.pk}/renew/'
    assert admin_client.get(url).status_code == HTTPStatus.NOT_FOUND
    response = admin_client.post(url, {'key_mode': 'new'})
    assert response.status_code == HTTPStatus.NOT_FOUND
    assert not IssuedCredentialModel.objects.exclude(pk=old.pk).exists()


def test_renewal_modes_do_not_decrypt_private_keys(
    tls_client_credential_instance: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Batch renewal mode lookup does not select or decrypt stored private keys."""
    credential = tls_client_credential_instance['issued_credential'].credential

    def fail_decryption(*_args: Any, **_kwargs: Any) -> str:
        msg = 'private keys must not be decrypted to determine renewal mode'
        raise AssertionError(msg)

    monkeypatch.setattr('util.encrypted_fields.decrypt_app_secret', fail_decryption)
    assert credential_renewal_modes([credential.pk]) == {credential.pk: 'private_key'}


def test_device_page_skips_renewal_modes_without_issue_permission(
    client: Client,
    django_user_model: Any,
    tls_client_credential_instance: dict[str, Any],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A viewer who cannot renew does not trigger renewal mode lookup."""
    device = tls_client_credential_instance['device']
    sign_in(client, django_user_model, 'manage_devices')

    def fail_lookup(*_args: Any, **_kwargs: Any) -> dict[int, str]:
        msg = 'renewal modes must not be loaded without issue permission'
        raise AssertionError(msg)

    monkeypatch.setattr('home.topology.credential_renewal_modes', fail_lookup)
    response = client.get(f'/home/topology/devices/{device.pk}/')
    assert response.status_code == HTTPStatus.OK


def test_renew_action_requires_issue_permission(
    client: Client, django_user_model: Any, tls_client_credential_instance: dict[str, Any]
) -> None:
    """Device management alone does not expose the Renew action."""
    device = tls_client_credential_instance['device']
    issued = tls_client_credential_instance['issued_credential']
    url = f'/home/topology/devices/{device.pk}/'
    sign_in(client, django_user_model, 'manage_devices')
    page = BeautifulSoup(client.get(url).content, 'html.parser')
    card = page.select_one(f'#issuance-{issued.pk}')
    renew_path = f'/home/topology/devices/{device.pk}/credentials/{issued.pk}/renew/'
    assert not card.select_one(f'a[href="{renew_path}"]')
    user = django_user_model.objects.get(username='topology')
    user.user_permissions.add(Permission.objects.get(codename='issue_certificates'))
    page = BeautifulSoup(client.get(url).content, 'html.parser')
    card = page.select_one(f'#issuance-{issued.pk}')
    assert card.select_one(f'a[href="{renew_path}"]')
