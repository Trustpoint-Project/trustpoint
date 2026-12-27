# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Credential persistence remains independent of certificate profile policy."""

from typing import Any
from unittest.mock import Mock

import pytest
from cryptography.hazmat.primitives import hashes

from devices.issuer import CredentialSaver
from pki.models import IssuedCredentialModel, RemoteIssuedCredentialModel
from pki.models.cert_profile import CertificateProfileModel
from pki.tests.credential_helpers import issue_test_credential
from pki.util.keys import KeyGenerator


@pytest.mark.parametrize('external_key', [False, True])
def test_credential_save_errors_propagate(
    device_instance: dict[str, Any],
    *,
    monkeypatch: pytest.MonkeyPatch,
    external_key: bool,
) -> None:
    """Both persistence paths expose failures to the issuance caller."""
    device = device_instance['device']
    key = KeyGenerator.generate_private_key(domain=device.domain) if external_key else None
    method = 'save_keyless_credential' if external_key else 'save_credential_serializer'
    monkeypatch.setattr(
        f'pki.models.credential.CredentialModel.{method}', Mock(side_effect=RuntimeError('Save failed'))
    )
    with pytest.raises(RuntimeError, match='Save failed'):
        issue_test_credential(device, 'tls_client', public_key=key.public_key_serializer.as_crypto() if key else None)


def test_keyless_issuance_without_presented_certificate_creates_distinct_record(
    device_instance: dict[str, Any],
) -> None:
    """A keyless request without an authenticated old certificate must not overwrite by CN."""
    device = device_instance['device']
    first = issue_test_credential(device, 'domain_credential')
    first_chain = [certificate.fingerprint(hashes.SHA256()) for certificate in first.credential.get_certificate_chain()]
    key = KeyGenerator.generate_private_key(domain=device.domain)
    second = issue_test_credential(device, 'domain_credential', public_key=key.public_key_serializer.as_crypto())
    assert first.pk != second.pk
    assert (
        IssuedCredentialModel.objects.filter(
            device=device,
            issued_credential_type=IssuedCredentialModel.IssuedCredentialType.DOMAIN_CREDENTIAL,
        ).count()
        == 2
    )
    assert [
        certificate.fingerprint(hashes.SHA256()) for certificate in second.credential.get_certificate_chain()
    ] == first_chain


def test_credential_saver_preserves_associations_and_updates_profile(device_instance: dict[str, Any]) -> None:
    """Explicit replacement preserves device/domain links and records the selected profile reference."""
    device = device_instance['device']
    issued = issue_test_credential(device, 'tls_client', common_name='saver-test')
    saver = CredentialSaver(device, device.domain)
    assert saver.device == device
    assert saver.domain == device.domain
    profile = CertificateProfileModel.objects.create(unique_name='changed_profile', profile_json={})
    certificate = issued.credential.get_certificate()
    updated = saver.save_keyless_credential(
        certificate,
        issued.credential.get_certificate_chain(),
        'saver-test',
        IssuedCredentialModel.IssuedCredentialType.APPLICATION_CREDENTIAL,
        profile,
        replace_existing=True,
        replace_certificate=certificate,
    )
    assert updated.pk == issued.pk
    assert updated.certificate_profile == profile
    updated.refresh_from_db()
    assert updated.certificate_profile == profile


def test_keyless_replacement_requires_matching_authenticated_certificate(device_instance: dict[str, Any]) -> None:
    """Replacement targets the record holding the presented certificate, not the first matching CN."""
    device = device_instance['device']
    first = issue_test_credential(device, 'tls_client', common_name='duplicate')
    second = issue_test_credential(device, 'tls_client', common_name='duplicate')
    saver = CredentialSaver(device, device.domain)
    updated = saver.save_keyless_credential(
        first.credential.get_certificate(),
        first.credential.get_certificate_chain(),
        'duplicate',
        IssuedCredentialModel.IssuedCredentialType.APPLICATION_CREDENTIAL,
        first.certificate_profile,
        replace_existing=True,
        replace_certificate=second.credential.get_certificate(),
    )
    assert updated.pk == second.pk
    assert first.credential.get_certificate() != second.credential.get_certificate()


def test_remote_keyless_issuance_does_not_replace_by_default(device_instance: dict[str, Any]) -> None:
    """Remote keyless issuance creates distinct records unless replacement is explicit."""
    device = device_instance['device']
    local = issue_test_credential(device, 'tls_client', common_name='remote-test')
    saver = CredentialSaver(device, device.domain)
    certificate = local.credential.get_certificate()
    chain = local.credential.get_certificate_chain()
    first = saver.save_remote_keyless_credential(certificate, chain, 'remote-test', local.certificate_profile)
    second = saver.save_remote_keyless_credential(certificate, chain, 'remote-test', local.certificate_profile)
    assert second.pk != first.pk
    assert RemoteIssuedCredentialModel.objects.filter(device=device, common_name='remote-test').count() == 2


def test_remote_credential_renewal_stores_the_selected_profile(device_instance: dict[str, Any]) -> None:
    """Explicit remote replacement updates the existing record and selected profile."""
    device = device_instance['device']
    local = issue_test_credential(device, 'tls_client', common_name='remote-test')
    saver = CredentialSaver(device, device.domain)
    certificate = local.credential.get_certificate()
    chain = local.credential.get_certificate_chain()
    first = saver.save_remote_keyless_credential(certificate, chain, 'remote-test', local.certificate_profile)
    assert first.certificate_profile == local.certificate_profile
    replacement = CertificateProfileModel.objects.create(unique_name='replacement_profile', profile_json={})
    renewed = saver.save_remote_keyless_credential(
        certificate,
        chain,
        'remote-test',
        replacement,
        replace_existing=True,
        replace_certificate=certificate,
    )
    assert renewed.pk == first.pk
    renewed.refresh_from_db()
    assert renewed.certificate_profile == replacement
