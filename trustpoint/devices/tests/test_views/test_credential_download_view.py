# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Tests for the credential download file formats."""

import io
import zipfile
from http import HTTPStatus
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.serialization import pkcs7, pkcs12
from django.test import Client
from django.urls import reverse
from django.utils import timezone

from pki.models import CaModel, CertificateModel, CrlModel
from pki.util.crl import generate_crl_with_revoked_certs

PASSWORD = 'test-password-123'  # noqa: S105


def _download(client: Client, issued_credential: Any, file_format: str) -> tuple[str, bytes]:
    url = reverse('devices:devices_credential-download', kwargs={'pk': issued_credential.pk})
    response: Any = client.post(url, {'password': PASSWORD, 'file_format': file_format})
    assert response.status_code == HTTPStatus.OK
    return response['Content-Disposition'], b''.join(response.streaming_content)


def _fingerprints(certificates: list[x509.Certificate]) -> list[bytes]:
    return [certificate.fingerprint(hashes.SHA256()) for certificate in certificates]


@pytest.mark.django_db
def test_zip_archive_contains_pem_and_der_chains(admin_client: Client, mock_models: dict[str, Any]) -> None:
    """ZIP downloads include key, certificate and root-last chains in PEM and DER."""
    issued_credential = mock_models['issued_credential']
    _, body = _download(admin_client, issued_credential, 'pem_zip')

    archive = zipfile.ZipFile(io.BytesIO(body))
    assert archive.namelist()[0] == 'Please delete files after deployment.txt'
    assert archive.namelist()[1] == 'README.md'
    assert set(archive.namelist()) == {
        'Please delete files after deployment.txt',
        'README.md',
        'credential_bundle.pem',
        'private_key.pem',
        'private_key.der',
        'certificate.pem',
        'certificate.der',
        'full_chain.pem',
        'full_chain.p7b',
        'certificate_chain.pem',
        'certificate_chain.p7b',
    }
    readme = archive.read('README.md').decode()
    assert b'Delete this archive' in archive.read('README.md')
    assert issued_credential.common_name in readme
    assert mock_models['device'].serial_number in readme
    for name in archive.namelist():
        if name not in {'README.md', 'Please delete files after deployment.txt'}:
            assert name in readme

    full_chain = x509.load_pem_x509_certificates(archive.read('full_chain.pem'))
    certificate_chain = x509.load_pem_x509_certificates(archive.read('certificate_chain.pem'))
    assert full_chain[0].fingerprint(hashes.SHA256()) == (
        issued_credential.credential.get_certificate().fingerprint(hashes.SHA256())
    )
    assert _fingerprints(certificate_chain) == _fingerprints(full_chain[1:])
    assert full_chain[-1].subject == full_chain[-1].issuer

    der_chain = pkcs7.load_der_pkcs7_certificates(archive.read('certificate_chain.p7b'))
    # PKCS#7 is a SET OF, so it does not preserve the chain order.
    assert set(_fingerprints(der_chain)) == set(_fingerprints(certificate_chain))

    bundle = archive.read('credential_bundle.pem')
    assert bundle.startswith(b'-----BEGIN ENCRYPTED PRIVATE KEY-----')
    for certificate in full_chain:
        assert certificate.public_bytes(serialization.Encoding.PEM) in bundle

    private_key = serialization.load_pem_private_key(archive.read('private_key.pem'), PASSWORD.encode())
    assert private_key.public_key() == full_chain[0].public_key()


def _create_active_crl(ca: CaModel) -> bytes:
    crl = generate_crl_with_revoked_certs(ca)
    crl_pem = crl.public_bytes(serialization.Encoding.PEM)
    CrlModel.objects.create(ca=ca, crl_pem=crl_pem.decode(), this_update=timezone.now(), is_active=True)
    return crl_pem


@pytest.mark.django_db
def test_zip_archive_includes_active_crls(admin_client: Client, mock_models: dict[str, Any]) -> None:
    """Active CRLs of the issuing CAs are added to the archive."""
    crl_pem = _create_active_crl(mock_models['ca'])

    _, body = _download(admin_client, mock_models['issued_credential'], 'pem_zip')

    archive = zipfile.ZipFile(io.BytesIO(body))
    crl_files = [name for name in archive.namelist() if name.startswith('crls/')]
    assert len(crl_files) == 1
    assert archive.read(crl_files[0]) == crl_pem


@pytest.mark.django_db
def test_zip_archive_includes_crl_when_keyless_ca_shares_certificate(
    admin_client: Client, mock_models: dict[str, Any]
) -> None:
    """The issuing CA wins over a keyless CA that uses the same certificate."""
    ca = mock_models['ca']
    _create_active_crl(ca)
    CaModel.objects.create(
        unique_name='aaa-keyless',
        ca_type=CaModel.CaTypeChoice.KEYLESS,
        certificate=ca.ca_certificate_model,
    )

    _, body = _download(admin_client, mock_models['issued_credential'], 'pem_zip')

    archive = zipfile.ZipFile(io.BytesIO(body))
    assert [name for name in archive.namelist() if name.startswith('crls/')]


@pytest.mark.django_db
def test_zip_archive_survives_cyclic_issuer_links(admin_client: Client, mock_models: dict[str, Any]) -> None:
    """A cyclic issuer link falls back to the stored chain instead of raising a 500."""
    issued_credential = mock_models['issued_credential']
    issuing_certificate, root_certificate = issued_credential.credential.certificate.get_certificate_chain()
    CertificateModel.objects.filter(pk=root_certificate.pk).update(issuer_id=issuing_certificate)

    _, body = _download(admin_client, issued_credential, 'pem_zip')

    archive = zipfile.ZipFile(io.BytesIO(body))
    full_chain = x509.load_pem_x509_certificates(archive.read('full_chain.pem'))
    assert full_chain[-1].subject == full_chain[-1].issuer


@pytest.mark.django_db
def test_download_page_lists_pfx_option(admin_client: Client, mock_models: dict[str, Any]) -> None:
    """The download page offers PFX next to the PKCS#12 archive."""
    url = reverse('devices:devices_credential-download', kwargs={'pk': mock_models['issued_credential'].pk})

    response = admin_client.get(url)

    assert response.status_code == HTTPStatus.OK
    content = response.content.decode()
    assert 'PKCS#12 (.p12)' in content
    assert 'PFX (.pfx)' in content
    assert 'value="pfx"' in content


@pytest.mark.django_db
def test_pfx_download_uses_pfx_extension(admin_client: Client, mock_models: dict[str, Any]) -> None:
    """PFX downloads the PKCS#12 container with the Windows file extension."""
    issued_credential = mock_models['issued_credential']
    content_disposition, body = _download(admin_client, issued_credential, 'pfx')

    assert '.pfx' in content_disposition
    loaded = pkcs12.load_pkcs12(body, PASSWORD.encode())
    assert loaded.key is not None
    assert loaded.cert is not None
    assert loaded.cert.friendly_name == issued_credential.common_name.encode()
