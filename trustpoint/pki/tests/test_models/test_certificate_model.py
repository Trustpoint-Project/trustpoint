# Copyright (c) 2025 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Tests for the CertificateModel class."""

# ruff: noqa: F811  # ruff does not like pytest fixtures as arguments

from datetime import UTC, datetime

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from django.db import IntegrityError, transaction
from trustpoint_core.serializer import CertificateSerializer

from pki.models.certificate import CertificateModel
from pki.tests.fixtures import self_signed_cert_with_ext  # noqa: F401


@pytest.mark.django_db
def test_save_certificate_method(self_signed_cert_with_ext: x509.Certificate) -> None:
    """Test that save_certificate method creates and stores a certificate model instance."""
    cert_model = CertificateModel.save_certificate(self_signed_cert_with_ext)
    assert isinstance(cert_model, CertificateModel)
    assert CertificateModel.objects.get(pk=cert_model.pk) == cert_model


@pytest.mark.django_db
def test_save_certificate_with_serializer(self_signed_cert_with_ext: x509.Certificate) -> None:
    """Test saving a certificate using a CertificateSerializer instead of a raw x509.Certificate."""
    cert_pem = self_signed_cert_with_ext.public_bytes(serialization.Encoding.PEM)
    serializer = CertificateSerializer.from_pem(cert_pem)
    cert_model = CertificateModel.save_certificate(serializer)
    assert cert_model


@pytest.mark.django_db
def test_same_issuer_and_serial_cannot_be_stored_twice() -> None:
    """A reused (issuer, serial) pair is rejected even with a different key."""
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, 'Serial Reuse')])
    not_before = datetime(2026, 1, 1, tzinfo=UTC)

    def build(key: ec.EllipticCurvePrivateKey) -> x509.Certificate:
        return (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(key.public_key())
            .serial_number(42)
            .not_valid_before(not_before)
            .not_valid_after(not_before.replace(year=2027))
            .sign(key, hashes.SHA256())
        )

    CertificateModel.save_certificate(build(ec.generate_private_key(ec.SECP256R1())))

    with pytest.raises(IntegrityError), transaction.atomic():
        CertificateModel.save_certificate(build(ec.generate_private_key(ec.SECP256R1())))
