# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Pure GDS certificate-type checks, without an OPC UA server."""

from types import SimpleNamespace

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from request.gds_push.certificate_policy import (
    csr_key_incompatibility,
    profile_eku_usages,
    profile_incompatibility,
)


def _csr(key: ec.EllipticCurvePrivateKey | rsa.RSAPrivateKey) -> x509.CertificateSigningRequest:
    return x509.CertificateSigningRequestBuilder().subject_name(x509.Name([])).sign(key, hashes.SHA256())


def test_profile_eku_usages_reads_both_shapes() -> None:
    """The profile may be a model or a plain dict."""
    profile = SimpleNamespace(profile={'ext': {'extended_key_usage': {'usages': ['server_auth']}}})
    assert profile_eku_usages(profile) == {'server_auth'}
    assert profile_eku_usages({'ext': {'extended_key_usage': {'usages': {'value': ['client_auth']}}}}) == {
        'client_auth'
    }


def test_tls_server_profile_requires_server_auth() -> None:
    """A profile without serverAuth is rejected for a TLS server type."""
    profile = SimpleNamespace(
        unique_name='client-only', profile={'ext': {'extended_key_usage': {'usages': ['client_auth']}}}
    )
    error = profile_incompatibility(profile, 19325, 'TlsServerCertificateType')
    assert error is not None and 'server_auth' in error
    compatible = SimpleNamespace(profile={'ext': {'extended_key_usage': {'usages': ['server_auth']}}})
    assert profile_incompatibility(compatible, 19325, 'TlsServerCertificateType') is None


def test_csr_key_family_must_match_the_type() -> None:
    """An ECC key cannot fill an RSA certificate slot and vice versa."""
    ecc = _csr(ec.generate_private_key(ec.SECP256R1()))
    rsa_csr = _csr(rsa.generate_private_key(public_exponent=65537, key_size=2048))

    assert csr_key_incompatibility(ecc, 12560, 'RsaSha256ApplicationCertificateType') == (
        'Certificate type RsaSha256ApplicationCertificateType requires an RSA key.'
    )
    assert csr_key_incompatibility(rsa_csr, 23538, 'EccNistP256ApplicationCertificateType') == (
        'Certificate type EccNistP256ApplicationCertificateType requires an ECC key.'
    )
    assert csr_key_incompatibility(rsa_csr, 12560, 'RsaSha256ApplicationCertificateType') is None
    assert csr_key_incompatibility(ecc, 23538, 'EccNistP256ApplicationCertificateType') is None
