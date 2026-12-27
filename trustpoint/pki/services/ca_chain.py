# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Resolve CA trust anchors for publication and rollover checks."""

from __future__ import annotations

from typing import TYPE_CHECKING

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm

if TYPE_CHECKING:
    from pki.models.ca import CaModel


def require_ca_signer(certificate: x509.Certificate) -> None:
    """Require a CA certificate permitted to sign certificates."""
    if not certificate.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
        msg = 'Certificate must be a CA certificate.'
        raise ValueError(msg)
    try:
        usage = certificate.extensions.get_extension_for_class(x509.KeyUsage).value
    except x509.ExtensionNotFound:
        usage = None
    if usage is not None and not usage.key_cert_sign:
        msg = 'CA certificate must permit certificate signing.'
        raise ValueError(msg)


def is_issued_by(certificate: x509.Certificate, issuer: x509.Certificate) -> bool:
    """Check that the candidate CA signed the certificate."""
    if certificate.issuer != issuer.subject:
        return False
    try:
        require_ca_signer(issuer)
        certificate.verify_directly_issued_by(issuer)
    except (InvalidSignature, ValueError, x509.ExtensionNotFound, UnsupportedAlgorithm):
        return False
    return True


def root_anchor(ca: CaModel) -> x509.Certificate:
    """Follow a unique, signed CA path to a self-signed root."""
    certificate = ca.get_certificate()
    if certificate is None:
        msg = 'The domain CA has no certificate.'
        raise ValueError(msg)
    credential = ca.get_credential()
    if credential is not None:
        candidates = set(credential.get_certificate_chain())
    elif ca.chain_truststore is not None:
        candidates = set(ca.chain_truststore.get_certificate_collection_serializer().as_crypto())
    else:
        candidates = set()

    # Follow the signed CA path, including for upstream truststores with unrelated certificates.
    while not is_issued_by(certificate, certificate):
        candidates.discard(certificate)
        issuers = [candidate for candidate in candidates if is_issued_by(certificate, candidate)]
        if len(issuers) != 1:
            msg = 'The domain CA has no unambiguous chain to a self-signed root.'
            raise ValueError(msg)
        [certificate] = issuers
    return certificate
