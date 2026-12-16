# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Optional CMP ``caPubs`` content for IP responses.

``caPubs`` lets the PKI hand an enrolled requester CA certificates to trust.
For non-AOKI onboarding the configured bundle supplies the management CA root
so an edge proxy can verify the Onboarding Service TLS certificate without an
out-of-band step. The IP carrying it is authenticated by the enrollment secret.

Configured via Django setting ``TRUSTPOINT_CMP_CA_PUBS_FILE`` (with
``TRUSTPOINT_CMP_CA_PUBS_FILE`` in the environment as fallback). Unset, missing
or invalid files leave ``caPubs`` empty and log a warning.
"""

from __future__ import annotations

import logging
import os
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding
from django.conf import settings
from pyasn1.codec.der import decoder  # type: ignore[import-untyped]
from pyasn1.type import constraint, tag, univ  # type: ignore[import-untyped]
from pyasn1_modules import rfc4210  # type: ignore[import-untyped]

CA_PUBS_FILE_SETTING = 'TRUSTPOINT_CMP_CA_PUBS_FILE'
CA_PUBS_FILE_ENV = 'TRUSTPOINT_CMP_CA_PUBS_FILE'

logger = logging.getLogger(__name__)


def _configured_ca_pubs_file() -> str:
    """Return the configured PEM bundle path from Django settings or environment."""
    configured = getattr(settings, CA_PUBS_FILE_SETTING, '')
    if isinstance(configured, Path):
        configured = str(configured)
    if isinstance(configured, str) and configured.strip():
        return configured.strip()
    return os.environ.get(CA_PUBS_FILE_ENV, '').strip()


def load_ca_pubs_certificates() -> list[x509.Certificate]:
    """Load the configured ``caPubs`` certificates; empty when unset or invalid."""
    path = _configured_ca_pubs_file()
    if not path:
        return []
    try:
        certificates = x509.load_pem_x509_certificates(Path(path).read_bytes())
    except (OSError, ValueError) as exc:
        logger.warning('Ignoring %s=%s: %s', CA_PUBS_FILE_SETTING, path, exc)
        return []
    if not certificates:
        logger.warning('Ignoring %s=%s: bundle contains no certificates.', CA_PUBS_FILE_SETTING, path)
        return []
    return certificates


def build_ca_pubs(certificates: list[x509.Certificate]) -> univ.SequenceOf:
    """Build the ``caPubs`` field of a CertRepMessage (empty when no certificates)."""
    ca_pubs = univ.SequenceOf().subtype(
        sizeSpec=constraint.ValueSizeConstraint(1, rfc4210.MAX),
        explicitTag=tag.Tag(tag.tagClassContext, tag.tagFormatConstructed, 1),
    )
    for certificate in certificates:
        asn1_certificate, _ = decoder.decode(
            certificate.public_bytes(encoding=Encoding.DER), asn1Spec=rfc4210.CMPCertificate()
        )
        ca_pubs.append(asn1_certificate)
    return ca_pubs
