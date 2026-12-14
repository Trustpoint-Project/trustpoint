# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Pure OPC UA certificate-type policy checks.

These helpers only inspect a certificate profile or a CSR and return a message;
they do not open a session or touch the database, so they can be tested without
an OPC UA server.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from cryptography.hazmat.primitives.asymmetric import ec, rsa

if TYPE_CHECKING:
    from cryptography import x509


def profile_eku_usages(profile: Any) -> set[str]:
    """Extract extended-key-usage names from a certificate profile or profile dict."""
    try:
        profile_json = profile.profile if hasattr(profile, 'profile') else profile
        extensions = profile_json.get('ext', profile_json.get('extensions', {})) or {}
        extended = extensions.get('extended_key_usage', {}) or {}
        usages = extended.get('usages', []) if isinstance(extended, dict) else []
        if isinstance(usages, dict):
            usages = usages.get('value', [])
        return {str(usage).lower() for usage in usages or []}
    except (AttributeError, TypeError, ValueError):
        return set()


def profile_incompatibility(profile: Any, type_id: int, type_name: str) -> str | None:
    """Return why a profile cannot serve a certificate type, or None when compatible."""
    from request.gds_push.gds_push_service import CertificateTypes  # noqa: PLC0415

    usages = profile_eku_usages(profile)
    required: set[str] = set()
    if type_id in CertificateTypes.TLS_SERVER_TYPE_IDS:
        required = {'server_auth'}
    elif type_id in CertificateTypes.TLS_CLIENT_TYPE_IDS:
        required = {'client_auth'}
    elif type_id in CertificateTypes.APPLICATION_TYPE_IDS:
        required = {'server_auth'}
    if required and not required.issubset(usages):
        name = getattr(profile, 'unique_name', str(profile))
        return (
            f'Certificate profile "{name}" is not compatible with certificate type '
            f'"{type_name}": missing {", ".join(sorted(required))}.'
        )
    return None


def csr_key_incompatibility(csr: x509.CertificateSigningRequest, type_id: int, type_name: str) -> str | None:
    """Return why a CSR key family cannot satisfy a certificate type, or None."""
    from request.gds_push.gds_push_service import CertificateTypes  # noqa: PLC0415

    public_key = csr.public_key()
    rsa_types = {
        CertificateTypes.RSA_MIN_APPLICATION_CERTIFICATE.Identifier,
        CertificateTypes.RSA_SHA256_APPLICATION_CERTIFICATE.Identifier,
    }
    if type_id in rsa_types and not isinstance(public_key, rsa.RSAPublicKey):
        return f'Certificate type {type_name} requires an RSA key.'
    if type_id in CertificateTypes.ECC_TYPE_CURVES and not isinstance(public_key, ec.EllipticCurvePublicKey):
        return f'Certificate type {type_name} requires an ECC key.'
    return None
