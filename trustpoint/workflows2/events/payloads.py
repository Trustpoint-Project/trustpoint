# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Helpers for building JSON-safe Workflow 2 event payloads."""

from __future__ import annotations

from datetime import datetime
from typing import TYPE_CHECKING, Any

from cryptography import x509

if TYPE_CHECKING:
    from pki.models.certificate import CertificateModel


DEVICE_TRACKED_FIELDS: tuple[str, ...] = (
    'common_name',
    'serial_number',
    'domain_id',
    'opc_server_port',
    'device_type',
    'onboarding_config_id',
    'no_onboarding_config_id',
    'opc_gds_push_enable_periodic_update',
    'opc_gds_push_renewal_interval',
    'opc_gds_push_enable_domain_credential_renewal',
    'opc_gds_push_domain_credential_renewal_interval',
)


def build_enrollment_request_snapshot(certificate: x509.Certificate) -> dict[str, Any]:
    """Snapshot effective issued attributes, despite the historical ``request`` name.

    As in credential saving, use the first subject attribute for each OID.
    This deliberately does not preserve repeated RDNs or arbitrary OIDs.
    Unsupported attribute values become null; unsupported SAN types are omitted.
    """
    subject: dict[str, str | None] = {}
    for field, oid in (
        ('common_name', x509.NameOID.COMMON_NAME),
        ('serial_number', x509.NameOID.SERIAL_NUMBER),
        ('organization', x509.NameOID.ORGANIZATION_NAME),
        ('organizational_unit', x509.NameOID.ORGANIZATIONAL_UNIT_NAME),
        ('country', x509.NameOID.COUNTRY_NAME),
        ('state_or_province', x509.NameOID.STATE_OR_PROVINCE_NAME),
        ('locality', x509.NameOID.LOCALITY_NAME),
    ):
        attributes = certificate.subject.get_attributes_for_oid(oid)
        value = attributes[0].value if attributes else None
        subject[field] = value if isinstance(value, str) else None

    sans: dict[str, list[str]] = {
        'dns_names': [],
        'ip_addresses': [],
        'uris': [],
        'email_addresses': [],
    }
    try:
        extension = certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        return {'subject': subject, 'subject_alternative_names': sans}

    for field, name_type in (
        ('dns_names', x509.DNSName),
        ('ip_addresses', x509.IPAddress),
        ('uris', x509.UniformResourceIdentifier),
        ('email_addresses', x509.RFC822Name),
    ):
        sans[field] = [str(value) for value in extension.get_values_for_type(name_type)]
    return {'subject': subject, 'subject_alternative_names': sans}


def _json_scalar(value: Any) -> str | int | float | bool | None:
    """Return a JSON-safe scalar value or ``None`` for unsupported objects."""
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    return None


def _isoformat_or_none(value: Any) -> str | None:
    """Return an ISO 8601 string for datetimes and ``None`` otherwise."""
    if isinstance(value, datetime):
        return value.isoformat()
    return None


def serialize_source(source: Any) -> dict[str, Any]:
    """Serialize an event source object into plain JSON-compatible data."""
    payload = {
        'trustpoint': bool(getattr(source, 'trustpoint', False)),
        'ca_id': _json_scalar(getattr(source, 'ca_id', None)),
        'domain_id': _json_scalar(getattr(source, 'domain_id', None)),
        'device_id': _json_scalar(getattr(source, 'device_id', None)),
    }
    for key, attr in (
        ('user_id', 'user_id'),
        ('role_id', 'role_id'),
        ('organization_id', 'organization_id'),
        ('tls_id', 'tls_id'),
    ):
        value = _json_scalar(getattr(source, attr, None))
        if value is not None:
            payload[key] = value
    return payload


def build_device_snapshot(device: Any) -> dict[str, Any]:
    """Return a stable JSON-safe snapshot of tracked device fields."""
    snapshot: dict[str, Any] = {
        'id': _json_scalar(getattr(device, 'id', None)),
        'uuid': device.rfc_4122_uuid_str if hasattr(device, 'rfc_4122_uuid_str') else None,
        'ip_address': str(ip) if (ip := getattr(device, 'ip_address', None)) is not None else None,
    }
    for field_name in DEVICE_TRACKED_FIELDS:
        source = getattr(device, 'opc_ua_gds_push_config', None) if field_name.startswith('opc_') else device
        snapshot[field_name] = _json_scalar(getattr(source, field_name, None))
    return snapshot


def build_device_changes(
    before: dict[str, Any] | None,
    after: dict[str, Any] | None,
) -> dict[str, dict[str, Any]]:
    """Return a field-by-field change set between two device snapshots."""
    before_map = before or {}
    after_map = after or {}
    changes: dict[str, dict[str, Any]] = {}

    for field_name in DEVICE_TRACKED_FIELDS:
        before_value = before_map.get(field_name)
        after_value = after_map.get(field_name)
        if before_value == after_value:
            continue
        changes[field_name] = {
            'before': before_value,
            'after': after_value,
        }

    return changes


def build_certificate_snapshot(
    certificate: CertificateModel,
    *,
    cert_profile: str | None = None,
    issued_credential_type: str | None = None,
    revocation_reason: str | None = None,
    first_domain_credential: bool | None = None,
) -> dict[str, Any]:
    """Return a JSON-safe snapshot for certificate lifecycle triggers."""
    payload = {
        'id': certificate.pk,
        'common_name': certificate.common_name or '',
        'serial_number': certificate.serial_number or '',
        'sha256_fingerprint': certificate.sha256_fingerprint or '',
        'status': str(certificate.certificate_status),
        'not_valid_before': _isoformat_or_none(certificate.not_valid_before),
        'not_valid_after': _isoformat_or_none(certificate.not_valid_after),
    }
    if cert_profile:
        payload['cert_profile'] = cert_profile
    if issued_credential_type:
        payload['issued_credential_type'] = issued_credential_type
    if revocation_reason:
        payload['revocation_reason'] = revocation_reason
    if first_domain_credential is not None:
        payload['first_domain_credential'] = first_domain_credential
    return payload
