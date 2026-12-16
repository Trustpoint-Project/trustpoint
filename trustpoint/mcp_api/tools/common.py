# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Shared allowlisted serializers and query helpers for MCP tools."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, cast

from mcp_api.constants import DEFAULT_PAGE_SIZE, MAX_PAGE_OFFSET, MAX_PAGE_SIZE

if TYPE_CHECKING:
    import datetime as dt

    from django.db.models import QuerySet

    from pki.models import CaModel, CertificateModel, IssuedCredentialModel, RemoteIssuedCredentialModel

COMMON_NAME_OID = '2.5.4.3'
SORTABLE_FIELDS = frozenset({'common_name', 'created_at', 'unique_name', 'name'})
PAGING_PROPERTIES: dict[str, dict[str, Any]] = {
    'limit': {'type': 'integer', 'minimum': 1, 'maximum': MAX_PAGE_SIZE},
    'offset': {'type': 'integer', 'minimum': 0, 'maximum': MAX_PAGE_OFFSET},
}


def iso(value: dt.datetime | None) -> str | None:
    """Return an ISO 8601 timestamp in UTC."""
    return value.isoformat() if value is not None else None


def issuer_chain(certificate: CertificateModel) -> tuple[list[CertificateModel], bool]:
    """Return the stored issuer chain and whether it contains a cycle."""
    chain = [certificate]
    seen = {certificate.pk}
    current = certificate
    while True:
        parent = current.issuer_id
        if parent is None or parent.pk == current.pk:
            return chain, False
        if parent.pk in seen:
            return chain, True
        chain.append(parent)
        seen.add(parent.pk)
        current = parent


def page_args(arguments: dict[str, Any]) -> tuple[int, int]:
    """Return a bounded limit and offset."""
    limit = int(arguments.get('limit', DEFAULT_PAGE_SIZE))
    offset = int(arguments.get('offset', 0))
    return max(1, min(limit, MAX_PAGE_SIZE)), min(max(0, offset), MAX_PAGE_OFFSET)


def page_result(items: list[dict[str, Any]], total: int, limit: int, offset: int) -> dict[str, Any]:
    """Wrap a bounded page with navigation metadata."""
    next_offset = offset + len(items)
    more_rows = next_offset < total
    return {
        'items': items,
        'total': total,
        'limit': limit,
        'offset': offset,
        'has_more': more_rows and next_offset <= MAX_PAGE_OFFSET,
        'offset_limit_reached': more_rows and next_offset > MAX_PAGE_OFFSET,
    }


def apply_ordering(queryset: QuerySet[Any], arguments: dict[str, Any], default: str) -> QuerySet[Any]:
    """Apply only allowlisted sort fields so clients cannot probe arbitrary ORM paths."""
    requested = arguments.get('sort')
    ordering = default
    if isinstance(requested, str) and requested.removeprefix('-') in SORTABLE_FIELDS:
        ordering = requested
    if ordering.removeprefix('-') == 'pk':
        return queryset.order_by(ordering)
    return queryset.order_by(ordering, 'pk')


def issuer_common_name(certificate: CertificateModel) -> str | None:
    """Return the issuer CN from the already-prefetched issuer attributes."""
    for attribute in certificate.issuer.all():
        if attribute.oid == COMMON_NAME_OID:
            return attribute.value
    return None


def issued_credential_for(
    certificate: CertificateModel,
) -> IssuedCredentialModel | RemoteIssuedCredentialModel | None:
    """Return the first issued-credential owner, if any, using prefetched relations."""
    for credential in certificate.credential.all():
        issued = cast('IssuedCredentialModel | None', getattr(credential, 'issued_credential', None))
        if issued is not None:
            return issued
        remote = cast('RemoteIssuedCredentialModel | None', getattr(credential, 'remote_issued_credential', None))
        if remote is not None and remote.device_id is not None:
            return remote
    return None


def certificate_summary(certificate: CertificateModel, *, include_owner: bool = True) -> dict[str, Any]:
    """Return only safe certificate metadata."""
    issued = issued_credential_for(certificate) if include_owner else None
    return {
        'fingerprint_sha256': certificate.sha256_fingerprint,
        'subject_common_name': certificate.common_name,
        'issuer_common_name': issuer_common_name(certificate),
        'serial_number': certificate.serial_number,
        'not_valid_before': iso(certificate.not_valid_before),
        'not_valid_after': iso(certificate.not_valid_after),
        'status': certificate.certificate_status.value,
        'public_key_algorithm': certificate.spki_algorithm,
        'public_key_size': certificate.spki_key_size,
        'signature_algorithm_oid': certificate.signature_algorithm_oid,
        'is_ca': certificate.is_ca,
        'is_self_signed': certificate.is_self_signed,
        'device': issued.device.common_name if issued is not None and issued.device is not None else None,
        'device_id': issued.device.rfc_4122_uuid_str if issued is not None and issued.device is not None else None,
        'domain': issued.domain.unique_name if issued is not None and issued.domain is not None else None,
    }


def ca_summary(ca: CaModel) -> dict[str, Any]:
    """Return non-sensitive CA metadata without remote or credential details."""
    certificate = ca.ca_certificate_model
    return {
        'unique_name': ca.unique_name,
        'common_name': ca.common_name,
        'ca_type': str(ca.CaTypeChoice(ca.ca_type).label) if ca.ca_type is not None else None,
        'ca_role': str(ca.CaRole(ca.ca_role).label),
        'is_active': ca.is_active,
        'parent_ca': ca.parent_ca.unique_name if ca.parent_ca is not None else None,
        'created_at': iso(ca.created_at),
        'updated_at': iso(ca.updated_at),
        'certificate': certificate_summary(certificate, include_owner=False) if certificate is not None else None,
    }
