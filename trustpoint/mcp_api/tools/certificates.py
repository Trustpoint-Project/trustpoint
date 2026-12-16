# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Read-only certificate tools."""

from __future__ import annotations

from datetime import timedelta
from typing import TYPE_CHECKING, Any

from cryptography.exceptions import InvalidSignature
from django.db.models import Q
from django.utils import timezone
from django.utils.translation import gettext as _

from mcp_api.registry import Tool, ToolError, register_tool
from mcp_api.tools.common import PAGING_PROPERTIES, apply_ordering, certificate_summary, page_args, page_result
from pki.models import CertificateModel, TruststoreModel
from users.permissions import AppPermissions

if TYPE_CHECKING:
    from django.db.models import QuerySet

    from users.models import TrustpointUser

_CERT_PREFETCH = (
    'issuer',
    'credential__issued_credential__device',
    'credential__issued_credential__domain',
    'credential__remote_issued_credential__device',
    'credential__remote_issued_credential__domain',
)


def _base_queryset() -> QuerySet[CertificateModel]:
    return CertificateModel.objects.select_related(
        'revoked_certificate', 'basic_constraints_extension'
    ).prefetch_related(*_CERT_PREFETCH)


def _apply_status_filter(queryset: QuerySet[CertificateModel], status: str | None) -> QuerySet[CertificateModel]:
    now = timezone.now()
    if status == 'valid':
        return queryset.filter(not_valid_before__lte=now, not_valid_after__gt=now, revoked_certificate__isnull=True)
    if status == 'expired':
        return queryset.filter(not_valid_after__lte=now, revoked_certificate__isnull=True)
    if status == 'revoked':
        return queryset.filter(revoked_certificate__isnull=False)
    if status == 'not_yet_valid':
        return queryset.filter(not_valid_before__gt=now, revoked_certificate__isnull=True)
    return queryset


def list_certificates(_user: TrustpointUser, arguments: dict[str, Any]) -> dict[str, Any]:
    """List bounded certificate metadata with safe filters."""
    limit, offset = page_args(arguments)
    queryset = _apply_status_filter(_base_queryset(), arguments.get('status'))
    domain = arguments.get('domain')
    if isinstance(domain, str) and domain:
        queryset = queryset.filter(
            Q(credential__issued_credential__domain__unique_name=domain)
            | Q(credential__remote_issued_credential__domain__unique_name=domain)
        )
    device = arguments.get('device')
    if isinstance(device, str) and device:
        queryset = queryset.filter(
            Q(credential__issued_credential__device__common_name=device)
            | Q(credential__remote_issued_credential__device__common_name=device)
        )
    search = arguments.get('search')
    if isinstance(search, str) and search:
        queryset = queryset.filter(Q(common_name__icontains=search) | Q(serial_number__icontains=search))
    # pk order matches insertion order and uses the primary-key index; created_at is not indexed.
    queryset = apply_ordering(queryset, arguments, '-pk').distinct()
    total = queryset.count()
    items = [certificate_summary(cert) for cert in queryset[offset : offset + limit]]
    return page_result(items, total, limit, offset)


def get_certificate(_user: TrustpointUser, arguments: dict[str, Any]) -> dict[str, Any]:
    """Return one certificate by its SHA-256 fingerprint."""
    fingerprint = str(arguments['fingerprint']).upper()
    certificate = _base_queryset().filter(sha256_fingerprint=fingerprint).first()
    if certificate is None:
        raise ToolError(_('No certificate exists with this fingerprint.'))
    return certificate_summary(certificate)


def list_expiring_certificates(_user: TrustpointUser, arguments: dict[str, Any]) -> dict[str, Any]:
    """List unrevoked certificates expiring inside a bounded window."""
    limit, offset = page_args(arguments)
    within_days = int(arguments.get('within_days', 30))
    now = timezone.now()
    window_end = now + timedelta(days=within_days)
    queryset = (
        _base_queryset()
        .filter(not_valid_before__lte=now, not_valid_after__gt=now, not_valid_after__lte=window_end)
        .exclude(revoked_certificate__isnull=False)
        .order_by('not_valid_after')
        .distinct()
    )
    total = queryset.count()
    items = [certificate_summary(cert) for cert in queryset[offset : offset + limit]]
    result = page_result(items, total, limit, offset)
    result['within_days'] = within_days
    return result


def _issuer_chain(certificate: CertificateModel) -> tuple[list[CertificateModel], bool]:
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


def check_certificate_chain(_user: TrustpointUser, arguments: dict[str, Any]) -> dict[str, Any]:
    """Return safe chain, signature, validity, and truststore diagnostics for one certificate."""
    fingerprint = str(arguments['fingerprint']).upper()
    certificate = _base_queryset().filter(sha256_fingerprint=fingerprint).first()
    if certificate is None:
        raise ToolError(_('No certificate exists with this fingerprint.'))

    chain, has_cycle = _issuer_chain(certificate)
    issues: list[str] = []
    if has_cycle:
        issues.append('Certificate issuer chain contains a cycle.')

    items = []
    signatures_valid = True
    for index, chain_certificate in enumerate(chain):
        summary = certificate_summary(chain_certificate, include_owner=False)
        parent = chain[index + 1] if index + 1 < len(chain) else None
        signature_verified: bool | None = None
        if parent is not None:
            try:
                chain_certificate.get_certificate_serializer().as_crypto().verify_directly_issued_by(
                    parent.get_certificate_serializer().as_crypto()
                )
                signature_verified = True
            except (InvalidSignature, ValueError, TypeError):
                signature_verified = False
                signatures_valid = False
                issues.append(f'Signature of {summary["subject_common_name"]} is not valid for its issuer.')
        if summary['status'] != CertificateModel.CertificateStatus.OK:
            issues.append(f'Certificate {summary["subject_common_name"]} status is {summary["status"]}.')
        if parent is not None:
            issuer_fingerprint = parent.sha256_fingerprint
        elif summary['is_self_signed']:
            issuer_fingerprint = summary['fingerprint_sha256']
        else:
            issuer_fingerprint = None
        items.append(
            {
                **summary,
                'issuer_fingerprint_sha256': issuer_fingerprint,
                'signature_verified_by_parent': signature_verified,
            }
        )

    root = chain[-1]
    root_summary = certificate_summary(root, include_owner=False)
    chain_complete = bool(root_summary['is_self_signed']) and not has_cycle
    trusted_roots = sorted(
        TruststoreModel.objects.filter(certificates=root).values_list('unique_name', flat=True).distinct()
    )
    if not chain_complete:
        issues.append('Certificate chain does not end at a self-signed root certificate.')
    return {
        'fingerprint_sha256': certificate.sha256_fingerprint,
        'chain': items,
        'chain_complete': chain_complete,
        'signatures_valid': signatures_valid,
        'certificates_valid': all(item['status'] == CertificateModel.CertificateStatus.OK for item in items),
        'trusted_in_truststores': trusted_roots,
        'issues': issues,
    }


_LIST_SCHEMA: dict[str, Any] = {
    'type': 'object',
    'properties': {
        **PAGING_PROPERTIES,
        'status': {'type': 'string', 'enum': ['valid', 'expired', 'revoked', 'not_yet_valid']},
        'domain': {'type': 'string', 'maxLength': 100},
        'device': {'type': 'string', 'maxLength': 100},
        'search': {'type': 'string', 'maxLength': 100},
        'sort': {'type': 'string', 'enum': ['created_at', '-created_at', 'common_name', '-common_name']},
    },
    'additionalProperties': False,
}

register_tool(
    Tool(
        name='list_certificates',
        description=(
            'List certificate metadata visible to the authenticated service account. '
            'Returns bounded pages with subject, issuer, validity, status, key and signature algorithm, '
            'fingerprint, and associated device/domain when available. Read-only.'
        ),
        category='certificates',
        permission=AppPermissions.ISSUE_CERTIFICATES,
        input_schema=_LIST_SCHEMA,
        handler=list_certificates,
    )
)
register_tool(
    Tool(
        name='get_certificate',
        description='Return metadata for one certificate identified by its SHA-256 fingerprint. Read-only.',
        category='certificates',
        permission=AppPermissions.ISSUE_CERTIFICATES,
        input_schema={
            'type': 'object',
            'properties': {'fingerprint': {'type': 'string', 'pattern': '^[0-9A-Fa-f]{64}$'}},
            'required': ['fingerprint'],
            'additionalProperties': False,
        },
        handler=get_certificate,
    )
)
register_tool(
    Tool(
        name='check_certificate_chain',
        description=(
            'Inspect the stored issuer chain for one certificate by SHA-256 fingerprint: chain metadata, '
            'signature verification, validity status, self-signed root status, and truststore membership. '
            'Read-only.'
        ),
        category='certificates',
        permission=AppPermissions.ISSUE_CERTIFICATES,
        input_schema={
            'type': 'object',
            'properties': {'fingerprint': {'type': 'string', 'pattern': '^[0-9A-Fa-f]{64}$'}},
            'required': ['fingerprint'],
            'additionalProperties': False,
        },
        handler=check_certificate_chain,
    )
)
register_tool(
    Tool(
        name='list_expiring_certificates',
        description=(
            'List unrevoked certificates that expire within a bounded number of days. '
            'Returns the same safe metadata as list_certificates. Read-only.'
        ),
        category='certificates',
        permission=AppPermissions.ISSUE_CERTIFICATES,
        input_schema={
            'type': 'object',
            'properties': {
                'within_days': {'type': 'integer', 'minimum': 1, 'maximum': 365, 'default': 30},
                **PAGING_PROPERTIES,
            },
            'additionalProperties': False,
        },
        handler=list_expiring_certificates,
    )
)
