# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Read-only certificate tools."""

from __future__ import annotations

from datetime import timedelta
from typing import TYPE_CHECKING, Any

from django.utils import timezone
from django.utils.translation import gettext as _

from mcp_api.registry import Tool, ToolError, register_tool
from mcp_api.tools.common import apply_ordering, certificate_summary, page_args, page_result
from pki.models import CertificateModel
from users.permissions import AppPermissions

if TYPE_CHECKING:
    from django.db.models import QuerySet

    from users.models import TrustpointUser

_CERT_PREFETCH = (
    'issuer',
    'credential__issued_credential__device',
    'credential__issued_credential__domain',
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
        return queryset.filter(not_valid_after__lte=now)
    if status == 'revoked':
        return queryset.filter(revoked_certificate__isnull=False)
    if status == 'not_yet_valid':
        return queryset.filter(not_valid_before__gt=now)
    return queryset


def list_certificates(_user: TrustpointUser, arguments: dict[str, Any]) -> dict[str, Any]:
    """List bounded certificate metadata with safe filters."""
    limit, offset = page_args(arguments)
    queryset = _apply_status_filter(_base_queryset(), arguments.get('status'))
    domain = arguments.get('domain')
    if isinstance(domain, str) and domain:
        queryset = queryset.filter(credential__issued_credential__domain__unique_name=domain)
    device = arguments.get('device')
    if isinstance(device, str) and device:
        queryset = queryset.filter(credential__issued_credential__device__common_name=device)
    queryset = apply_ordering(queryset, arguments, '-created_at').distinct()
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
    queryset = (
        _base_queryset()
        .filter(not_valid_after__gt=now, not_valid_after__lte=now + timedelta(days=within_days))
        .exclude(revoked_certificate__isnull=False)
        .order_by('not_valid_after')
        .distinct()
    )
    total = queryset.count()
    items = [certificate_summary(cert) for cert in queryset[offset : offset + limit]]
    result = page_result(items, total, limit, offset)
    result['within_days'] = within_days
    return result


_LIST_SCHEMA: dict[str, Any] = {
    'type': 'object',
    'properties': {
        'limit': {'type': 'integer', 'minimum': 1, 'maximum': 100},
        'offset': {'type': 'integer', 'minimum': 0},
        'status': {'type': 'string', 'enum': ['valid', 'expired', 'revoked', 'not_yet_valid']},
        'domain': {'type': 'string', 'maxLength': 100},
        'device': {'type': 'string', 'maxLength': 100},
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
                'limit': {'type': 'integer', 'minimum': 1, 'maximum': 100},
                'offset': {'type': 'integer', 'minimum': 0},
            },
            'additionalProperties': False,
        },
        handler=list_expiring_certificates,
    )
)
