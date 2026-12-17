# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Read-only certificate authority tools."""

from __future__ import annotations

from datetime import timedelta
from typing import TYPE_CHECKING, Any

from django.db.models import Count, Prefetch, prefetch_related_objects
from django.utils import timezone
from django.utils.translation import gettext as _

from mcp_api.registry import Tool, ToolError, register_tool
from mcp_api.tools.common import (
    PAGING_PROPERTIES,
    apply_ordering,
    ca_summary,
    certificate_summary,
    iso,
    issuer_chain,
    page_args,
    page_result,
)
from pki.models import CaModel, CrlModel, TruststoreModel, TruststoreOrderModel
from users.permissions import AppPermissions

if TYPE_CHECKING:
    from users.models import TrustpointUser

MAX_TRUSTSTORE_CERTIFICATES = 20


def _ca_queryset() -> Any:
    return (
        CaModel.objects.select_related(
            'parent_ca',
            'certificate__basic_constraints_extension',
            'credential__certificate__basic_constraints_extension',
        )
        .prefetch_related(
            'certificate__issuer',
            'certificate__revoked_certificate',
            'credential__certificate__issuer',
            'credential__certificate__revoked_certificate',
        )
        .annotate(domain_count=Count('domains', distinct=True))
    )


def _summary(ca: CaModel) -> dict[str, Any]:
    result = ca_summary(ca)
    result['domain_count'] = int(getattr(ca, 'domain_count', 0))
    return result


def list_cas(_user: TrustpointUser, arguments: dict[str, Any]) -> dict[str, Any]:
    """List configured CAs with non-sensitive metadata."""
    limit, offset = page_args(arguments)
    queryset = _ca_queryset()
    if 'is_active' in arguments:
        queryset = queryset.filter(is_active=bool(arguments['is_active']))
    search = arguments.get('search')
    if isinstance(search, str) and search:
        queryset = queryset.filter(unique_name__icontains=search)
    queryset = apply_ordering(queryset, arguments, 'unique_name')
    total = queryset.count()
    items = [_summary(ca) for ca in queryset[offset : offset + limit]]
    return page_result(items, total, limit, offset)


def get_ca(_user: TrustpointUser, arguments: dict[str, Any]) -> dict[str, Any]:
    """Return one CA with parent/child relationships and certificate chain details."""
    ca = _ca_queryset().filter(unique_name=str(arguments['unique_name'])).first()
    if ca is None:
        raise ToolError(_('No certificate authority exists with this name.'))
    result = _summary(ca)
    result['child_cas'] = sorted(ca.child_cas.values_list('unique_name', flat=True))
    certificate = ca.ca_certificate_model
    if certificate is None:
        result['certificate_chain'] = []
    else:
        chain, has_cycle = issuer_chain(certificate)
        if has_cycle:
            raise ToolError(_('Certificate issuer chain contains a cycle.'))
        result['certificate_chain'] = [certificate_summary(cert, include_owner=False) for cert in chain]
    return result


def _crl_queryset() -> Any:
    return CaModel.objects.prefetch_related(
        Prefetch('crls', queryset=CrlModel.objects.filter(is_active=True), to_attr='active_crls')
    )


def get_crl_status(_user: TrustpointUser, arguments: dict[str, Any]) -> dict[str, Any]:
    """List active CRL freshness per certificate authority."""
    limit, offset = page_args(arguments)
    queryset = _crl_queryset()
    unique_name = arguments.get('unique_name')
    if isinstance(unique_name, str) and unique_name:
        queryset = queryset.filter(unique_name=unique_name)
    queryset = queryset.order_by('unique_name')
    total = queryset.count()
    items = []
    for ca in queryset[offset : offset + limit]:
        active_crls = getattr(ca, 'active_crls', [])
        crl = active_crls[0] if active_crls else None
        if not ca.is_issuing_ca:
            status = 'not_applicable'
        elif crl is None:
            status = 'missing'
        elif crl.is_expired():
            status = 'expired'
        else:
            status = 'ok'
        items.append(
            {
                'ca': ca.unique_name,
                'ca_active': ca.is_active,
                'status': status,
                'has_active_crl': crl is not None,
                'crl_number': crl.crl_number if crl is not None else None,
                'this_update': iso(crl.this_update) if crl is not None else None,
                'next_update': iso(crl.next_update) if crl is not None else None,
                'days_left': crl.days_left if crl is not None else None,
            }
        )
    return page_result(items, total, limit, offset)


def _truststore_queryset() -> Any:
    return TruststoreModel.objects.prefetch_related(
        Prefetch(
            'truststoreordermodel_set',
            queryset=TruststoreOrderModel.objects.select_related(
                'certificate__revoked_certificate', 'certificate__basic_constraints_extension'
            ).order_by('order'),
            to_attr='entries',
        )
    )


def get_truststore_status(_user: TrustpointUser, arguments: dict[str, Any]) -> dict[str, Any]:
    """List truststores with certificate validity and expiry counts."""
    limit, offset = page_args(arguments)
    queryset = _truststore_queryset()
    unique_name = arguments.get('unique_name')
    if isinstance(unique_name, str) and unique_name:
        queryset = queryset.filter(unique_name=unique_name)
    queryset = queryset.order_by('unique_name')
    total = queryset.count()
    now = timezone.now()
    window_end = now + timedelta(days=30)
    pending = []
    selected_all = []
    for truststore in queryset[offset : offset + limit]:
        entries = getattr(truststore, 'entries', [])
        certificates = [entry.certificate for entry in entries]
        expired_count = 0
        revoked_count = 0
        expiring_count = 0
        has_not_yet_valid = False
        for certificate in certificates:
            if getattr(certificate, 'revoked_certificate', None) is not None:
                revoked_count += 1
            elif certificate.not_valid_after <= now:
                expired_count += 1
            elif certificate.not_valid_before > now:
                has_not_yet_valid = True
            elif now < certificate.not_valid_after <= window_end:
                expiring_count += 1
        selected = certificates[:MAX_TRUSTSTORE_CERTIFICATES]
        selected_all.extend(selected)
        pending.append(
            (truststore, len(certificates), selected, expired_count, revoked_count, expiring_count, has_not_yet_valid)
        )
    prefetch_related_objects(selected_all, 'issuer')
    items = []
    for (
        truststore,
        certificate_count,
        selected,
        expired_count,
        revoked_count,
        expiring_count,
        has_not_yet_valid,
    ) in pending:
        summaries = [certificate_summary(certificate, include_owner=False) for certificate in selected]
        items.append(
            {
                'unique_name': truststore.unique_name,
                'intended_usage': truststore.get_intended_usage_display(),
                'certificate_count': certificate_count,
                'status': (
                    'attention' if expired_count or revoked_count or expiring_count or has_not_yet_valid else 'ok'
                ),
                'expired_certificate_count': expired_count,
                'revoked_certificate_count': revoked_count,
                'expiring_within_30_days_count': expiring_count,
                'created_at': iso(truststore.created_at),
                'certificates': summaries,
                'certificates_truncated': certificate_count > MAX_TRUSTSTORE_CERTIFICATES,
            }
        )
    return page_result(items, total, limit, offset)


register_tool(
    Tool(
        name='list_cas',
        description=(
            'List certificate authorities with role, type, active state, parent, domain count, '
            'and allowlisted CA certificate metadata. Remote hosts and credentials are never returned. Read-only.'
        ),
        category='pki',
        permission=AppPermissions.MANAGE_CAS,
        input_schema={
            'type': 'object',
            'properties': {
                **PAGING_PROPERTIES,
                'is_active': {'type': 'boolean'},
                'search': {'type': 'string', 'maxLength': 100},
                'sort': {'type': 'string', 'enum': ['unique_name', '-unique_name', 'created_at', '-created_at']},
            },
            'additionalProperties': False,
        },
        handler=list_cas,
    )
)
register_tool(
    Tool(
        name='get_ca',
        description=(
            'Return one certificate authority by its unique name, including parent/child relationships '
            'and the stored certificate chain. Read-only.'
        ),
        category='pki',
        permission=AppPermissions.MANAGE_CAS,
        input_schema={
            'type': 'object',
            'properties': {'unique_name': {'type': 'string', 'minLength': 1, 'maxLength': 100}},
            'required': ['unique_name'],
            'additionalProperties': False,
        },
        handler=get_ca,
    )
)
register_tool(
    Tool(
        name='get_crl_status',
        description=(
            'List certificate authorities with active CRL freshness: status '
            '(ok/expired/missing/not_applicable), number, this_update, next_update, and days left. '
            'Optionally filter by CA unique_name. Read-only.'
        ),
        category='pki',
        permission=AppPermissions.MANAGE_CAS,
        input_schema={
            'type': 'object',
            'properties': {
                **PAGING_PROPERTIES,
                'unique_name': {'type': 'string', 'minLength': 1, 'maxLength': 100},
            },
            'additionalProperties': False,
        },
        handler=get_crl_status,
    )
)
register_tool(
    Tool(
        name='get_truststore_status',
        description=(
            'List truststores with intended usage, certificate count, expired/revoked/expiring counts, '
            'and allowlisted certificate metadata. Optionally filter by unique_name. Read-only.'
        ),
        category='pki',
        permission=AppPermissions.MANAGE_TRUSTSTORES,
        input_schema={
            'type': 'object',
            'properties': {
                **PAGING_PROPERTIES,
                'unique_name': {'type': 'string', 'minLength': 1, 'maxLength': 100},
            },
            'additionalProperties': False,
        },
        handler=get_truststore_status,
    )
)
