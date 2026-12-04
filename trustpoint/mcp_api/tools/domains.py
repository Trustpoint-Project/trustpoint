# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Read-only domain tools."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from django.db.models import Count
from django.utils.translation import gettext as _

from mcp_api.registry import Tool, ToolError, register_tool
from mcp_api.tools.common import apply_ordering, iso, page_args, page_result
from pki.models import DomainModel
from users.permissions import AppPermissions

if TYPE_CHECKING:
    from users.models import TrustpointUser


def _domain_summary(domain: DomainModel) -> dict[str, Any]:
    profiles = [
        {
            'unique_name': relation.certificate_profile.unique_name,
            'display_name': relation.certificate_profile.display_name,
            'credential_type': str(relation.certificate_profile.get_credential_type_display()),
            'alias': relation.alias or None,
        }
        for relation in domain.certificate_profiles.all()
    ]
    return {
        'unique_name': domain.unique_name,
        'is_active': domain.is_active,
        'issuing_ca': domain.issuing_ca.unique_name if domain.issuing_ca is not None else None,
        'organization': domain.organization.name if domain.organization is not None else None,
        'domain_credential_profile': domain.domain_credential_profile.unique_name
        if domain.domain_credential_profile is not None
        else None,
        'device_count': int(getattr(domain, 'device_count', 0)),
        'allowed_certificate_profiles': profiles,
        'created_at': iso(domain.created_at),
        'updated_at': iso(domain.updated_at),
    }


def _domain_queryset() -> Any:
    return (
        DomainModel.objects.select_related('issuing_ca', 'organization', 'domain_credential_profile')
        .prefetch_related('certificate_profiles__certificate_profile')
        .annotate(device_count=Count('devices', distinct=True))
    )


def list_domains(_user: TrustpointUser, arguments: dict[str, Any]) -> dict[str, Any]:
    """List configured domains with bounded pagination."""
    limit, offset = page_args(arguments)
    queryset = _domain_queryset()
    if 'is_active' in arguments:
        queryset = queryset.filter(is_active=bool(arguments['is_active']))
    search = arguments.get('search')
    if isinstance(search, str) and search:
        queryset = queryset.filter(unique_name__icontains=search)
    queryset = apply_ordering(queryset, arguments, 'unique_name')
    total = queryset.count()
    items = [_domain_summary(domain) for domain in queryset[offset : offset + limit]]
    return page_result(items, total, limit, offset)


def get_domain(_user: TrustpointUser, arguments: dict[str, Any]) -> dict[str, Any]:
    """Return one domain by its unique name."""
    domain = _domain_queryset().filter(unique_name=str(arguments['unique_name'])).first()
    if domain is None:
        raise ToolError(_('No domain exists with this name.'))
    return _domain_summary(domain)


register_tool(
    Tool(
        name='list_domains',
        description=(
            'List PKI domains with active state, issuing CA, organization, credential profile, '
            'device count, and allowed certificate profiles. Read-only.'
        ),
        category='pki',
        permission=AppPermissions.MANAGE_DOMAINS,
        input_schema={
            'type': 'object',
            'properties': {
                'limit': {'type': 'integer', 'minimum': 1, 'maximum': 100},
                'offset': {'type': 'integer', 'minimum': 0},
                'is_active': {'type': 'boolean'},
                'search': {'type': 'string', 'maxLength': 100},
                'sort': {'type': 'string', 'enum': ['unique_name', '-unique_name', 'created_at', '-created_at']},
            },
            'additionalProperties': False,
        },
        handler=list_domains,
    )
)
register_tool(
    Tool(
        name='get_domain',
        description='Return one PKI domain by its unique name. Read-only.',
        category='pki',
        permission=AppPermissions.MANAGE_DOMAINS,
        input_schema={
            'type': 'object',
            'properties': {'unique_name': {'type': 'string', 'minLength': 1, 'maxLength': 100}},
            'required': ['unique_name'],
            'additionalProperties': False,
        },
        handler=get_domain,
    )
)
