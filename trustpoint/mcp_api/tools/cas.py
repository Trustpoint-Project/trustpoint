# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Read-only certificate authority tools."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from django.db.models import Count
from django.utils.translation import gettext as _

from mcp_api.registry import Tool, ToolError, register_tool
from mcp_api.tools.common import apply_ordering, ca_summary, page_args, page_result
from pki.models import CaModel
from users.permissions import AppPermissions

if TYPE_CHECKING:
    from users.models import TrustpointUser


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
    """Return one CA by its unique name."""
    ca = _ca_queryset().filter(unique_name=str(arguments['unique_name'])).first()
    if ca is None:
        raise ToolError(_('No certificate authority exists with this name.'))
    return _summary(ca)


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
                'limit': {'type': 'integer', 'minimum': 1, 'maximum': 100},
                'offset': {'type': 'integer', 'minimum': 0},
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
        description='Return one certificate authority by its unique name. Read-only.',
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
