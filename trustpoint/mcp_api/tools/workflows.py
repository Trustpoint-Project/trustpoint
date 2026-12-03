# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Read-only workflow tools."""

from __future__ import annotations

import uuid
from typing import TYPE_CHECKING, Any

from django.db.models import Count
from django.utils.translation import gettext as _

from mcp_api.registry import Tool, ToolError, register_tool
from mcp_api.tools.common import apply_ordering, iso, page_args, page_result
from users.permissions import AppPermissions
from workflows2.models import Workflow2Definition, Workflow2Instance, Workflow2Run

if TYPE_CHECKING:
    from users.models import TrustpointUser


def list_workflows(_user: TrustpointUser, arguments: dict[str, Any]) -> dict[str, Any]:
    """List workflow definitions without YAML or compiled execution data."""
    limit, offset = page_args(arguments)
    queryset = Workflow2Definition.objects.annotate(instance_count=Count('instances', distinct=True))
    if 'enabled' in arguments:
        queryset = queryset.filter(enabled=bool(arguments['enabled']))
    search = arguments.get('search')
    if isinstance(search, str) and search:
        queryset = queryset.filter(name__icontains=search)
    queryset = apply_ordering(queryset, arguments, 'name')
    total = queryset.count()
    items = [
        {
            'id': str(definition.id),
            'name': definition.name,
            'enabled': definition.enabled,
            'trigger_on': definition.trigger_on,
            'instance_count': int(definition.instance_count),
            'created_at': iso(definition.created_at),
        }
        for definition in queryset[offset : offset + limit]
    ]
    return page_result(items, total, limit, offset)


def _parse_uuid(value: str, label: str) -> uuid.UUID:
    try:
        return uuid.UUID(value)
    except (ValueError, AttributeError) as exception:
        raise ToolError(_('The %(label)s is not a valid UUID.') % {'label': label}) from exception


def get_workflow_status(_user: TrustpointUser, arguments: dict[str, Any]) -> dict[str, Any]:
    """Return status for one run or one instance, never workflow execution payloads."""
    run_id = arguments.get('run_id')
    instance_id = arguments.get('instance_id')
    if bool(run_id) == bool(instance_id):
        raise ToolError(_('Provide exactly one of run_id or instance_id.'))
    if run_id:
        run = Workflow2Run.objects.filter(pk=_parse_uuid(str(run_id), 'run_id')).first()
        if run is None:
            raise ToolError(_('No workflow run exists with this identifier.'))
        counts = run.instances.values('status').annotate(count=Count('id')).order_by('status')
        return {
            'kind': 'run',
            'id': str(run.id),
            'trigger_on': run.trigger_on,
            'status': run.status,
            'finalized': run.finalized,
            'instance_counts': {row['status']: row['count'] for row in counts},
            'created_at': iso(run.created_at),
            'updated_at': iso(run.updated_at),
        }
    instance = (
        Workflow2Instance.objects.select_related('definition')
        .filter(pk=_parse_uuid(str(instance_id), 'instance_id'))
        .first()
    )
    if instance is None:
        raise ToolError(_('No workflow instance exists with this identifier.'))
    return {
        'kind': 'instance',
        'id': str(instance.id),
        'run_id': str(instance.run_id) if instance.run_id is not None else None,
        'definition': {'id': str(instance.definition_id), 'name': instance.definition.name},
        'status': instance.status,
        'status_reason': instance.status_reason or None,
        'current_step': instance.current_step or None,
        'run_count': instance.run_count,
        'created_at': iso(instance.created_at),
        'updated_at': iso(instance.updated_at),
    }


register_tool(
    Tool(
        name='list_workflows',
        description=(
            'List workflow definitions with name, trigger, enabled state, and instance count. '
            'Workflow YAML and compiled execution data are never returned. Read-only.'
        ),
        category='workflows',
        permission=AppPermissions.MANAGE_WORKFLOWS,
        input_schema={
            'type': 'object',
            'properties': {
                'limit': {'type': 'integer', 'minimum': 1, 'maximum': 100},
                'offset': {'type': 'integer', 'minimum': 0},
                'enabled': {'type': 'boolean'},
                'search': {'type': 'string', 'maxLength': 100},
                'sort': {'type': 'string', 'enum': ['name', '-name', 'created_at', '-created_at']},
            },
            'additionalProperties': False,
        },
        handler=list_workflows,
    )
)
register_tool(
    Tool(
        name='get_workflow_status',
        description=(
            'Return read-only status and non-sensitive diagnostics for one workflow run or instance. '
            'Provide exactly one of run_id or instance_id. Execution payloads are never returned.'
        ),
        category='workflows',
        permission=AppPermissions.MANAGE_WORKFLOWS,
        input_schema={
            'type': 'object',
            'properties': {
                'run_id': {'type': 'string', 'format': 'uuid'},
                'instance_id': {'type': 'string', 'format': 'uuid'},
            },
            'oneOf': [{'required': ['run_id']}, {'required': ['instance_id']}],
            'additionalProperties': False,
        },
        handler=get_workflow_status,
    )
)
