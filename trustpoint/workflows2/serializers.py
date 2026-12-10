# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Serializers for Workflow 2 API endpoints."""

from __future__ import annotations

from rest_framework import serializers

from workflows2.models import Workflow2Approval, Workflow2Definition, Workflow2Instance, Workflow2Run


class Workflow2DefinitionSerializer(serializers.ModelSerializer[Workflow2Definition]):
    """Serialize persisted Workflow 2 definitions."""

    class Meta:
        """Serializer metadata."""

        model = Workflow2Definition
        fields = (
            'id',
            'name',
            'enabled',
            'trigger_on',
            'yaml_text',
            'ir_json',
            'ir_hash',
            'created_at',
        )
        read_only_fields = ('id', 'trigger_on', 'ir_json', 'ir_hash', 'created_at')


class Workflow2RunSerializer(serializers.ModelSerializer[Workflow2Run]):
    """Serialize a workflow run for monitoring integrations."""

    instance_count = serializers.IntegerField(read_only=True)

    class Meta:
        """Expose the run's trigger, status and timing without the full event payload."""

        model = Workflow2Run
        fields = (
            'id',
            'trigger_on',
            'status',
            'finalized',
            'source_json',
            'instance_count',
            'created_at',
            'updated_at',
        )
        read_only_fields = fields


class Workflow2ApprovalSerializer(serializers.ModelSerializer[Workflow2Approval]):
    """Serialize one approval step, including what it belongs to."""

    workflow = serializers.CharField(source='instance.definition.name', read_only=True)
    workflow_id = serializers.UUIDField(source='instance.definition_id', read_only=True)
    instance_status = serializers.CharField(source='instance.status', read_only=True)
    run = serializers.UUIDField(source='instance.run_id', read_only=True, allow_null=True)

    class Meta:
        """Expose the decision state an approver needs."""

        model = Workflow2Approval
        fields = (
            'id',
            'workflow',
            'workflow_id',
            'run',
            'instance',
            'instance_status',
            'step_id',
            'status',
            'expires_at',
            'created_at',
            'decided_at',
            'decided_by',
            'comment',
        )
        read_only_fields = fields


class Workflow2ApprovalDecisionSerializer(serializers.Serializer[dict[str, str]]):
    """Request body for resolving one approval."""

    decision = serializers.ChoiceField(choices=('approved', 'rejected'))
    comment = serializers.CharField(required=False, allow_blank=True, default='')


class Workflow2InstanceSerializer(serializers.ModelSerializer[Workflow2Instance]):
    """Serialize one workflow instance for monitoring and control."""

    workflow = serializers.CharField(source='definition.name', read_only=True)
    run = serializers.UUIDField(source='run_id', read_only=True, allow_null=True)

    class Meta:
        """Expose the lifecycle state an operator needs to decide what to do next."""

        model = Workflow2Instance
        fields = (
            'id',
            'workflow',
            'definition',
            'run',
            'status',
            'status_reason',
            'status_message',
            'current_step',
            'run_count',
            'created_at',
            'updated_at',
        )
        read_only_fields = fields
