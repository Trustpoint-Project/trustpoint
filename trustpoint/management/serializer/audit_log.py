# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Serializer for external audit log ingestion."""

from __future__ import annotations

import json
from typing import Any, ClassVar

from rest_framework import serializers

from management.models.audit_log import AuditLog

# Every external entry is hashed under the global chain lock, so one client must
# not be able to stall auditing (and therefore issuance) with a huge payload.
MAX_DETAILS_BYTES = 16 * 1024
MAX_DETAILS_DEPTH = 5


def _max_depth(value: Any) -> int:
    """Return the nesting depth of a JSON-like value."""
    if isinstance(value, dict):
        return 1 + max((_max_depth(item) for item in value.values()), default=0)
    if isinstance(value, (list, tuple)):
        return 1 + max((_max_depth(item) for item in value), default=0)
    return 0


class AuditLogIngestSerializer(serializers.ModelSerializer[AuditLog]):
    """Accept an external event and append it to the audit chain."""

    details = serializers.DictField(required=False, default=dict)

    class Meta:
        """Expose the input fields plus the immutable chain metadata in responses."""

        model = AuditLog
        fields = ('sequence', 'timestamp', 'operation_type', 'target_display', 'details', 'entry_hash')
        read_only_fields = ('sequence', 'timestamp', 'operation_type', 'entry_hash')
        extra_kwargs: ClassVar[dict[str, dict[str, Any]]] = {
            'target_display': {'required': False, 'allow_blank': True},
        }

    def validate_details(self, value: dict[str, Any]) -> dict[str, Any]:
        """Reject an oversized or deeply nested payload before it reaches the chain lock."""
        encoded = json.dumps(value, default=str).encode('utf-8')
        if len(encoded) > MAX_DETAILS_BYTES:
            msg = f'details must not exceed {MAX_DETAILS_BYTES} bytes when serialized.'
            raise serializers.ValidationError(msg)
        if _max_depth(value) > MAX_DETAILS_DEPTH:
            msg = f'details must not be nested deeper than {MAX_DETAILS_DEPTH} levels.'
            raise serializers.ValidationError(msg)
        return value

    def create(self, validated_data: dict[str, Any]) -> AuditLog:
        """Store the event as an external entry attributed to the authenticated caller."""
        request = self.context['request']
        return AuditLog.objects.create(
            operation_type=AuditLog.OperationType.EXTERNAL_EVENT,
            target_display=validated_data.get('target_display') or f'External: {request.user}',
            actor=request.user,
            details=validated_data.get('details', {}),
        )
