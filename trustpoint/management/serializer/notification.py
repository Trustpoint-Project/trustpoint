# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Serializers for the notification REST API."""

from __future__ import annotations

from typing import ClassVar

from rest_framework import serializers

from management.models import NotificationModel, NotificationStatus


class NotificationSerializer(serializers.ModelSerializer[NotificationModel]):
    """Read-only view of one notification with its rendered message and per-user statuses."""

    title = serializers.CharField(read_only=True, source='short_translated')
    detail = serializers.CharField(read_only=True, source='long_translated')
    type_display = serializers.CharField(read_only=True, source='get_notification_type_display')
    source_display = serializers.CharField(read_only=True, source='get_notification_source_display')
    statuses = serializers.SerializerMethodField()
    is_read = serializers.SerializerMethodField()
    is_solved = serializers.SerializerMethodField()
    domain_name = serializers.CharField(read_only=True, source='domain.unique_name', default=None)
    device_name = serializers.CharField(read_only=True, source='device.common_name', default=None)
    issuing_ca_name = serializers.CharField(read_only=True, source='issuing_ca.unique_name', default=None)
    certificate_fingerprint = serializers.CharField(
        read_only=True, source='certificate.sha256_fingerprint', default=None
    )

    class Meta:
        """Expose identity, severity, linked object and resolution state."""

        model = NotificationModel
        fields: ClassVar[list[str]] = [
            'id',
            'type_display',
            'source_display',
            'event',
            'title',
            'detail',
            'statuses',
            'is_read',
            'is_solved',
            'domain_name',
            'device_name',
            'issuing_ca_name',
            'certificate_fingerprint',
            'created_at',
        ]
        read_only_fields = fields

    @staticmethod
    def _statuses(notification: NotificationModel) -> set[str]:
        return {status.status for status in notification.statuses.all()}

    def get_statuses(self, notification: NotificationModel) -> list[str]:
        """Return the status codes as a sorted list."""
        return sorted(self._statuses(notification))

    def get_is_read(self, notification: NotificationModel) -> bool:
        """Return whether the notification is no longer NEW, matching the browser view."""
        return NotificationStatus.StatusChoices.NEW not in self._statuses(notification)

    def get_is_solved(self, notification: NotificationModel) -> bool:
        """Return whether an operator marked the notification solved."""
        return NotificationStatus.StatusChoices.SOLVED in self._statuses(notification)
