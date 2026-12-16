# Copyright (c) 2025 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Serializers for Backup-related API endpoints.

Defines classes that handle validation and transformation
of Backup model instances to and from JSON.
"""

from typing import Any, ClassVar

from rest_framework import serializers

from management.models import BackupOptions


class BackupSerializer(serializers.ModelSerializer[BackupOptions]):
    """Serializer for Backup instances.

    Handles conversion between Backup model objects and JSON representations.
    """

    class Meta:
        """Metadata for BackupSerializer, defining model and serialized fields."""

        model = BackupOptions
        fields: ClassVar[list[str]] = ['id', 'remote_directory', 'host_key']
        read_only_fields: ClassVar[list[str]] = ['id']


class BackupFileSerializer(serializers.Serializer[Any]):
    """One backup artifact on disk, as listed by the backup management page."""

    filename = serializers.CharField()
    size_bytes = serializers.IntegerField()
    size_kb = serializers.CharField()
    created_at = serializers.CharField(help_text='File creation time in UTC, formatted YYYY-MM-DD HH:MM:SS.')
    modified_at = serializers.CharField(help_text='Last write time in UTC, formatted YYYY-MM-DD HH:MM:SS.')


class BackupJobSerializer(serializers.Serializer[Any]):
    """Status of a background backup request."""

    job_id = serializers.CharField()
    status = serializers.ChoiceField(choices=('pending', 'complete', 'failed'))
    filename = serializers.CharField(required=False)
