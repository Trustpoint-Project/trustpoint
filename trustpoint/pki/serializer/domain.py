# Copyright (c) 2025 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Serializers for Domain-related API endpoints.

Defines classes that handle validation and transformation
of Domain model instances to and from JSON.
"""

from copy import copy
from typing import Any, ClassVar

from django.core.exceptions import ValidationError
from rest_framework import serializers

from pki.models.domain import DomainModel


class DomainSerializer(serializers.ModelSerializer[DomainModel]):
    """Serializer for Domain instances.

    Handles conversion between Domain model objects and JSON representations.
    """

    def validate(self, attrs: dict[str, Any]) -> dict[str, Any]:
        """Validate the resulting domain, including fields omitted from a partial update."""
        candidate = copy(self.instance) if self.instance is not None else DomainModel()
        for field, value in attrs.items():
            setattr(candidate, field, value)
        try:
            candidate.clean()
        except ValidationError as exc:
            raise serializers.ValidationError(exc.messages) from exc
        return attrs

    class Meta:
        """Metadata for DomainSerializer, defining model and serialized fields."""

        model = DomainModel
        fields: ClassVar[list[str]] = [
            'id',
            'unique_name',
            'organization',
            'issuing_ca',
            'is_active',
            'spiffe_enabled',
            'spiffe_bundle_enabled',
            'domain_credential_profile',
        ]
        read_only_fields: ClassVar[list[str]] = ['id']


class DomainDetailSerializer(serializers.ModelSerializer[DomainModel]):
    """Detailed serializer for a single Domain instance."""

    class Meta:
        """Metadata for DomainDetailSerializer, defining model and serialized fields."""

        model = DomainModel
        fields: ClassVar[list[str]] = [
            'id',
            'unique_name',
            'organization',
            'issuing_ca',
            'is_active',
            'spiffe_enabled',
            'spiffe_bundle_enabled',
            'domain_credential_profile',
            'created_at',
            'updated_at',
        ]
        read_only_fields: ClassVar[list[str]] = ['id', 'created_at', 'updated_at']
