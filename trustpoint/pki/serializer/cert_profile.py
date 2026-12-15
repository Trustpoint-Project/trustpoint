# Copyright (c) 2025 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Serializers for Certificate Profile-related API endpoints.

Defines classes that handle validation and transformation
of Certificate profile model instances to and from JSON.
"""

import json
from typing import Any, ClassVar

from drf_spectacular.types import OpenApiTypes
from drf_spectacular.utils import extend_schema_field
from rest_framework import serializers

from pki.models.cert_profile import CertificateProfileModel
from pki.util.cert_profile import CertProfileModel as CertProfilePydanticModel
from pki.util.cert_profile import enforce_profile_validity, validate_ca_credential_type


def _validated_profile(value: Any) -> CertProfilePydanticModel:
    """Return the validated profile from a JSON object or JSON string."""
    if isinstance(value, str):
        value = json.loads(value)
    return CertProfilePydanticModel.model_validate(value)


class CertProfileSerializer(serializers.ModelSerializer[CertificateProfileModel]):
    """Serializer for Certificate profile instances.

    Handles conversion between Certificate Profile model objects and JSON representations.
    Used for list, create, update, and partial_update actions.
    """

    _validated_credential_type: str | None = None

    class Meta:
        """Metadata for CertProfileSerializer, defining model and serialized fields."""

        model = CertificateProfileModel
        fields: ClassVar[list[str]] = ['id', 'unique_name', 'display_name', 'profile_json', 'is_default']
        read_only_fields: ClassVar[list[str]] = ['id']

    def validate_profile_json(self, value: Any) -> Any:
        """Validate the profile and remember its normalized credential type."""
        try:
            profile = _validated_profile(value)
            validate_ca_credential_type(profile)
            enforce_profile_validity(profile.validity.model_dump(), profile.credential_type)
        except json.JSONDecodeError:
            msg = 'Invalid JSON format.'
            raise serializers.ValidationError(msg) from None
        except ValueError:
            msg = 'This JSON is not a valid certificate profile.'
            raise serializers.ValidationError(msg) from None
        self._validated_credential_type = profile.credential_type
        return value

    def create(self, validated_data: dict[str, Any]) -> CertificateProfileModel:
        """Create the profile with its credential type kept in sync."""
        if self._validated_credential_type is not None:
            validated_data['credential_type'] = self._validated_credential_type
        return super().create(validated_data)

    def update(self, instance: CertificateProfileModel, validated_data: dict[str, Any]) -> CertificateProfileModel:
        """Update the profile and keep its credential type in sync."""
        if 'profile_json' in validated_data and self._validated_credential_type is not None:
            validated_data['credential_type'] = self._validated_credential_type
        return super().update(instance, validated_data)


class CertProfileDetailSerializer(serializers.ModelSerializer[CertificateProfileModel]):
    """Detailed serializer for a single Certificate Profile instance."""

    profile_json = serializers.SerializerMethodField()

    @extend_schema_field(OpenApiTypes.OBJECT)
    def get_profile_json(self, obj: CertificateProfileModel) -> object:
        """Return profile_json as a parsed JSON object."""
        return obj.profile

    class Meta:
        """Metadata for CertProfileDetailSerializer, defining model and serialized fields."""

        model = CertificateProfileModel
        fields: ClassVar[list[str]] = [
            'id',
            'unique_name',
            'display_name',
            'profile_json',
            'is_default',
            'created_at',
            'updated_at',
        ]
        read_only_fields: ClassVar[list[str]] = ['id', 'created_at', 'updated_at']
