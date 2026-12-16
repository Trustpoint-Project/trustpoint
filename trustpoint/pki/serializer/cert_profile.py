# Copyright (c) 2025 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Serializers for Certificate Profile-related API endpoints.

Defines classes that handle validation and transformation
of Certificate profile model instances to and from JSON.
"""

import json
from typing import Any, ClassVar

from django.core.exceptions import ValidationError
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

    class Meta:
        """Metadata for CertProfileSerializer, defining model and serialized fields."""

        model = CertificateProfileModel
        fields: ClassVar[list[str]] = ['id', 'unique_name', 'display_name', 'profile_json', 'is_default']
        read_only_fields: ClassVar[list[str]] = ['id']

    def validate(self, attrs: dict[str, Any]) -> dict[str, Any]:
        """Normalize the profile and synchronize its searchable fields."""
        if 'profile_json' not in attrs and 'display_name' not in attrs:
            return attrs
        raw_profile = attrs.get('profile_json')
        if raw_profile is None and self.instance is not None:
            raw_profile = self.instance.profile
        try:
            profile_json = json.loads(raw_profile) if isinstance(raw_profile, str) else raw_profile
            if isinstance(profile_json, dict):
                profile_json = dict(profile_json)
                if 'display_name' in attrs and ('profile_json' not in attrs or not profile_json.get('display_name')):
                    profile_json['display_name'] = attrs['display_name']
            profile = _validated_profile(profile_json)
            validate_ca_credential_type(profile)
            enforce_profile_validity(profile.validity.model_dump(), profile.credential_type)
        except json.JSONDecodeError:
            raise serializers.ValidationError({'profile_json': 'Invalid JSON format.'}) from None
        except ValueError:
            msg = 'This JSON is not a valid certificate profile.'
            raise serializers.ValidationError({'profile_json': msg}) from None
        if self.instance is not None:
            try:
                self.instance.validate_credential_type_change(profile.credential_type)
            except ValidationError as exc:
                raise serializers.ValidationError({'profile_json': exc.messages}) from exc
        attrs['display_name'] = self.fields['display_name'].run_validation(profile.display_name or '')
        attrs['credential_type'] = profile.credential_type
        attrs['profile_json'] = profile_json
        return attrs

    def to_representation(self, instance: CertificateProfileModel) -> dict[str, Any]:
        """Return the same object shape for legacy strings and JSON objects."""
        data = super().to_representation(instance)
        data['profile_json'] = instance.profile
        return data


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
