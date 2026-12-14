# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Serializer for the organization REST API."""

from __future__ import annotations

from typing import ClassVar

from rest_framework import serializers

from management.models import OrganizationModel


class OrganizationSerializer(serializers.ModelSerializer[OrganizationModel]):
    """Read and write the organization fields used in certificate subject attributes."""

    class Meta:
        """Expose the subject attributes plus the change timestamps."""

        model = OrganizationModel
        fields: ClassVar[list[str]] = [
            'id',
            'name',
            'organization',
            'organization_unit',
            'country',
            'state',
            'locality',
            'created_at',
            'updated_at',
        ]
        read_only_fields = ('id', 'created_at', 'updated_at')
