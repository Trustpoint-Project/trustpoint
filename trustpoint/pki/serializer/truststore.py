# Copyright (c) 2025 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Serializers for Truststore-related API endpoints.

Defines classes that handle validation and transformation
of Truststore model instances to and from JSON.
"""

from typing import Any, ClassVar

from django.core.exceptions import ValidationError
from django.core.files.uploadedfile import UploadedFile
from rest_framework import serializers

from pki.models.truststore import TruststoreModel
from pki.services.credential_upload import (
    CredentialFileKind,
    CredentialUploadError,
    CredentialUploadErrorCode,
    read_credential_upload,
)
from util.field import UniqueNameValidator


class TruststoreSerializer(serializers.ModelSerializer[TruststoreModel]):
    """Serializer for Certificate instances.

    Handles conversion between Certificate model objects and JSON representations.
    """

    unique_name = serializers.CharField(
        max_length=256,
        required=False,
        allow_blank=True,
        help_text='Optional unique name',
        validators=[UniqueNameValidator()],
    )

    intended_usage = serializers.ChoiceField(
        choices=TruststoreModel.IntendedUsage.choices, required=True, help_text='Intended usage for this truststore'
    )

    trust_store_file = serializers.FileField(write_only=True, required=True)

    class Meta:
        """Metadata for TruststoreSerializer, defining model and serialized fields."""

        model = TruststoreModel
        fields: ClassVar[list[str]] = ['id', 'unique_name', 'intended_usage', 'created_at', 'trust_store_file']
        read_only_fields: ClassVar[list[str]] = ['id']

    def validate_intended_usage(self, value: int) -> int:
        """Keep an existing truststore's validated usage immutable."""
        if self.instance is not None and value != self.instance.intended_usage:
            msg = 'The intended usage of an existing truststore cannot be changed.'
            raise serializers.ValidationError(msg)
        return value

    def validate_trust_store_file(self, file: UploadedFile[Any]) -> bytes:
        """Validate uploaded truststore file."""
        if not file or not file.name:
            msg = 'Truststore file is required.'
            raise ValidationError(msg)
        if not file.name.lower().endswith(('.pem', '.p7b', '.p7c')):
            msg = 'File must be PEM or PKCS#7 format.'
            raise ValidationError(msg)
        try:
            return read_credential_upload(file, kind=CredentialFileKind.TRUSTSTORE)
        except CredentialUploadError as exc:
            if exc.code == CredentialUploadErrorCode.TOO_LARGE:
                msg = 'Truststore file is too large.'
            else:
                msg = (
                    'Unexpected error occurred while trying to get file contents. Please see logs for further details.'
                )
            raise ValidationError(msg) from exc
