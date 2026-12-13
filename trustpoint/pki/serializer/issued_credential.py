# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Serializer for the issued-credential REST API."""

from __future__ import annotations

from typing import Any, ClassVar

from rest_framework import serializers

from pki.models import IssuedCredentialModel
from pki.serializer.certificate import CertificateRevocationSerializer, CertificateSummarySerializer


class IssuedCredentialApiSerializer(serializers.ModelSerializer[IssuedCredentialModel]):
    """Read-only view of one credential a device holds, including its certificate state."""

    device_name = serializers.CharField(source='device.common_name', read_only=True)
    credential_type_display = serializers.CharField(source='get_issued_credential_type_display', read_only=True)
    certificate_profile = serializers.CharField(source='certificate_profile.unique_name', read_only=True)
    certificate = serializers.SerializerMethodField()

    class Meta:
        """Expose issuance metadata, never credential contents or key material."""

        model = IssuedCredentialModel
        fields: ClassVar[list[str]] = [
            'id',
            'common_name',
            'device',
            'device_name',
            'domain',
            'issued_credential_type',
            'credential_type_display',
            'certificate_profile',
            'created_at',
            'certificate',
        ]
        read_only_fields = fields

    def get_certificate(self, credential: IssuedCredentialModel) -> dict[str, Any] | None:
        """Return the stored certificate summary plus its revocation, or None when there is no certificate."""
        certificate = credential.credential.certificate
        if certificate is None:
            return None
        data = dict(CertificateSummarySerializer(certificate).data)
        revocation = getattr(certificate, 'revoked_certificate', None)
        data['revocation'] = CertificateRevocationSerializer(revocation).data if revocation is not None else None
        return data
