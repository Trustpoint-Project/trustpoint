# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""REST API for OPC UA GDS Push certificate slot mappings."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, ClassVar

from django.core.exceptions import ValidationError as DjangoValidationError
from django.db import IntegrityError
from django_filters.rest_framework import DjangoFilterBackend
from drf_spectacular.utils import extend_schema
from rest_framework import filters, serializers, viewsets
from rest_framework.pagination import PageNumberPagination

from devices.models import GdsPushCertificateMapping
from devices.views.device_api import CanManageDevices
from users.permissions import AppPermissions

if TYPE_CHECKING:
    from rest_framework.serializers import BaseSerializer


class GdsPushCertificateMappingSerializer(serializers.ModelSerializer[GdsPushCertificateMapping]):
    """Read and write one Application Credential to certificate slot mapping."""

    class Meta:
        """Expose the slot, the credential and the deployment state."""

        model = GdsPushCertificateMapping
        fields: ClassVar[list[str]] = [
            'id',
            'device',
            'issued_credential',
            'certificate_group_id',
            'certificate_group_name',
            'certificate_type_id',
            'certificate_type_name',
            'profile_override',
            'enabled',
            'deployment_status',
            'last_message',
            'last_certificate_fingerprint',
            'last_deployed_at',
            'last_verified_at',
        ]
        read_only_fields = (
            'id',
            'deployment_status',
            'last_message',
            'last_certificate_fingerprint',
            'last_deployed_at',
            'last_verified_at',
        )

    def validate(self, attrs: dict[str, Any]) -> dict[str, Any]:
        """Apply the model rules: device type, credential ownership, profile scope and one mapping per slot."""
        instance = self.instance if self.instance is not None else GdsPushCertificateMapping()
        for name, value in attrs.items():
            setattr(instance, name, value)
        try:
            instance.full_clean()
        except DjangoValidationError as exc:
            raise serializers.ValidationError(exc.message_dict) from exc
        return attrs


class CanManageGdsPushMappings(CanManageDevices):
    """Require the device and dedicated GDS Push permissions for slot mappings."""

    def has_permission(self, request: Any, view: Any) -> bool:
        """Require both ``manage_devices`` and ``manage_gds_push``."""
        return bool(super().has_permission(request, view) and request.user.has_perm(AppPermissions.MANAGE_GDS_PUSH))


@extend_schema(tags=['Device'])
class GdsPushCertificateMappingViewSet(viewsets.ModelViewSet[GdsPushCertificateMapping]):
    """Manage the certificate slots a GDS Push device's Application Credentials are pushed to.

    The browser mapping page and this endpoint apply the same rules: the device must be an OPC UA GDS Push
    device, the credential must belong to it, a profile override must be enabled for its domain, and each
    device slot holds one mapping.
    """

    queryset = GdsPushCertificateMapping.objects.order_by(
        'device_id', 'certificate_group_name', 'certificate_type_name'
    )
    serializer_class = GdsPushCertificateMappingSerializer
    permission_classes = (CanManageGdsPushMappings,)
    pagination_class = PageNumberPagination
    filter_backends = (DjangoFilterBackend, filters.SearchFilter, filters.OrderingFilter)
    filterset_fields: ClassVar[list[str]] = ['device', 'enabled', 'deployment_status']
    search_fields: ClassVar[list[str]] = [
        'certificate_group_name',
        'certificate_type_name',
        'issued_credential__common_name',
    ]

    def perform_create(self, serializer: BaseSerializer[GdsPushCertificateMapping]) -> None:
        """Store the mapping, turning a lost uniqueness race into the same error as a prior check."""
        try:
            super().perform_create(serializer)
        except IntegrityError as exc:
            raise serializers.ValidationError({'detail': 'This certificate slot already holds a mapping.'}) from exc

    def perform_update(self, serializer: BaseSerializer[GdsPushCertificateMapping]) -> None:
        """Store the change, turning a lost uniqueness race into the same error as a prior check."""
        try:
            super().perform_update(serializer)
        except IntegrityError as exc:
            raise serializers.ValidationError({'detail': 'This certificate slot already holds a mapping.'}) from exc

    ordering_fields: ClassVar[list[str]] = ['device', 'certificate_group_name', 'certificate_type_name']
