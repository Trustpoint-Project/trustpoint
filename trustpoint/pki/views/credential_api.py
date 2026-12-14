# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Credential REST API: list and inspect the credentials devices hold."""

from __future__ import annotations

from typing import ClassVar

from django_filters.rest_framework import DjangoFilterBackend
from drf_spectacular.utils import extend_schema
from rest_framework import filters, mixins, viewsets
from rest_framework.pagination import PageNumberPagination

from devices.views.device_api import CanManageDevices
from pki.models import IssuedCredentialModel
from pki.serializer.issued_credential import IssuedCredentialApiSerializer


@extend_schema(tags=['Credentials'])
class IssuedCredentialViewSet(
    mixins.ListModelMixin,
    mixins.RetrieveModelMixin,
    viewsets.GenericViewSet[IssuedCredentialModel],
):
    """Read the credentials a device holds, with the state of their certificates.

    Revocation stays on ``POST /api/rest-pki/revoke/``, which owns the revocation guards and audit entry;
    this endpoint supplies the credential ids that call needs.
    """

    queryset = (
        IssuedCredentialModel.objects.select_related(
            'device',
            'domain',
            'certificate_profile',
            'credential__certificate',
            'credential__certificate__revoked_certificate',
            'credential__certificate__basic_constraints_extension',
        )
        .defer('credential__private_key')
        .order_by('-created_at')
    )
    serializer_class = IssuedCredentialApiSerializer
    permission_classes = (CanManageDevices,)
    pagination_class = PageNumberPagination
    filter_backends = (DjangoFilterBackend, filters.SearchFilter, filters.OrderingFilter)
    filterset_fields: ClassVar[list[str]] = ['device', 'domain', 'issued_credential_type']
    search_fields: ClassVar[list[str]] = ['common_name', 'device__common_name']
    ordering_fields: ClassVar[list[str]] = ['created_at', 'common_name']
    ordering: ClassVar[list[str]] = ['-created_at']
