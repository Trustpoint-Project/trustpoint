# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""REST API for organizations."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, cast

from django.db import transaction
from drf_spectacular.utils import extend_schema
from rest_framework import filters, viewsets
from rest_framework.permissions import BasePermission

from management.models import AuditLog, OrganizationModel
from management.permissions import IsSuperUser
from management.serializer.organization import OrganizationSerializer
from users.permissions import AppPermissions

if TYPE_CHECKING:
    from rest_framework.serializers import BaseSerializer


class CanManageOrganizations(BasePermission):
    """Allow superusers that also hold the organization permission, matching the browser gate."""

    def has_permission(self, request: Any, view: Any) -> bool:
        """Check superuser status and the organization permission."""
        return IsSuperUser().has_permission(request, view) and bool(
            request.user.has_perm(AppPermissions.MANAGE_ORGANIZATIONS)
        )


@extend_schema(tags=['Organizations'])
class OrganizationViewSet(viewsets.ModelViewSet[OrganizationModel]):
    """Create, inspect and retire organizations, as the management pages do.

    Deleting an organization leaves its users and domains in place with no organization; nothing cascades.
    """

    queryset = OrganizationModel.objects.order_by('name')
    serializer_class = OrganizationSerializer
    permission_classes = (CanManageOrganizations,)
    filter_backends = (filters.SearchFilter, filters.OrderingFilter)
    search_fields = ('name', 'organization', 'organization_unit')
    ordering_fields = ('name', 'organization', 'created_at')
    ordering = ('name',)

    def _audit(self, organization: OrganizationModel, action: str) -> None:
        AuditLog.create_entry(
            operation_type=AuditLog.OperationType.ORGANIZATION_UPDATED,
            target=organization,
            target_display=f'Organization: {organization.name}',
            actor=self.request.user if self.request.user.is_authenticated else None,
            details={'action': action},
        )

    @transaction.atomic
    def perform_create(self, serializer: BaseSerializer[OrganizationModel]) -> None:
        """Store the organization and record the change."""
        super().perform_create(serializer)
        self._audit(cast('OrganizationModel', serializer.instance), 'created')

    @transaction.atomic
    def perform_update(self, serializer: BaseSerializer[OrganizationModel]) -> None:
        """Store the change and record it."""
        super().perform_update(serializer)
        self._audit(cast('OrganizationModel', serializer.instance), 'updated')

    @transaction.atomic
    def perform_destroy(self, instance: OrganizationModel) -> None:
        """Delete the organization and record it; users and domains keep working without one."""
        target_pk = instance.pk
        super().perform_destroy(instance)
        # Deletion clears the instance's pk; the audit row must still point at the organization.
        instance.pk = target_pk
        self._audit(instance, 'deleted')
