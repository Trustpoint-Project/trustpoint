# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""REST API for reading and acknowledging notifications."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, ClassVar

from django_filters.rest_framework import DjangoFilterBackend
from drf_spectacular.utils import extend_schema
from rest_framework import filters, mixins, status, viewsets
from rest_framework.decorators import action
from rest_framework.pagination import PageNumberPagination
from rest_framework.permissions import BasePermission
from rest_framework.response import Response

from home.filters import NotificationFilter
from management.context_processors import reset_notification_badge_cache
from management.models import NotificationModel, NotificationStatus
from management.notifications import resolve_notification
from management.serializer.notification import NotificationSerializer
from users.permissions import AppPermissions

if TYPE_CHECKING:
    from rest_framework.request import Request


class CanManageNotifications(BasePermission):
    """Allow only users permitted to manage notifications."""

    def has_permission(self, request: Request, _view: Any) -> bool:
        """Check the caller's notification permission."""
        return bool(
            request.user
            and request.user.is_authenticated
            and request.user.has_perm(AppPermissions.MANAGE_NOTIFICATIONS)
        )


@extend_schema(tags=['Notifications'])
class NotificationViewSet(
    mixins.ListModelMixin,
    mixins.RetrieveModelMixin,
    viewsets.GenericViewSet[NotificationModel],
):
    """Read notifications and acknowledge them, mirroring the browser notification pages."""

    queryset = (
        NotificationModel.objects.select_related('domain', 'device', 'issuing_ca', 'certificate')
        .prefetch_related('statuses')
        .order_by('-created_at')
    )
    serializer_class = NotificationSerializer
    permission_classes = (CanManageNotifications,)
    pagination_class = PageNumberPagination
    filter_backends = (DjangoFilterBackend, filters.OrderingFilter)
    filterset_class = NotificationFilter
    ordering_fields: ClassVar[list[str]] = ['created_at']
    ordering: ClassVar[list[str]] = ['-created_at']

    def _set_status(self, notification: NotificationModel, status_choice: str, *, present: bool) -> None:
        notification_status, _created = NotificationStatus.objects.get_or_create(status=status_choice)
        if present:
            notification.statuses.add(notification_status)
        else:
            notification.statuses.remove(notification_status)
        reset_notification_badge_cache()

    @extend_schema(
        request=None,
        responses={200: NotificationSerializer, 404: None},
        description='Clear the NEW status of one notification. Repeating the call is harmless.',
    )
    @action(detail=True, methods=['post'], url_path='read')
    def mark_read(self, _request: Request, pk: str | None = None) -> Response:
        """Mark one notification as read and return its new state."""
        del pk
        notification: NotificationModel = self.get_object()
        self._set_status(notification, NotificationStatus.StatusChoices.NEW, present=False)
        return Response(self.get_serializer(notification).data, status=status.HTTP_200_OK)

    @extend_schema(
        request=None,
        responses={200: NotificationSerializer, 404: None},
        description='Mark one notification solved, as an operator would from the notification details page.',
    )
    @action(detail=True, methods=['post'], url_path='solve')
    def mark_solved(self, _request: Request, pk: str | None = None) -> Response:
        """Mark one notification solved and return its new state."""
        del pk
        notification: NotificationModel = self.get_object()
        resolve_notification(notification)
        return Response(self.get_serializer(notification).data, status=status.HTTP_200_OK)
