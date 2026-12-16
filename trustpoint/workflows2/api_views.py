# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""DRF API views for Workflow 2 definitions."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, ClassVar

from django.db.models import Count
from django.db.models.deletion import ProtectedError
from django_filters.rest_framework import DjangoFilterBackend
from drf_spectacular.types import OpenApiTypes
from drf_spectacular.utils import OpenApiExample, extend_schema
from rest_framework import filters, mixins, status, viewsets
from rest_framework.decorators import action
from rest_framework.exceptions import ValidationError
from rest_framework.pagination import PageNumberPagination
from rest_framework.permissions import BasePermission
from rest_framework.response import Response

from management.security_change_audit import security_change
from users.permissions import AppPermissions
from workflows2.limits import MAX_WORKFLOW_YAML_BYTES
from workflows2.models import Workflow2Approval, Workflow2Definition, Workflow2Instance, Workflow2Run
from workflows2.serializers import (
    Workflow2ApprovalDecisionSerializer,
    Workflow2ApprovalSerializer,
    Workflow2DefinitionSerializer,
    Workflow2InstanceSerializer,
    Workflow2RunSerializer,
)
from workflows2.services.approvals import resolve_approval
from workflows2.services.definitions import WorkflowDefinitionService
from workflows2.services.instances import (
    NOT_CANCELLABLE,
    NOT_RESUMABLE,
    NOT_STOPPABLE,
    cancel_instance,
    resume_instance,
    stop_instance,
)

if TYPE_CHECKING:
    from rest_framework.request import Request


MINIMAL_WORKFLOW_YAML_EXAMPLE = """\
schema: trustpoint.workflow.v2
name: Minimal workflow
enabled: true

trigger:
    on: certificate.issued
    sources:
        trustpoint: true

apply: []

workflow:
    start: done
    steps:
        done:
            type: set
            vars: {}
    flow: []
"""

YAML_REQUEST_EXAMPLE = OpenApiExample(
    name='Example workflow v2 YAML',
    value=MINIMAL_WORKFLOW_YAML_EXAMPLE,
    request_only=True,
    media_type='application/yaml',
)


class CanManageWorkflows(BasePermission):
    """Allow only users permitted to manage workflows."""

    def has_permission(self, request: Request, _view: Any) -> bool:
        """Check if the user has permission to manage workflows."""
        return bool(
            request.user and request.user.is_authenticated and request.user.has_perm(AppPermissions.MANAGE_WORKFLOWS)
        )


@extend_schema(tags=['Workflows2'])
class Workflow2DefinitionViewSet(viewsets.ModelViewSet[Workflow2Definition]):
    """CRUD API for Workflow 2 definitions.

    Create and update operations accept the entire request body as YAML text.
    """

    queryset = Workflow2Definition.objects.order_by('-created_at')
    serializer_class = Workflow2DefinitionSerializer
    permission_classes = (CanManageWorkflows,)

    @staticmethod
    def _request_yaml_text(request: Request) -> str:
        """Return UTF-8 YAML text from the raw request body."""
        if len(request.body) > MAX_WORKFLOW_YAML_BYTES:
            msg = f'Request body must not exceed {MAX_WORKFLOW_YAML_BYTES} bytes.'
            raise ValueError(msg)
        try:
            yaml_text = request.body.decode('utf-8')
        except UnicodeDecodeError as exc:
            msg = f'Request body must be UTF-8 encoded YAML: {exc!s}'
            raise ValueError(msg) from exc

        if not yaml_text.strip():
            msg = 'Request body must contain YAML text.'
            raise ValueError(msg)
        return yaml_text

    @extend_schema(
        request={'application/yaml': OpenApiTypes.STR},
        examples=[YAML_REQUEST_EXAMPLE],
    )
    def create(self, request: Request, *_args: object, **_kwargs: object) -> Response:
        """Create a definition from YAML text in the request body."""
        try:
            yaml_text = self._request_yaml_text(request)
        except ValueError as exc:
            return Response({'detail': str(exc)}, status=status.HTTP_400_BAD_REQUEST)

        svc = WorkflowDefinitionService()
        obj, res = svc.create_definition(enabled=None, yaml_text=yaml_text, actor=request.user)

        if not res.ok:
            return Response({'detail': res.error or 'Workflow compilation failed.'}, status=status.HTTP_400_BAD_REQUEST)
        if obj is None:
            return Response({'detail': 'Workflow save completed without returning a definition.'}, status=500)

        serializer = self.get_serializer(obj)
        headers = self.get_success_headers(serializer.data)
        return Response(serializer.data, status=status.HTTP_201_CREATED, headers=headers)

    @extend_schema(
        request={'application/yaml': OpenApiTypes.STR},
        examples=[YAML_REQUEST_EXAMPLE],
    )
    def update(self, request: Request, *_args: object, **_kwargs: object) -> Response:
        """Update a definition from YAML text in the request body."""
        try:
            yaml_text = self._request_yaml_text(request)
        except ValueError as exc:
            return Response({'detail': str(exc)}, status=status.HTTP_400_BAD_REQUEST)

        definition = self.get_object()
        svc = WorkflowDefinitionService()
        updated, res = svc.update_definition(
            definition=definition,
            enabled=None,
            yaml_text=yaml_text,
            actor=request.user,
        )

        if not res.ok:
            return Response({'detail': res.error or 'Workflow compilation failed.'}, status=status.HTTP_400_BAD_REQUEST)
        if updated is None:
            return Response({'detail': 'Workflow update completed without returning a definition.'}, status=500)

        serializer = self.get_serializer(updated)
        return Response(serializer.data)

    def perform_destroy(self, instance: Workflow2Definition) -> None:
        """Delete the definition and audit it in one transaction."""
        try:
            with security_change(target=instance, actor=self.request.user, action='deleted'):
                instance.delete()
        except ProtectedError as exc:
            msg = 'A workflow with run history cannot be deleted.'
            raise ValidationError({'detail': msg}) from exc

    @extend_schema(
        request={'application/yaml': OpenApiTypes.STR},
        examples=[YAML_REQUEST_EXAMPLE],
    )
    def partial_update(self, request: Request, *_args: object, **_kwargs: object) -> Response:
        """Treat PATCH like PUT because updates are YAML document replacements."""
        return self.update(request, *_args, **_kwargs)


class CanApproveWorkflows(BasePermission):
    """Allow workflow managers and approvers to read the approval queue."""

    def has_permission(self, request: Request, _view: Any) -> bool:
        """Allow workflow managers and approvers."""
        user = request.user
        return bool(
            user
            and user.is_authenticated
            and (user.has_perm(AppPermissions.MANAGE_WORKFLOWS) or user.has_perm(AppPermissions.APPROVE_WORKFLOWS))
        )


@extend_schema(tags=['Workflows2'])
class Workflow2RunViewSet(
    mixins.ListModelMixin,
    mixins.RetrieveModelMixin,
    viewsets.GenericViewSet[Workflow2Run],
):
    """Read workflow runs so an integration can tell whether its automation executed."""

    queryset = Workflow2Run.objects.annotate(instance_count=Count('instances')).order_by('-created_at')
    serializer_class = Workflow2RunSerializer
    permission_classes = (CanManageWorkflows,)
    pagination_class = PageNumberPagination
    filter_backends = (DjangoFilterBackend, filters.OrderingFilter)
    filterset_fields: ClassVar[list[str]] = ['status', 'trigger_on', 'finalized']
    ordering_fields: ClassVar[list[str]] = ['created_at', 'updated_at']
    ordering: ClassVar[list[str]] = ['-created_at']


@extend_schema(tags=['Workflows2'])
class Workflow2ApprovalViewSet(
    mixins.ListModelMixin,
    mixins.RetrieveModelMixin,
    viewsets.GenericViewSet[Workflow2Approval],
):
    """Read the approval queue and resolve approvals from outside the browser."""

    queryset = Workflow2Approval.objects.select_related('instance', 'instance__definition', 'instance__run').order_by(
        '-created_at'
    )
    serializer_class = Workflow2ApprovalSerializer
    permission_classes = (CanApproveWorkflows,)
    pagination_class = PageNumberPagination
    filter_backends = (DjangoFilterBackend, filters.OrderingFilter)
    filterset_fields: ClassVar[list[str]] = ['status', 'instance', 'step_id']
    ordering_fields: ClassVar[list[str]] = ['created_at', 'expires_at']
    ordering: ClassVar[list[str]] = ['-created_at']

    @extend_schema(
        request=Workflow2ApprovalDecisionSerializer,
        responses={200: Workflow2ApprovalSerializer, 400: None, 403: None, 404: None, 409: None},
        description=(
            'Approve or reject one pending approval and continue the workflow. Resolving an approval that is '
            'already decided, expired, or whose instance is no longer awaiting returns `409`.\n\n'
            'Requires `approve_workflows`.'
        ),
    )
    @action(detail=True, methods=['post'], url_path='resolve')
    def resolve(self, request: Request, pk: str | None = None) -> Response:
        """Resolve one approval through the same service the browser view uses."""
        del pk
        if not request.user.has_perm(AppPermissions.APPROVE_WORKFLOWS):
            return Response(
                {'detail': 'You do not have permission to approve workflows.'},
                status=status.HTTP_403_FORBIDDEN,
            )
        approval = self.get_object()
        payload = Workflow2ApprovalDecisionSerializer(data=request.data)
        payload.is_valid(raise_exception=True)
        try:
            resolve_approval(
                approval_id=approval.id,
                decision=payload.validated_data['decision'],
                decided_by=request.user.get_username() or None,
                comment=payload.validated_data.get('comment', ''),
            )
        except ValueError:
            return Response(
                {'detail': 'The approval is no longer pending or its instance is no longer awaiting.'},
                status=status.HTTP_409_CONFLICT,
            )
        approval.refresh_from_db()
        return Response(self.get_serializer(approval).data)


@extend_schema(tags=['Workflows2'])
class Workflow2InstanceViewSet(
    mixins.ListModelMixin,
    mixins.RetrieveModelMixin,
    viewsets.GenericViewSet[Workflow2Instance],
):
    """Read instances and resume, stop or cancel them without the browser.

    ``resume`` only applies to errored or paused instances, ``stop`` keeps the error context of an errored
    instance, and ``cancel`` also expires its pending approvals and queued jobs.
    """

    queryset = Workflow2Instance.objects.select_related('definition', 'run').order_by('-created_at')
    serializer_class = Workflow2InstanceSerializer
    permission_classes = (CanManageWorkflows,)
    pagination_class = PageNumberPagination
    filter_backends = (DjangoFilterBackend, filters.OrderingFilter)
    filterset_fields: ClassVar[list[str]] = ['status', 'definition', 'run']
    ordering_fields: ClassVar[list[str]] = ['created_at', 'updated_at']
    ordering: ClassVar[list[str]] = ['-created_at']

    def _respond(self, instance: Workflow2Instance, outcome: str, rejected: str) -> Response:
        """Return the instance state, or a conflict when the action did not apply."""
        if outcome == rejected:
            return Response(
                {'detail': f'The instance cannot be changed while it is {instance.status}.'},
                status=status.HTTP_409_CONFLICT,
            )
        instance = Workflow2Instance.objects.select_related('definition', 'run').get(id=instance.id)
        return Response(self.get_serializer(instance).data)

    @extend_schema(
        request=None,
        responses={200: Workflow2InstanceSerializer, 404: None, 409: None},
        description=(
            'Resume an errored or paused instance. Other states return `409`.\n\n'
            'When the configured execution mode is inline, this call runs the workflow steps itself and '
            'returns only after they finish.'
        ),
    )
    @action(detail=True, methods=['post'], url_path='resume')
    def resume(self, _request: Request, pk: str | None = None) -> Response:
        """Queue another run for an errored or paused instance."""
        del pk
        instance = self.get_object()
        return self._respond(instance, resume_instance(instance.id), NOT_RESUMABLE)

    @extend_schema(
        request=None,
        responses={200: Workflow2InstanceSerializer, 404: None, 409: None},
        description='Stop an errored or paused instance. Other states return `409`.',
    )
    @action(detail=True, methods=['post'], url_path='stop')
    def stop(self, _request: Request, pk: str | None = None) -> Response:
        """Stop an errored or paused instance and keep its error context."""
        del pk
        instance = self.get_object()
        return self._respond(instance, stop_instance(instance.id), NOT_STOPPABLE)

    @extend_schema(
        request=None,
        responses={200: Workflow2InstanceSerializer, 404: None},
        description='Cancel an instance, its queued jobs and its pending approvals. Ended instances return `409`.',
    )
    @action(detail=True, methods=['post'], url_path='cancel')
    def cancel(self, _request: Request, pk: str | None = None) -> Response:
        """Cancel an instance and everything waiting on it."""
        del pk
        instance = self.get_object()
        return self._respond(instance, cancel_instance(instance.id), NOT_CANCELLABLE)
