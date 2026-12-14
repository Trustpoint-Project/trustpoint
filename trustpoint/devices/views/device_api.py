# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""REST API viewsets for device management."""

from typing import Any, ClassVar

from django.conf import settings
from django.core.exceptions import PermissionDenied
from django.core.exceptions import ValidationError as DjangoValidationError
from django.db import transaction
from django.utils import timezone
from django.utils.translation import gettext_lazy
from django_filters.rest_framework import DjangoFilterBackend
from django_q.tasks import async_task
from drf_spectacular.utils import OpenApiExample, extend_schema
from rest_framework import filters, serializers, status, viewsets
from rest_framework.decorators import action
from rest_framework.exceptions import NotFound
from rest_framework.pagination import PageNumberPagination
from rest_framework.permissions import BasePermission, IsAuthenticated
from rest_framework.request import Request
from rest_framework.response import Response

# noinspection PyUnresolvedReferences
from devices.models import (
    DeviceModel,
    GdsPushOperationLock,
)
from devices.secrets import assign_secret
from devices.serializers import DeviceInventorySerializer, DeviceSerializer, SecretReplacementSerializer
from management.security_change_audit import audit_security_change, security_change
from users.permissions import AppPermissions

DeviceWithoutDomainErrorMsg = gettext_lazy('Device does not have an associated domain.')
NamedCurveMissingForEccErrorMsg = gettext_lazy('Failed to retrieve named curve for ECC algorithm.')
ActiveTrustpointTlsServerCredentialModelMissingErrorMsg = gettext_lazy(
    'No active trustpoint TLS server credential found.'
)

# This only occurs if no domain is configured
PublicKeyInfoMissingErrorMsg = DeviceWithoutDomainErrorMsg

# Operation name -> existing task. All tasks share the (device_id, initiated_by_id) signature.
GDS_PUSH_OPERATION_TASKS: dict[str, str] = {
    'refresh_inventory': 'devices.tasks.refresh_gds_push_certificate_inventory',
    'refresh_groups': 'devices.tasks.refresh_gds_push_certificate_groups',
    'update_trustlist': 'devices.tasks.update_gds_push_trustlist',
    'update_server_certificate': 'devices.tasks.update_gds_push_server_certificate',
    'update_mapped_credentials': 'devices.tasks.update_gds_push_mapped_credentials',
}
# These create credentials; their browser views require issue_certificates instead of manage_devices.
GDS_PUSH_ISSUING_OPERATIONS = frozenset({'update_server_certificate', 'update_mapped_credentials'})
RECENT_OPERATIONS_LIMIT = 10


class CanManageDevices(BasePermission):
    """Allow only users permitted to manage devices."""

    def has_permission(self, request: Request, _view: Any) -> bool:
        """Check if the user has permission to manage devices."""
        return bool(
            request.user and request.user.is_authenticated and request.user.has_perm(AppPermissions.MANAGE_DEVICES)
        )


class DeviceOperationSerializer(serializers.Serializer[dict[str, str]]):
    """Requested GDS Push lifecycle operation."""

    operation = serializers.ChoiceField(
        choices=tuple(GDS_PUSH_OPERATION_TASKS),
        help_text='Name of an existing GDS Push task to queue for this device.',
    )


class DeviceOperationQueuedSerializer(serializers.Serializer[dict[str, str]]):
    """Accepted operation acknowledgement."""

    device = serializers.IntegerField(read_only=True)
    operation = serializers.CharField(read_only=True)
    status = serializers.CharField(read_only=True)
    task_id = serializers.CharField(
        read_only=True,
        help_text='Identifier of the queued task. Use it to look the task up in the worker, for example in the '
        'Django-Q admin, when the operation never appears in the status endpoint.',
    )


class DeviceOperationResultSerializer(serializers.Serializer[dict[str, Any]]):
    """One completed GDS Push operation as recorded in the audit log."""

    result = serializers.CharField()
    message = serializers.CharField()
    duration_seconds = serializers.FloatField(allow_null=True)
    at = serializers.DateTimeField()


class DeviceOperationStatusSerializer(serializers.Serializer[dict[str, Any]]):
    """Whether a GDS Push operation is running and what the recent ones did."""

    device = serializers.IntegerField()
    running = serializers.BooleanField()
    lock_expires_at = serializers.DateTimeField(allow_null=True)
    recent_operations = DeviceOperationResultSerializer(many=True)


@extend_schema(tags=['Device'])
class DeviceViewSet(viewsets.ModelViewSet[DeviceModel]):
    """ViewSet for managing Device instances.

    Supports standard CRUD operations such as list, retrieve,
    create, update, and delete.

    When creating a device, you can optionally include an onboarding_config
    to set up automatic certificate enrollment. The API supports both
    enum names (e.g., "CMP", "EST") and integer values for protocols.
    """

    permission_classes = (CanManageDevices,)

    @transaction.atomic
    def perform_create(self, serializer: Any) -> None:
        """Create the device and its audit entry atomically."""
        target = serializer.save()
        audit_security_change(target=target, actor=self.request.user, before=None, action='created')

    def perform_update(self, serializer: Any) -> None:
        """Audit the device field change together with the save."""
        with security_change(target=serializer.instance, actor=self.request.user):
            serializer.save()

    def perform_destroy(self, instance: Any) -> None:
        """Delete the device and record its prior state atomically."""
        with security_change(target=instance, actor=self.request.user, action='deleted'):
            instance.delete()

    @action(detail=True, methods=['post'], url_path='change-secret')
    def change_secret(self, request: Request, pk: str | None = None) -> Response:
        """Replace one eligible enrollment credential using explicit generated/custom intent."""
        del pk
        if not request.user.has_perm(AppPermissions.MANAGE_DEVICES):
            raise PermissionDenied
        device = self.get_object()
        payload = SecretReplacementSerializer(data=request.data)
        payload.is_valid(raise_exception=True)
        data = payload.validated_data
        config = device.onboarding_config or device.no_onboarding_config
        if config is None:
            msg = 'No enrollment configuration is available.'
            raise serializers.ValidationError(msg)
        try:
            secret = assign_secret(
                config,
                data['credential'],
                custom=data['action'] == 'custom',
                value=data.get('value'),
                device=device,
                actor=request.user,
            )
        except DjangoValidationError as exc:
            raise serializers.ValidationError(exc.messages) from exc
        return Response({'credential': data['credential'], 'value': secret}, headers={'Cache-Control': 'no-store'})

    queryset = DeviceModel.objects.select_related(
        'domain', 'onboarding_config', 'no_onboarding_config', 'opc_ua_gds_push_config'
    ).order_by('pk')
    serializer_class = DeviceSerializer
    pagination_class = PageNumberPagination
    filter_backends = (DjangoFilterBackend, filters.SearchFilter, filters.OrderingFilter)
    filterset_fields: ClassVar[list[str]] = ['device_type', 'domain']
    search_fields: ClassVar[list[str]] = ['common_name', 'serial_number']
    ordering_fields: ClassVar[list[str]] = ['common_name', 'created_at']
    ordering: ClassVar[list[str]] = ['pk']
    action_descriptions: ClassVar[dict[str, str]] = {
        'list': 'Retrieve a list of all devices.',
        'retrieve': 'Retrieve a single device by id.',
        'create': (
            'Create a new device with name, serial number, and status. '
            'Optionally include onboarding_config for automatic certificate enrollment.'
        ),
        'update': 'Update an existing device.',
        'partial_update': 'Partially update an existing device.',
        'destroy': 'Delete a device.',
    }

    @extend_schema(
        description=(
            'Create a new device with optional onboarding configuration.\n\n'
            '**Onboarding Protocol Values:**\n'
            '- `0` = MANUAL: Manual certificate issuance\n'
            '- `1` = CMP_IDEVID: CMP with manufacturer IDevID certificate\n'
            '- `2` = CMP_SHARED_SECRET: CMP with pre-shared secret\n'
            '- `3` = EST_IDEVID: EST with manufacturer IDevID certificate\n'
            '- `4` = EST_USERNAME_PASSWORD: EST with username/password\n'
            '- `5` = AOKI: Automated zero-touch onboarding\n'
            '- `6` = BRSKI: Bootstrapping protocol (future)\n'
            '- `7` = OPC_GDS_PUSH: OPC UA Global Discovery Server\n'
            '- `8` = REST_USERNAME_PASSWORD: REST API with credentials\n'
            '- `9` = AGENT: Trustpoint agent-managed\n\n'
            '**PKI Protocol Values** (supports both integers and string names):\n'
            '- `1` or `"CMP"`: Certificate Management Protocol\n'
            '- `2` or `"EST"`: Enrollment over Secure Transport\n'
            '- `4` or `"OPC_GDS_PUSH"`: OPC UA GDS Push\n'
            '- `8` or `"REST"`: REST API\n\n'
            '**Auto-Generated Credentials:**\n'
            '- CMP_SHARED_SECRET (2): Auto-generates `cmp_shared_secret` if omitted\n'
            '- EST_USERNAME_PASSWORD (4) or REST_USERNAME_PASSWORD (8): Auto-generates `est_password` if omitted\n'
            '- Generated secrets are cryptographically secure 256-bit values'
        ),
        examples=[
            OpenApiExample(
                'Basic Device without Onboarding',
                value={
                    'common_name': 'device-001',
                    'serial_number': 'SN123456789',
                    'no_onboarding_config': {'pki_protocols': []},
                },
                request_only=True,
                description='Minimal device creation with an empty no-onboarding configuration',
            ),
            OpenApiExample(
                'CMP with Auto-Generated Shared Secret',
                value={
                    'common_name': 'cmp-device-auto',
                    'serial_number': 'SN-CMP-001',
                    'domain': 1,
                    'onboarding_config': {
                        'onboarding_protocol': 2,
                        'pki_protocols': ['CMP'],
                    },
                },
                request_only=True,
                description=(
                    'Uses CMP_SHARED_SECRET (2) protocol. '
                    'The generated secret is returned once in the create response as initial_secrets.'
                ),
            ),
            OpenApiExample(
                'CMP with Custom Shared Secret',
                value={
                    'common_name': 'cmp-device-custom',
                    'serial_number': 'SN-CMP-002',
                    'domain': 1,
                    'onboarding_config': {
                        'onboarding_protocol': 2,
                        'cmp_shared_secret': 'my-custom-secret-123',
                        'pki_protocols': [1],
                    },
                },
                request_only=True,
                description='CMP with user-provided shared secret. PKI protocol as integer (1=CMP).',
            ),
            OpenApiExample(
                'EST with Username & Password',
                value={
                    'common_name': 'est-device',
                    'serial_number': 'SN-EST-001',
                    'domain': 1,
                    'onboarding_config': {
                        'onboarding_protocol': 4,
                        'est_password': 'secure-password-456',
                        'pki_protocols': ['EST'],
                        'trust_store': 5,
                    },
                },
                request_only=True,
                description=('Uses EST_USERNAME_PASSWORD (4) protocol. Password can be omitted for auto-generation.'),
            ),
            OpenApiExample(
                'Multiple PKI Protocols (Mixed Format)',
                value={
                    'common_name': 'multi-protocol-device',
                    'serial_number': 'SN-MULTI-001',
                    'domain': 1,
                    'ip_address': '192.168.1.100',
                    'onboarding_config': {
                        'onboarding_protocol': 2,
                        'pki_protocols': ['CMP', 2, 'REST'],
                        'trust_store': 5,
                    },
                },
                request_only=True,
                description=(
                    'Device supporting multiple PKI protocols. '
                    'Shows mixed format: strings ("CMP", "REST") and integers (2=EST).'
                ),
            ),
            OpenApiExample(
                'OPC UA GDS Push Device',
                value={
                    'common_name': 'opc-server',
                    'serial_number': 'SN-OPC-001',
                    'domain': 1,
                    'ip_address': '192.168.1.50',
                    'device_type': 2,
                    'onboarding_config': {
                        'onboarding_protocol': 7,
                        'pki_protocols': ['OPC_GDS_PUSH'],
                    },
                    'opc_ua_gds_push_config': {
                        'opc_server_port': 4840,
                        'opc_user': 'admin',
                        'opc_password': 'opc-secure-pass',
                        'opc_trust_store': 10,
                    },
                },
                request_only=True,
                description='OPC UA GDS Push device with all required OPC-specific fields.',
            ),
        ],
    )
    def get_serializer_context(self) -> dict[str, Any]:
        """Expose generated enrollment secrets only in the create response."""
        context = dict(super().get_serializer_context())
        if getattr(self, 'action', None) == 'create':
            context['include_initial_secrets'] = True
        return context

    def create(self, request: Request, *args: Any, **kwargs: Any) -> Response:
        """Create a new device, optionally with onboarding configuration."""
        if not self.request.user.has_perm(AppPermissions.MANAGE_DEVICES):
            raise PermissionDenied
        response = super().create(request, *args, **kwargs)
        response['Cache-Control'] = 'no-store'
        return response

    def update(self, request: Request, *args: Any, **kwargs: Any) -> Response:
        """Update an existing device, optionally with onboarding configuration."""
        if not self.request.user.has_perm(AppPermissions.MANAGE_DEVICES):
            raise PermissionDenied
        return super().update(request, *args, **kwargs)

    def partial_update(self, request: Request, *args: Any, **kwargs: Any) -> Response:
        """Partially update an existing device, optionally with onboarding configuration."""
        if not self.request.user.has_perm(AppPermissions.MANAGE_DEVICES):
            raise PermissionDenied
        return super().partial_update(request, *args, **kwargs)

    def destroy(self, request: Request, *args: Any, **kwargs: Any) -> Response:
        """Delete an existing device."""
        if not self.request.user.has_perm(AppPermissions.MANAGE_DEVICES):
            raise PermissionDenied
        return super().destroy(request, *args, **kwargs)

    @extend_schema(
        tags=['Device'],
        responses={200: DeviceInventorySerializer, 404: None},
        description=(
            'Return the persisted OPC UA GDS Push inventory readback of one device.\n\n'
            'This is observed evidence, not an issuance record: it can be stale, and an unknown '
            'inventory is different from an observed empty inventory. Certificate bytes are '
            'available from the certificate endpoints.'
        ),
    )
    @action(detail=True, methods=['get'], url_path='inventory')
    def inventory(self, _request: Request, pk: str | None = None) -> Response:
        """Return the stored GDS Push certificate inventory and mapping deployment state."""
        del pk
        config = getattr(self.get_object(), 'opc_ua_gds_push_config', None)
        if config is None:
            msg = 'Device has no OPC UA GDS Push configuration.'
            raise NotFound(msg)
        return Response(DeviceInventorySerializer(config).data)

    @extend_schema(
        tags=['Device'],
        request=DeviceOperationSerializer,
        responses={202: DeviceOperationQueuedSerializer, 400: None, 403: None, 404: None, 409: None},
        description=(
            'Queue one GDS Push lifecycle operation for this device.\n\n'
            'The operation runs in the background and returns `202` immediately; the result appears in the '
            'inventory readback, the mapping state and the audit log.\n\n'
            'Requires `manage_gds_push` plus `manage_devices` for the refresh and trust-list operations, '
            'or `manage_gds_push` plus `issue_certificates` for the two operations that create credentials. '
            'Returns `409` when another GDS Push operation is running for the device, because the worker '
            'would refuse the lock and skip the queued work.'
        ),
    )
    @action(detail=True, methods=['post'], url_path='operations', permission_classes=[IsAuthenticated])
    def operations(self, request: Request, pk: str | None = None) -> Response:
        """Queue an existing GDS Push task for this device."""
        del pk
        payload = DeviceOperationSerializer(data=request.data)
        payload.is_valid(raise_exception=True)
        operation = payload.validated_data['operation']
        required_permission = (
            AppPermissions.ISSUE_CERTIFICATES
            if operation in GDS_PUSH_ISSUING_OPERATIONS
            else AppPermissions.MANAGE_DEVICES
        )
        # Checked before get_object(): otherwise the 404/403 split tells a permissionless user which device ids exist.
        if not request.user.has_perm(AppPermissions.MANAGE_GDS_PUSH) or not request.user.has_perm(required_permission):
            raise PermissionDenied
        device = self.get_object()
        if getattr(device, 'opc_ua_gds_push_config', None) is None:
            msg = 'Device has no OPC UA GDS Push configuration.'
            raise NotFound(msg)
        # shortcut: check-then-enqueue is not atomic; a concurrent request can still get 202 for a task the
        # worker's lock then drops. Upgrade to a lock the view itself reserves if duplicates ever matter.
        if GdsPushOperationLock.objects.filter(device_id=device.pk, expires_at__gt=timezone.now()).exists():
            return Response(
                {'detail': 'Another GDS Push operation is running for this device; nothing was queued.'},
                status=status.HTTP_409_CONFLICT,
            )
        task_id = async_task(
            GDS_PUSH_OPERATION_TASKS[operation],
            device.pk,
            request.user.pk,
            timeout=settings.GDS_PUSH_TASK_TIMEOUT_SECONDS,
        )
        queued = {'device': device.pk, 'operation': operation, 'status': 'queued', 'task_id': task_id}
        return Response(DeviceOperationQueuedSerializer(queued).data, status=status.HTTP_202_ACCEPTED)

    @extend_schema(
        tags=['Device'],
        responses={200: DeviceOperationStatusSerializer, 404: None},
        description=(
            'Return whether a worker currently holds the GDS Push lock for this device and what the recent '
            'operations did.\n\n'
            'The lock only exists while a worker runs an operation, so `running: false` also covers an '
            'operation that is still queued behind other tasks. Treat a new `recent_operations` entry as the '
            'completion signal: compare its `at` with the time of the `202`, or poll until `recent_operations` '
            'changes.'
        ),
    )
    @action(detail=True, methods=['get'], url_path='operations/status')
    def operation_status(self, _request: Request, pk: str | None = None) -> Response:
        """Return the live lock state and the most recent recorded operations."""
        del pk
        from django.contrib.contenttypes.models import ContentType  # noqa: PLC0415

        from management.models import AuditLog  # noqa: PLC0415

        device = self.get_object()
        lock = GdsPushOperationLock.objects.filter(device_id=device.pk, expires_at__gt=timezone.now()).first()
        entries = AuditLog.objects.filter(
            target_content_type=ContentType.objects.get_for_model(device),
            target_object_id=str(device.pk),
            operation_type=AuditLog.OperationType.GDS_PUSH_UPDATE,
        ).order_by('-timestamp')[:RECENT_OPERATIONS_LIMIT]
        payload = {
            'device': device.pk,
            'running': lock is not None,
            'lock_expires_at': lock.expires_at if lock is not None else None,
            'recent_operations': [
                {
                    'result': entry.details.get('result', ''),
                    'message': entry.details.get('message', ''),
                    'duration_seconds': entry.details.get('duration_seconds'),
                    'at': entry.timestamp,
                }
                for entry in entries
            ],
        }
        return Response(DeviceOperationStatusSerializer(payload).data)

    def get_view_description(self, html: bool = False) -> str:  # noqa: FBT001, FBT002
        """Return a description for the given action."""
        if hasattr(self, 'action') and self.action in self.action_descriptions:
            return self.action_descriptions[self.action]
        return super().get_view_description(html)
