# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""REST API for service accounts and their API credentials."""

from __future__ import annotations

from copy import copy
from typing import TYPE_CHECKING, Any

from django.db import transaction
from drf_spectacular.utils import extend_schema
from rest_framework import status, viewsets
from rest_framework.decorators import action
from rest_framework.permissions import BasePermission
from rest_framework.response import Response

from management.serializer.service_account import (
    ServiceAccountCreatedSerializer,
    ServiceAccountCreateSerializer,
    ServiceAccountCredentialIssuedSerializer,
    ServiceAccountCredentialSerializer,
    ServiceAccountSerializer,
)
from users.models import ServiceAccountCredential, TrustpointUser, record_service_account_event
from users.permissions import AppPermissions

if TYPE_CHECKING:
    from rest_framework.request import Request


class CanManageServiceAccounts(BasePermission):
    """Allow only users permitted to manage service accounts."""

    def has_permission(self, request: Request, _view: Any) -> bool:
        """Check the caller's service-account permission."""
        return bool(
            request.user
            and request.user.is_authenticated
            and request.user.has_perm(AppPermissions.MANAGE_SERVICE_ACCOUNTS)
        )


@extend_schema(tags=['Service accounts'])
class ServiceAccountViewSet(viewsets.ModelViewSet[TrustpointUser]):
    """Create, inspect and retire service accounts without opening the browser.

    Credentials follow the same rule as the browser: the client secret is returned exactly once, when it is
    issued, and never again. Deleting an account deletes its credentials.
    """

    queryset = (
        TrustpointUser.objects.filter(account_type=TrustpointUser.AccountType.SERVICE)
        .select_related('role', 'organization')
        .prefetch_related('service_credentials')
        .order_by('username')
    )
    serializer_class = ServiceAccountSerializer
    permission_classes = (CanManageServiceAccounts,)
    http_method_names = ('get', 'post', 'delete', 'head', 'options')

    def perform_destroy(self, instance: TrustpointUser) -> None:
        """Delete the account and record who removed it and which credentials went with it."""
        client_ids = list(instance.service_credentials.values_list('client_id', flat=True))
        audit_target = copy(instance)
        with transaction.atomic():
            super().perform_destroy(instance)
            record_service_account_event(
                audit_target, 'SERVICE_ACCOUNT_DELETED', self.request.user, details={'client_ids': client_ids}
            )

    @extend_schema(
        request=ServiceAccountCreateSerializer,
        responses={201: ServiceAccountCreatedSerializer, 400: None},
        description=(
            'Create a service account and one API credential. The response contains `client_id` and '
            '`client_secret` once; the secret is not stored and cannot be retrieved again.'
        ),
    )
    @transaction.atomic
    def create(self, request: Request, *_args: Any, **_kwargs: Any) -> Response:
        """Create the account and return its first credential secret."""
        payload = ServiceAccountCreateSerializer(data=request.data)
        payload.is_valid(raise_exception=True)
        account = payload.save()
        credential, secret = ServiceAccountCredential.issue(account, actor=request.user)
        record_service_account_event(
            account, 'SERVICE_ACCOUNT_CREATED', request.user, details={'role': account.role.name}
        )
        data = dict(ServiceAccountCreatedSerializer(account).data)
        data['client_id'] = credential.client_id
        data['client_secret'] = secret
        return Response(data, status=status.HTTP_201_CREATED, headers={'Cache-Control': 'no-store'})

    @extend_schema(
        request=None,
        responses={
            200: ServiceAccountCredentialSerializer(many=True),
            201: ServiceAccountCredentialIssuedSerializer,
        },
        description=(
            "`GET` lists the account's credentials. `POST` issues an additional credential and returns its secret once."
        ),
    )
    @action(detail=True, methods=['get', 'post'], url_path='credentials')
    def credentials(self, request: Request, pk: str | None = None) -> Response:
        """List the account's credentials, or issue one more."""
        del pk
        account: TrustpointUser = self.get_object()
        if request.method == 'POST':
            credential, secret = ServiceAccountCredential.issue(
                account,
                description=f'Additional API key for {account.username}',
                actor=request.user,
            )
            data = dict(ServiceAccountCredentialIssuedSerializer(credential).data)
            data['client_secret'] = secret
            return Response(data, status=status.HTTP_201_CREATED, headers={'Cache-Control': 'no-store'})
        existing = account.service_credentials.order_by('-created_at')
        return Response(ServiceAccountCredentialSerializer(existing, many=True).data)

    @extend_schema(
        request=None,
        responses={200: ServiceAccountCredentialSerializer, 404: None},
        description='Deactivate one credential without deleting its usage history.',
    )
    @action(detail=True, methods=['post'], url_path=r'credentials/(?P<credential_id>[0-9]+)/revoke')
    def revoke_credential(self, request: Request, pk: str | None = None, credential_id: str | None = None) -> Response:
        """Deactivate one of the account's credentials."""
        del pk
        account: TrustpointUser = self.get_object()
        credential = account.service_credentials.filter(pk=int(credential_id or 0)).first()
        if credential is None:
            return Response(
                {'detail': 'Credential not found for this service account.'},
                status=status.HTTP_404_NOT_FOUND,
            )
        credential.revoke(actor=request.user)
        return Response(ServiceAccountCredentialSerializer(credential).data, status=status.HTTP_200_OK)
