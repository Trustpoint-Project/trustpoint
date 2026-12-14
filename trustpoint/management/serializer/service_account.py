# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Serializers for the service account REST API."""

from __future__ import annotations

from typing import ClassVar

from django.contrib.auth.models import Group
from rest_framework import serializers

from management.models import OrganizationModel
from users.models import BuiltinRole, ServiceAccountCredential, TrustpointUser


class ServiceAccountCredentialSerializer(serializers.ModelSerializer[ServiceAccountCredential]):
    """Read-only view of one API credential; the secret is never part of it."""

    is_expired = serializers.SerializerMethodField()

    class Meta:
        """Expose metadata that helps an operator audit a credential."""

        model = ServiceAccountCredential
        fields: ClassVar[list[str]] = [
            'id',
            'client_id',
            'description',
            'is_active',
            'is_expired',
            'created_at',
            'expires_at',
            'last_used',
            'usage_count',
        ]
        read_only_fields = fields

    def get_is_expired(self, credential: ServiceAccountCredential) -> bool:
        """Return whether the credential's optional expiry has passed."""
        return credential.is_expired()


class ServiceAccountSerializer(serializers.ModelSerializer[TrustpointUser]):
    """Read-only view of one service account and its credentials."""

    role = serializers.CharField(source='role.name', read_only=True)
    organization = serializers.CharField(read_only=True, source='organization.name', default=None)
    credentials = ServiceAccountCredentialSerializer(many=True, read_only=True, source='service_credentials')

    class Meta:
        """Expose identity, role, organization and credential metadata."""

        model = TrustpointUser
        fields: ClassVar[list[str]] = [
            'id',
            'username',
            'role',
            'organization',
            'is_active',
            'date_joined',
            'credentials',
        ]
        read_only_fields = fields


class ServiceAccountCredentialIssuedSerializer(ServiceAccountCredentialSerializer):
    """One credential plus its plaintext secret, which is never stored and never shown again."""

    client_secret = serializers.CharField(read_only=True)

    class Meta(ServiceAccountCredentialSerializer.Meta):
        """Add the one-time secret to the credential metadata."""

        fields: ClassVar[list[str]] = [*ServiceAccountCredentialSerializer.Meta.fields, 'client_secret']


class ServiceAccountCreatedSerializer(ServiceAccountSerializer):
    """A new service account plus the client credentials of its first API key."""

    client_id = serializers.CharField(read_only=True)
    client_secret = serializers.CharField(read_only=True)

    class Meta(ServiceAccountSerializer.Meta):
        """Add the one-time client credentials to the account view."""

        fields: ClassVar[list[str]] = [*ServiceAccountSerializer.Meta.fields, 'client_id', 'client_secret']


class ServiceAccountCreateSerializer(serializers.ModelSerializer[TrustpointUser]):
    """Create a service account with an explicit non-Admin role."""

    role = serializers.SlugRelatedField(
        slug_field='name',
        queryset=Group.objects.exclude(name=BuiltinRole.ADMIN.value).order_by('name'),
        help_text='Role name. The Admin role is not allowed for service accounts.',
    )
    organization = serializers.SlugRelatedField(
        slug_field='name',
        queryset=OrganizationModel.objects.all(),
        required=False,
        allow_null=True,
    )

    class Meta:
        """Accept only the fields the browser form also allows."""

        model = TrustpointUser
        fields: ClassVar[list[str]] = ['username', 'role', 'organization']

    def create(self, validated_data: dict[str, object]) -> TrustpointUser:
        """Store a service account that cannot log in interactively."""
        account = TrustpointUser(**validated_data, account_type=TrustpointUser.AccountType.SERVICE)
        account.set_unusable_password()
        account.save()
        return account
