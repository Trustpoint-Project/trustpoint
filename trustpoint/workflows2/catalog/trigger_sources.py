# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Expose available trigger source filters for the editor catalog."""

from __future__ import annotations

from typing import Any

from django.contrib.auth.models import Group

from devices.models import DeviceModel
from management.models.organization import OrganizationModel
from pki.models import CaModel, CredentialModel, DomainModel
from pki.models.truststore import ActiveTrustpointTlsServerCredentialModel
from users.models import TrustpointUser

# shortcut: catalog is capped per source; add a search-backed picker when sites outgrow the editor.
MAX_TRIGGER_SOURCE_ITEMS = 500


def build_trigger_source_catalog() -> dict[str, Any]:
    """Return human-readable choices for every trigger source filter."""
    cas = [
        {
            'id': ca.id,
            'title': ca.unique_name,
            'active': bool(ca.is_active),
            'type': ca.get_ca_type_display() if ca.ca_type is not None else '',
        }
        for ca in CaModel.objects.only('id', 'unique_name', 'is_active', 'ca_type').order_by('unique_name')[
            :MAX_TRIGGER_SOURCE_ITEMS
        ]
    ]

    domains = [
        {
            'id': domain.id,
            'title': domain.unique_name,
            'active': bool(domain.is_active),
            'issuing_ca_id': domain.issuing_ca_id,
            'issuing_ca_title': domain.issuing_ca.unique_name if domain.issuing_ca is not None else '',
        }
        for domain in (
            DomainModel.objects.select_related('issuing_ca')
            .only('id', 'unique_name', 'is_active', 'issuing_ca_id', 'issuing_ca__unique_name')
            .order_by('unique_name')[:MAX_TRIGGER_SOURCE_ITEMS]
        )
    ]

    devices = [
        {
            'id': str(device.id),
            'title': device.common_name,
            'serial_number': device.serial_number or '',
            'domain_id': device.domain_id,
            'domain_title': device.domain.unique_name if device.domain is not None else '',
        }
        for device in (
            DeviceModel.objects.select_related('domain')
            .only('id', 'common_name', 'serial_number', 'domain_id', 'domain__unique_name')
            .order_by('common_name')[:MAX_TRIGGER_SOURCE_ITEMS]
        )
    ]

    users = [
        {
            'id': user.id,
            'title': user.username,
            'active': bool(user.is_active),
            'is_admin': bool(user.is_superuser or user.is_staff),
            'role_title': user.role.name if user.role_id else '',
            'organization_title': str(user.organization) if user.organization_id else '',
        }
        for user in (
            TrustpointUser.objects.select_related('role', 'organization')
            .only('id', 'username', 'is_active', 'is_staff', 'is_superuser', 'role__name', 'organization__name')
            .order_by('username')[:MAX_TRIGGER_SOURCE_ITEMS]
        )
    ]

    roles = [
        {
            'id': role.id,
            'title': role.name,
            'active': True,
            'grants_staff': bool(getattr(getattr(role, 'profile', None), 'grants_staff', False)),
            'grants_superuser': bool(getattr(getattr(role, 'profile', None), 'grants_superuser', False)),
        }
        for role in (
            Group.objects.select_related('profile')
            .only('id', 'name', 'profile__grants_staff', 'profile__grants_superuser')
            .order_by('name')[:MAX_TRIGGER_SOURCE_ITEMS]
        )
    ]

    organizations = [
        {
            'id': organization.id,
            'title': organization.name or f'#{organization.id}',
            'organization': organization.organization or '',
            'country': organization.country or '',
        }
        for organization in OrganizationModel.objects.only(
            'id', 'name', 'organization', 'country'
        ).order_by('name')[:MAX_TRIGGER_SOURCE_ITEMS]
    ]

    active_tls_id = (
        ActiveTrustpointTlsServerCredentialModel.objects.filter(id=1)
        .values_list('credential_id', flat=True)
        .first()
    )
    tls_credentials = [
        {
            'id': credential.id,
            'title': (credential.certificate.common_name if credential.certificate else '') or f'#{credential.id}',
            'certificate_id': credential.certificate_id,
            'not_valid_after': (
                credential.certificate.not_valid_after.isoformat()
                if credential.certificate and credential.certificate.not_valid_after
                else ''
            ),
            'active': credential.id == active_tls_id,
        }
        for credential in (
            CredentialModel.objects.select_related('certificate')
            .filter(credential_type=CredentialModel.CredentialTypeChoice.TRUSTPOINT_TLS_SERVER)
            .only('id', 'certificate__common_name', 'certificate__not_valid_after', 'certificate_id')
            .order_by('id')[:MAX_TRIGGER_SOURCE_ITEMS]
        )
    ]

    return {
        'cas': cas,
        'domains': domains,
        'devices': devices,
        'users': users,
        'roles': roles,
        'organizations': organizations,
        'tls_credentials': tls_credentials,
    }
