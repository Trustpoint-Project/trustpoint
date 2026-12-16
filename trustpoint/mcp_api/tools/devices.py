# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Read-only device tools."""

from __future__ import annotations

import uuid
from typing import TYPE_CHECKING, Any

from django.db.models import Count, OuterRef, Prefetch, Q, QuerySet, Subquery, Value
from django.db.models.functions import Coalesce
from django.utils.translation import gettext as _

from devices.models import DeviceModel
from mcp_api.registry import Tool, ToolError, register_tool
from mcp_api.tools.common import PAGING_PROPERTIES, apply_ordering, certificate_summary, iso, page_args, page_result
from onboarding.enums import OnboardingProtocol, OnboardingStatus
from pki.models import CertificateModel, CredentialModel
from users.permissions import AppPermissions

if TYPE_CHECKING:
    from users.models import TrustpointUser

MAX_CERTIFICATES_PER_CREDENTIAL = 20


def _device_summary(device: DeviceModel) -> dict[str, Any]:
    onboarding = device.onboarding_config
    if onboarding is not None:
        onboarding_status = str(OnboardingStatus(onboarding.onboarding_status).label)
        onboarding_protocol = str(OnboardingProtocol(onboarding.onboarding_protocol).label)
    else:
        onboarding_status = 'No onboarding'
        onboarding_protocol = None
    return {
        'id': device.rfc_4122_uuid_str,
        'common_name': device.common_name,
        'serial_number': device.serial_number or None,
        'device_type': str(device.get_device_type_display()),
        'domain': device.domain.unique_name if device.domain is not None else None,
        'onboarding_status': onboarding_status,
        'onboarding_protocol': onboarding_protocol,
        'certificate_count': int(getattr(device, 'certificate_count', 0)),
        'created_at': iso(device.created_at),
    }


def _device_queryset() -> QuerySet[DeviceModel]:
    certificates = (
        CertificateModel.objects.filter(
            Q(credential__issued_credential__device=OuterRef('pk'))
            | Q(credential__remote_issued_credential__device=OuterRef('pk'))
        )
        .order_by()
        .annotate(group=Value(1))
        .values('group')
        .annotate(total=Count('pk', distinct=True))
    )
    return DeviceModel.objects.select_related('domain', 'onboarding_config').annotate(
        certificate_count=Coalesce(Subquery(certificates.values('total')[:1]), 0)
    )


def _find_device(identifier: str) -> DeviceModel:
    queryset = _device_queryset()
    try:
        parsed = uuid.UUID(identifier)
    except (ValueError, AttributeError):
        parsed = None
    device = queryset.filter(rfc_4122_uuid=parsed).first() if parsed is not None else None
    if device is None:
        device = queryset.filter(common_name=identifier).first()
    if device is None:
        raise ToolError(_('No device exists with this identifier.'))
    return device


def list_devices(_user: TrustpointUser, arguments: dict[str, Any]) -> dict[str, Any]:
    """List registered devices with bounded pagination."""
    limit, offset = page_args(arguments)
    queryset = _device_queryset()
    domain = arguments.get('domain')
    if isinstance(domain, str) and domain:
        queryset = queryset.filter(domain__unique_name=domain)
    search = arguments.get('search')
    if isinstance(search, str) and search:
        queryset = queryset.filter(Q(common_name__icontains=search) | Q(serial_number__icontains=search))
    queryset = apply_ordering(queryset, arguments, 'common_name')
    total = queryset.count()
    items = [_device_summary(device) for device in queryset[offset : offset + limit]]
    return page_result(items, total, limit, offset)


def get_device(_user: TrustpointUser, arguments: dict[str, Any]) -> dict[str, Any]:
    """Return one device by RFC 4122 UUID or common name."""
    return _device_summary(_find_device(str(arguments['identifier'])))


def list_device_certificates(_user: TrustpointUser, arguments: dict[str, Any]) -> dict[str, Any]:
    """List issued credentials and their certificate metadata for one device."""
    limit, offset = page_args(arguments)
    device = _find_device(str(arguments['identifier']))
    queryset = (
        CredentialModel.objects.filter(Q(issued_credential__device=device) | Q(remote_issued_credential__device=device))
        .select_related(
            'issued_credential__certificate_profile',
            'issued_credential__domain',
            'remote_issued_credential__certificate_profile',
            'remote_issued_credential__domain',
        )
        .prefetch_related(
            Prefetch(
                'certificates',
                queryset=CertificateModel.objects.select_related('revoked_certificate', 'basic_constraints_extension')
                .prefetch_related('issuer')
                .order_by('-created_at')[: MAX_CERTIFICATES_PER_CREDENTIAL + 1],
                to_attr='mcp_certificates',
            )
        )
        .order_by('-created_at', '-pk')
    )
    total = queryset.count()
    credentials: list[dict[str, Any]] = []
    for credential in queryset[offset : offset + limit]:
        issued = getattr(credential, 'issued_credential', None) or credential.remote_issued_credential
        profile = issued.certificate_profile
        certificates = []
        all_certificates = getattr(credential, 'mcp_certificates', [])
        for certificate in all_certificates[:MAX_CERTIFICATES_PER_CREDENTIAL]:
            summary = certificate_summary(certificate, include_owner=False)
            summary['device'] = device.common_name
            summary['device_id'] = device.rfc_4122_uuid_str
            summary['domain'] = issued.domain.unique_name if issued.domain is not None else None
            certificates.append(summary)
        credentials.append(
            {
                'credential_id': issued.pk,
                'common_name': issued.common_name,
                'credential_type': str(issued.get_issued_credential_type_display()),
                'certificate_profile': (profile.display_name or profile.unique_name) if profile is not None else None,
                'domain': issued.domain.unique_name if issued.domain is not None else None,
                'created_at': iso(issued.created_at),
                'certificates': certificates,
                'certificates_truncated': len(all_certificates) > MAX_CERTIFICATES_PER_CREDENTIAL,
            }
        )
    result = page_result(credentials, total, limit, offset)
    result['device'] = {'id': device.rfc_4122_uuid_str, 'common_name': device.common_name}
    return result


register_tool(
    Tool(
        name='list_devices',
        description=(
            'List registered devices with identity, domain assignment, onboarding status, and certificate count. '
            'Bounded pagination and safe filtering. Read-only.'
        ),
        category='devices',
        permission=AppPermissions.MANAGE_DEVICES,
        input_schema={
            'type': 'object',
            'properties': {
                **PAGING_PROPERTIES,
                'domain': {'type': 'string', 'maxLength': 100},
                'search': {'type': 'string', 'maxLength': 100},
                'sort': {'type': 'string', 'enum': ['common_name', '-common_name', 'created_at', '-created_at']},
            },
            'additionalProperties': False,
        },
        handler=list_devices,
    )
)
register_tool(
    Tool(
        name='get_device',
        description='Return one registered device by RFC 4122 UUID or common name. Read-only.',
        category='devices',
        permission=AppPermissions.MANAGE_DEVICES,
        input_schema={
            'type': 'object',
            'properties': {'identifier': {'type': 'string', 'minLength': 1, 'maxLength': 128}},
            'required': ['identifier'],
            'additionalProperties': False,
        },
        handler=get_device,
    )
)
register_tool(
    Tool(
        name='list_device_certificates',
        description=(
            'List issued credentials and certificate lifecycle metadata for one device. '
            'Identified by RFC 4122 UUID or common name. Read-only.'
        ),
        category='devices',
        permission=AppPermissions.MANAGE_DEVICES,
        input_schema={
            'type': 'object',
            'properties': {
                'identifier': {'type': 'string', 'minLength': 1, 'maxLength': 128},
                **PAGING_PROPERTIES,
            },
            'required': ['identifier'],
            'additionalProperties': False,
        },
        handler=list_device_certificates,
    )
)
