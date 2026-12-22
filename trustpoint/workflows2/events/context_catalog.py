# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Reusable context variable groups for built-in Workflow 2 triggers."""

from __future__ import annotations

from typing import TYPE_CHECKING

from django.utils.translation import gettext_lazy as _

from workflows2.events.context import ContextVar

if TYPE_CHECKING:
    from collections.abc import Iterable


def ctx(*items: ContextVar) -> tuple[ContextVar, ...]:
    """Return the given context variables as a tuple."""
    return tuple(items)


def merge(*groups: Iterable[ContextVar]) -> tuple[ContextVar, ...]:
    """Merge context groups into one tuple while preserving the first occurrence.

    First occurrence wins.
    """
    out: list[ContextVar] = []
    seen: set[str] = set()

    for g in groups:
        for v in g:
            p = (v.path or '').strip()
            if not p or p in seen:
                continue
            seen.add(p)
            out.append(v)

    return tuple(out)


# --------------------------
# Common subsets
# --------------------------

DEVICE_CONTEXT = ctx(
    ContextVar(
        'event.device.id',
        'int',
        _('Device database ID.'),
        title=_('Device ID'),
        group='event.device',
        example=38,
    ),
    ContextVar(
        'event.device.uuid',
        'uuid',
        _('Device UUID.'),
        title=_('Device UUID'),
        group='event.device',
        example='550e8400-e29b-41d4-a716-446655440000',
    ),
    ContextVar(
        'event.device.common_name',
        'string',
        _('Device common name.'),
        title=_('Common name'),
        group='event.device',
        example='device-01.example.local',
    ),
    ContextVar(
        'event.device.serial_number',
        'string',
        _('Device serial number.'),
        title=_('Serial number'),
        group='event.device',
        example='ABC123456',
    ),
    ContextVar(
        'event.device.ip_address',
        'string',
        _('Device IP address.'),
        title=_('Device IP address'),
        group='event.device',
        example='192.168.1.1',
    ),
    ContextVar(
        'event.device.domain_id',
        'int',
        _('Domain ID of the device.'),
        title=_('Domain ID'),
        group='event.device',
        example=42,
    ),
)

DEVICE_UPDATE_CONTEXT = ctx(
    ContextVar(
        'event.device.before',
        'object',
        _('Tracked device values before the update.'),
        title=_('Device before'),
        group='event.device',
        example={'common_name': 'device-01', 'domain_id': 41},
    ),
    ContextVar(
        'event.device.after',
        'object',
        _('Tracked device values after the update.'),
        title=_('Device after'),
        group='event.device',
        example={'common_name': 'device-01', 'domain_id': 42},
    ),
    ContextVar(
        'event.device.changes',
        'object',
        _('Field-by-field changes emitted for the update.'),
        title=_('Device changes'),
        group='event.device',
        example={'domain_id': {'before': 41, 'after': 42}},
    ),
    ContextVar(
        'event.device.before.domain_id',
        'int',
        _('Previous device domain ID before the update.'),
        title=_('Previous domain ID'),
        group='event.device',
        example=41,
    ),
    ContextVar(
        'event.device.after.domain_id',
        'int',
        _('Device domain ID after the update.'),
        title=_('Updated domain ID'),
        group='event.device',
        example=42,
    ),
    ContextVar(
        'event.device.changes.domain_id.before',
        'int',
        _('Previous domain ID for a domain change.'),
        title=_('Changed domain before'),
        group='event.device',
        example=41,
    ),
    ContextVar(
        'event.device.changes.domain_id.after',
        'int',
        _('New domain ID for a domain change.'),
        title=_('Changed domain after'),
        group='event.device',
        example=42,
    ),
)

CERTIFICATE_CONTEXT = ctx(
    ContextVar(
        'event.certificate.id',
        'int',
        _('Certificate database ID.'),
        title=_('Certificate ID'),
        group='event.certificate',
        example=101,
    ),
    ContextVar(
        'event.certificate.common_name',
        'string',
        _('Certificate common name.'),
        title=_('Common name'),
        group='event.certificate',
        example='device-01.example.local',
    ),
    ContextVar(
        'event.certificate.serial_number',
        'string',
        _('Certificate serial number.'),
        title=_('Serial number'),
        group='event.certificate',
        example='04D2A6FF',
    ),
    ContextVar(
        'event.certificate.sha256_fingerprint',
        'string',
        _('Certificate SHA-256 fingerprint.'),
        title=_('Fingerprint'),
        group='event.certificate',
        example='A1B2C3D4...',
    ),
    ContextVar(
        'event.certificate.status',
        'string',
        _('Certificate status at the time of the event.'),
        title=_('Certificate status'),
        group='event.certificate',
        example='OK',
    ),
    ContextVar(
        'event.certificate.not_valid_before',
        'string',
        _('Certificate validity start time in ISO 8601 format.'),
        title=_('Valid from'),
        group='event.certificate',
        example='2026-03-26T10:00:00+00:00',
    ),
    ContextVar(
        'event.certificate.not_valid_after',
        'string',
        _('Certificate validity end time in ISO 8601 format.'),
        title=_('Valid until'),
        group='event.certificate',
        example='2027-03-26T10:00:00+00:00',
    ),
    ContextVar(
        'event.certificate.cert_profile',
        'string',
        _('Certificate profile used for issuance when available.'),
        title=_('Certificate profile'),
        group='event.certificate',
        example='TLS Client',
    ),
    ContextVar(
        'event.certificate.issued_credential_type',
        'string',
        _('Issued credential type when the certificate belongs to an issued credential.'),
        title=_('Issued credential type'),
        group='event.certificate',
        example='application_credential',
    ),
    ContextVar(
        'event.certificate.first_domain_credential',
        'bool',
        _('Whether this issuance is the device first domain credential.'),
        title=_('First domain credential'),
        group='event.certificate',
        example=True,
    ),
    ContextVar(
        'event.certificate.revocation_reason',
        'string',
        _('Revocation reason when the certificate was revoked.'),
        title=_('Revocation reason'),
        group='event.certificate',
        example='cessationOfOperation',
    ),
)

EST_CONTEXT = ctx(
    ContextVar(
        'event.est.operation',
        'string',
        _('EST operation name.'),
        title=_('EST operation'),
        group='event.est',
        example='simpleenroll',
    ),
    ContextVar(
        'event.est.fingerprint',
        'string',
        _('CSR fingerprint (SHA-256).'),
        title=_('CSR fingerprint'),
        group='event.est',
        example='0f2d7d8a...',
    ),
    ContextVar(
        'event.est.cert_profile',
        'string',
        _('Requested certificate profile.'),
        title=_('Certificate profile'),
        group='event.est',
        example='tls-client',
    ),
    ContextVar(
        'event.est.csr_pem',
        'string',
        _('CSR PEM payload.'),
        title=_('CSR PEM'),
        group='event.est',
    ),
)

REST_CONTEXT = ctx(
    ContextVar(
        'event.rest.operation',
        'string',
        _('REST enrollment operation name.'),
        title=_('REST operation'),
        group='event.rest',
        example='enroll',
    ),
    ContextVar(
        'event.rest.fingerprint',
        'string',
        _('CSR fingerprint (SHA-256).'),
        title=_('CSR fingerprint'),
        group='event.rest',
        example='0f2d7d8a...',
    ),
    ContextVar(
        'event.rest.cert_profile',
        'string',
        _('Requested certificate profile.'),
        title=_('Certificate profile'),
        group='event.rest',
        example='tls-client',
    ),
    ContextVar(
        'event.rest.csr_pem',
        'string',
        _('CSR PEM payload.'),
        title=_('CSR PEM'),
        group='event.rest',
    ),
)

CMP_CONTEXT = ctx(
    ContextVar(
        'event.cmp.operation',
        'string',
        _('CMP operation name.'),
        title=_('CMP operation'),
        group='event.cmp',
        example='initialization',
    ),
    ContextVar(
        'event.cmp.fingerprint',
        'string',
        _('CMP request fingerprint (SHA-256 over the raw request body).'),
        title=_('Request fingerprint'),
        group='event.cmp',
        example='0f2d7d8a...',
    ),
)

CMP_CERTREQ_CONTEXT = ctx(
    ContextVar(
        'event.cmp.cert_profile',
        'string',
        _('Requested certificate profile.'),
        title=_('Certificate profile'),
        group='event.cmp',
        example='tls-client',
    ),
)

CMP_CERTCONF_CONTEXT = ctx(
    ContextVar(
        'event.cmp.certconf_status',
        'string',
        _('CMP certConf status.'),
        title=_('certConf status'),
        group='event.cmp',
        example='accepted',
    ),
)

SOURCE_CONTEXT = ctx(
    ContextVar(
        'event.source.trustpoint',
        'bool',
        _('Event emitted trustpoint-wide.'),
        title=_('Trustpoint-wide'),
        group='event.source',
        example=True,
    ),
    ContextVar(
        'event.source.ca_id',
        'int',
        _('CA id if present.'),
        title=_('CA ID'),
        group='event.source',
        example=7,
    ),
    ContextVar(
        'event.source.domain_id',
        'int',
        _('Domain id if present.'),
        title=_('Domain ID'),
        group='event.source',
        example=42,
    ),
    ContextVar(
        'event.source.device_id',
        'string',
        _('Device id if present.'),
        title=_('Device ID'),
        group='event.source',
        example='550e8400-e29b-41d4-a716-446655440000',
    ),
)


ACTOR_CONTEXT = ctx(
    ContextVar('event.actor.id', 'int', _('Acting user ID.'), title=_('Actor ID'), group='event.actor'),
    ContextVar('event.actor.username', 'string', _('Acting username.'), title=_('Actor username'), group='event.actor'),
)

USER_CONTEXT = ctx(
    ContextVar('event.user.id', 'int', _('Target user ID.'), title=_('User ID'), group='event.user'),
    ContextVar('event.user.username', 'string', _('Target username.'), title=_('Username'), group='event.user'),
    ContextVar(
        'event.user.is_admin',
        'bool',
        _('Whether the user has administrative grants.'),
        title=_('Admin user'),
        group='event.user',
    ),
    ContextVar('event.user.role_name', 'string', _('Role name of the user.'), title=_('Role'), group='event.user'),
    ContextVar(
        'event.user.organization_name',
        'string',
        _('Organization of the user.'),
        title=_('Organization'),
        group='event.user',
    ),
)

ROLE_CONTEXT = ctx(
    ContextVar('event.role.id', 'int', _('Role ID.'), title=_('Role ID'), group='event.role'),
    ContextVar('event.role.name', 'string', _('Role name.'), title=_('Role name'), group='event.role'),
    ContextVar(
        'event.role.grants_staff',
        'bool',
        _('Whether the role grants staff access.'),
        title=_('Grants staff'),
        group='event.role',
    ),
    ContextVar(
        'event.role.grants_superuser',
        'bool',
        _('Whether the role grants superuser access.'),
        title=_('Grants superuser'),
        group='event.role',
    ),
)

ORGANIZATION_CONTEXT = ctx(
    ContextVar(
        'event.organization.id', 'int', _('Organization ID.'), title=_('Organization ID'), group='event.organization'
    ),
    ContextVar(
        'event.organization.name',
        'string',
        _('Organization name.'),
        title=_('Organization name'),
        group='event.organization',
    ),
    ContextVar(
        'event.organization.organization',
        'string',
        _('Organization O value.'),
        title=_('Organization (O)'),
        group='event.organization',
    ),
)

CA_CONTEXT = ctx(
    ContextVar('event.ca.id', 'int', _('CA ID.'), title=_('CA ID'), group='event.ca'),
    ContextVar('event.ca.unique_name', 'string', _('CA unique name.'), title=_('CA name'), group='event.ca'),
    ContextVar(
        'event.ca.ca_role', 'string', _('CA role, e.g. issuing or management.'), title=_('CA role'), group='event.ca'
    ),
)

DOMAIN_CONTEXT = ctx(
    ContextVar('event.domain.id', 'int', _('Domain ID.'), title=_('Domain ID'), group='event.domain'),
    ContextVar(
        'event.domain.unique_name', 'string', _('Domain unique name.'), title=_('Domain name'), group='event.domain'
    ),
)

TLS_CONTEXT = ctx(
    ContextVar('event.tls.id', 'int', _('TLS credential ID.'), title=_('TLS credential ID'), group='event.tls'),
    ContextVar(
        'event.tls.common_name', 'string', _('TLS certificate common name.'), title=_('Common name'), group='event.tls'
    ),
    ContextVar(
        'event.tls.not_valid_after',
        'string',
        _('TLS certificate expiry in ISO 8601 format.'),
        title=_('Valid until'),
        group='event.tls',
    ),
)

AUTH_CONTEXT = ctx(
    ContextVar('event.auth.username', 'string', _('Login username.'), title=_('Username'), group='event.auth'),
    ContextVar('event.auth.success', 'bool', _('Whether the login succeeded.'), title=_('Success'), group='event.auth'),
    ContextVar(
        'event.auth.method', 'string', _('Authentication method.'), title=_('Authentication method'), group='event.auth'
    ),
    ContextVar('event.auth.ip_address', 'string', _('Client IP address.'), title=_('Client IP'), group='event.auth'),
)

SYSTEM_CONTEXT = ctx(
    ContextVar('event.system.version', 'string', _('Trustpoint version.'), title=_('Version'), group='event.system'),
    ContextVar(
        'event.system.started_at',
        'string',
        _('Process start time in ISO 8601 format.'),
        title=_('Started at'),
        group='event.system',
    ),
)
