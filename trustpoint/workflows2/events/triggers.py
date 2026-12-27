# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Canonical trigger identifiers used by Workflow 2."""

from __future__ import annotations

from dataclasses import dataclass
from typing import ClassVar


@dataclass(frozen=True)
class Triggers:
    """Canonical trigger keys for workflows2.

    Use these everywhere instead of string literals.
    """

    DEVICE_CREATED: ClassVar[str] = 'device.created'
    DEVICE_UPDATED: ClassVar[str] = 'device.updated'
    DEVICE_DELETED: ClassVar[str] = 'device.deleted'
    CERTIFICATE_ISSUED: ClassVar[str] = 'certificate.issued'
    CERTIFICATE_REVOKED: ClassVar[str] = 'certificate.revoked'
    CERTIFICATE_EXPIRING: ClassVar[str] = 'certificate.expiring'
    CMP_INITIALIZATION: ClassVar[str] = 'cmp.initialization'
    CMP_CERTIFICATION: ClassVar[str] = 'cmp.certification'
    CMP_KEYUPDATE: ClassVar[str] = 'cmp.keyupdate'
    CMP_CERTCONF: ClassVar[str] = 'cmp.certconf'
    EST_SIMPLEENROLL: ClassVar[str] = 'est.simpleenroll'
    EST_SIMPLEREENROLL: ClassVar[str] = 'est.simplereenroll'
    REST_ENROLL: ClassVar[str] = 'rest.enroll'
    REST_REENROLL: ClassVar[str] = 'rest.reenroll'
    CA_CRL_EXPIRED: ClassVar[str] = 'ca.crl_expired'
    CA_CREATED: ClassVar[str] = 'ca.created'
    DOMAIN_CREATED: ClassVar[str] = 'domain.created'
    SETTINGS_MCP_ACTIVATED: ClassVar[str] = 'settings.mcp_activated'
    SETTINGS_MCP_DEACTIVATED: ClassVar[str] = 'settings.mcp_deactivated'
    SETTINGS_METRICS_ACTIVATED: ClassVar[str] = 'settings.metrics_activated'
    SETTINGS_METRICS_DEACTIVATED: ClassVar[str] = 'settings.metrics_deactivated'
    SETTINGS_NOTIFICATIONS_ACTIVATED: ClassVar[str] = 'settings.notifications_activated'
    SETTINGS_NOTIFICATIONS_DEACTIVATED: ClassVar[str] = 'settings.notifications_deactivated'
    SETTINGS_SECURITY_CHANGED: ClassVar[str] = 'settings.security_changed'
    TLS_CHANGED: ClassVar[str] = 'tls.changed'
    TLS_EXPIRED: ClassVar[str] = 'tls.expired'
    USER_AUTHENTICATION_CHANGED: ClassVar[str] = 'user_authentication.changed'
    USER_CREATED: ClassVar[str] = 'user.created'
    USER_UPDATED: ClassVar[str] = 'user.updated'
    USER_DELETED: ClassVar[str] = 'user.deleted'
    ROLE_CREATED: ClassVar[str] = 'role.created'
    ROLE_UPDATED: ClassVar[str] = 'role.updated'
    ROLE_DELETED: ClassVar[str] = 'role.deleted'
    ORGANIZATION_CREATED: ClassVar[str] = 'organization.created'
    ORGANIZATION_UPDATED: ClassVar[str] = 'organization.updated'
    ORGANIZATION_DELETED: ClassVar[str] = 'organization.deleted'
    SYSTEM_STARTED: ClassVar[str] = 'system.started'
    AUTH_LOGIN_SUCCEEDED: ClassVar[str] = 'auth.login_succeeded'
    AUTH_LOGIN_FAILED: ClassVar[str] = 'auth.login_failed'

    ENROLLMENT: ClassVar[frozenset[str]] = frozenset(
        {
            CMP_INITIALIZATION,
            CMP_CERTIFICATION,
            CMP_KEYUPDATE,
            EST_SIMPLEENROLL,
            EST_SIMPLEREENROLL,
            REST_ENROLL,
            REST_REENROLL,
        }
    )
