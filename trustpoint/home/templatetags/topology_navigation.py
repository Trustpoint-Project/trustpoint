# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Shared, permission-filtered destinations for the overview and table selector."""

from __future__ import annotations

from typing import TYPE_CHECKING

from django import template
from django.utils.translation import gettext as _

from pki.views.certificates import CanViewCertificates
from users.permissions import AppPermissions as Perm

if TYPE_CHECKING:
    from django.http import HttpRequest

register = template.Library()


@register.simple_tag
def topology_navigation(request: HttpRequest) -> dict[str, dict[str, str]]:
    """Return only destinations the signed-in user can open, in menu order."""
    allowed = request.user.has_perm
    sections: dict[str, dict[str, str]] = {}

    def add(section: str, route: str, title: str, *permissions: str) -> None:
        if any(allowed(permission) for permission in permissions):
            sections.setdefault(section, {})[route] = title

    add('inventory', 'pki:cas', _('Certificate Authorities'), Perm.MANAGE_CAS)
    add('inventory', 'pki:domains', _('Domains'), Perm.MANAGE_DOMAINS)
    add('inventory', 'devices:devices', _('Devices'), Perm.MANAGE_DEVICES)
    add('catalogs', 'pki:certificates', _('Certificates'), *CanViewCertificates.VIEW_PERMISSIONS)
    add('catalogs', 'pki:crls', _('CRLs'), Perm.MANAGE_CAS)
    add('catalogs', 'pki:truststores', _('Truststores'), Perm.MANAGE_TRUSTSTORES)
    add('catalogs', 'pki:cert_profiles', _('Certificate profiles'), Perm.MANAGE_CERTIFICATE_PROFILES)
    add('catalogs', 'devices:zero_touch_credentials', _('Zero-Touch Onboarding'), Perm.MANAGE_DEVICES)
    add('workflows', 'workflows2:definitions_list', _('Definitions'), Perm.MANAGE_WORKFLOWS)
    add('workflows', 'workflows2:runs-list', _('Runs'), Perm.MANAGE_WORKFLOWS)
    add('workflows', 'workflows2:waiting-list', _('Waiting'), Perm.MANAGE_WORKFLOWS, Perm.APPROVE_WORKFLOWS)
    add('tools', 'discovery:device_list', _('Discovery'), Perm.MANAGE_CERTIFICATE_DISCOVERY)
    add('tools', 'signer:signer_list', _('Signer'), Perm.MANAGE_SIGNER)
    add('tools', 'devices:agents', _('Agents'), Perm.MANAGE_DEVICES)
    add(
        'system',
        'management:settings',
        _('Settings'),
        Perm.MANAGE_SYSTEM_CONFIGURATION,
        Perm.MANAGE_SECURITY_CONFIGURATION,
    )
    add('system', 'management:organization', _('Organization'), Perm.MANAGE_ORGANIZATIONS)
    add('system', 'management:backend_configuration', _('Backend configuration'), Perm.MANAGE_CRYPTO_BACKENDS)
    add('system', 'management:tls', _('TLS server credential'), Perm.MANAGE_TLS_WEBSERVER_CONFIGURATION)
    add('system', 'management:backups', _('Backups'), Perm.MANAGE_BACKUPS)
    add(
        'system',
        'management:traceability_credentials',
        _('Traceability credentials'),
        Perm.MANAGE_TRACEABILITY_CREDENTIALS,
    )
    add('access', 'management:user_management', _('Users'), Perm.MANAGE_USERS)
    add('access', 'management:role_management', _('Roles'), Perm.MANAGE_ROLES)
    add('access', 'management:service_account_list', _('Service accounts'), Perm.MANAGE_SERVICE_ACCOUNTS)
    add('access', 'management:user_authentication', _('User authentication'), Perm.MANAGE_SECURITY_CONFIGURATION)
    add('monitoring', 'management:notifications', _('Notifications'), Perm.MANAGE_NOTIFICATIONS)
    add('monitoring', 'management:logging-files', _('Logging'), Perm.VIEW_SYSTEM_LOGS)
    add('monitoring', 'management:audit-log', _('Audit log'), Perm.VIEW_AUDIT_LOG)
    return sections


@register.filter
def table_destinations(nav: dict[str, dict[str, str]]) -> dict[str, str]:
    """Collect list pages in fallback order, excluding configuration pages."""
    return {
        route: label
        for section, links in nav.items()
        for route, label in links.items()
        if section != 'system' and route != 'management:user_authentication'
    }


@register.filter
def first_table(tables: dict[str, str]) -> str:
    """Select the first permitted global table in the ordered mapping."""
    return next(iter(tables))


@register.filter
def summary_for[T](summaries: dict[int, T], pk: int) -> T | None:
    """Look up a visible record's batched health summary."""
    return summaries.get(pk) if summaries else None
