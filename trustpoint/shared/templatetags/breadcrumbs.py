# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Automatic breadcrumb trail derived from the resolved URL and a route table."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, NamedTuple

from django import template
from django.urls import NoReverseMatch, reverse
from django.utils.translation import gettext as _

if TYPE_CHECKING:
    from collections.abc import Callable

register = template.Library()


class Crumb(NamedTuple):
    """A breadcrumb entry; url is None for the current page."""

    label: str
    url: str | None


def _url(route: str) -> str | None:
    try:
        return reverse(route)
    except NoReverseMatch:
        return None


# Current-page labels for routes where the URL name alone is not clear.
_PAGE_LABELS: dict[str, str] = {
    'pki:cas': 'CA hierarchy',
    'pki:domains-add': 'Add',
    'pki:domains-config': 'Configuration',
    'pki:domains-detail': 'Details',
    'pki:domains-delete_confirm': 'Delete',
    'pki:issuing_cas-add-role_select': 'Add',
    'pki:issuing_cas-detail': 'Details',
    'pki:issuing_cas-config': 'Configuration',
    'pki:issued_certificates': 'Issued certificates',
    'pki:domain-issued_certificates': 'Issued certificates',
    'pki:certificate-detail': 'Details',
    'pki:crl-detail': 'Details',
    'pki:truststore-detail': 'Details',
    'pki:cert_profiles-details': 'Configuration',
    'pki:cert_profiles-issuance': 'Issuance',
    'pki:owner_credentials-details': 'Details',
    'devices:devices_create': 'Add',
    'devices:devices_new_onboarding': 'Add onboarding',
    'devices:devices_certificate_lifecycle_management': 'Certificate lifecycle',
    'devices:devices_change_secret': 'Change secret',
    'devices:zero_touch_credentials-details': 'Details',
    'devices:zero_touch_credentials-add': 'Add',
    'devices:zero_touch_credentials-clm': 'Certificate lifecycle',
    'devices:zero_touch_credentials-onboarding-setup': 'Onboarding setup',
    'management:user_configure': 'Configure user',
    'management:user_details': 'User details',
    'management:add_user': 'Add user',
    'management:change_role': 'Change role',
    'management:add_role': 'Add role',
    'management:edit_role': 'Edit role',
    'management:add_organization': 'Add organization',
    'management:edit_organization': 'Edit organization',
    'management:service_account_create': 'Create',
    'management:service_account_detail': 'Details',
    'management:traceability_credential_detail': 'Details',
    'management:traceability_credential_create': 'Create',
    'management:audit-log-export': 'Export',
    'management:audit-log-signing': 'Signing',
    'management:audit-log-forwarding': 'Forwarding',
    'management:audit-log-verify': 'Verify',
    'management:logging-files-details': 'Log file details',
    'workflows2:definitions_new': 'New definition',
    'workflows2:definitions_edit': 'Edit definition',
    'workflows2:runs-detail': 'Run details',
    'workflows2:approvals-detail': 'Approval details',
    'workflows2:instances-detail': 'Instance details',
    'signer:signer-config': 'Configuration',
    'signer:signer-signed_messages': 'Signed messages',
    'signer:sign_hash': 'Sign hash',
    'discovery:device_detail': 'Device details',
    'discovery:port_config': 'Port configuration',
    'agents:profiles-config': 'Configuration',
    'agents:profiles-create': 'Create',
    'agents:assigned-profiles-list': 'Assigned profiles',
    'users:profile': 'Profile',
    'users:profile_details': 'Profile details',
    'users:profile_role': 'Role',
    'users:profile_password': 'Password',
    'users:profile_delete': 'Delete account',
    'users:profile_reset_otp': 'Reset OTP',
    'users:profile_certificate_authentication': 'Certificate authentication',
}

SectionSpec = tuple[str | tuple[str, ...], str, str, tuple[str, ...]]

_PKI_SECTIONS: tuple[SectionSpec, ...] = (
    ('truststore', 'Truststores', 'pki:truststores', ('truststores',)),
    ('cert_profiles', 'Certificate profiles', 'pki:cert_profiles', ('cert_profiles',)),
    ('certificate', 'Certificates', 'pki:certificates', ('certificates',)),
    ('crl', 'CRLs', 'pki:crls', ('crls',)),
    ('issuing_ca', 'Issuing CAs', 'pki:issuing_cas', ('issuing_cas',)),
    ('cas', 'Issuing CAs', 'pki:issuing_cas', ()),
    ('keyless_cas', 'Issuing CAs', 'pki:issuing_cas', ()),
    ('owner_credentials', 'Owner credentials', 'pki:owner_credentials', ('owner_credentials',)),
    ('domain', 'Domains', 'pki:domains', ('domains',)),
    ('devid_registration', 'Domains', 'pki:domains', ()),
    ('help_onboarding', 'Domains', 'pki:domains', ()),
)

_MANAGEMENT_SECTIONS: tuple[SectionSpec, ...] = (
    ('settings', 'Settings', 'management:settings', ('settings',)),
    ('logging', 'Logging', 'management:logging-files', ('logging-files',)),
    ('notification', 'Notifications', 'management:notifications', ('notifications',)),
    ('tls', 'TLS server credential', 'management:tls', ('tls',)),
    ('backup', 'Backups', 'management:backups', ('backups',)),
    ('backend_configuration', 'Backend configuration', 'management:backend_configuration', ('backend_configuration',)),
    (
        ('password_policy', 'oidc_authentication', 'certificate_authentication', 'user_authentication'),
        'User authentication',
        'management:user_authentication',
        ('user_authentication',),
    ),
    (
        (
            'user_management',
            'add_user',
            'delete_user',
            'configure_user',
            'change_role',
            'change_password',
            'reset_otp',
            'enable_user',
            'revoke_oidc_sessions',
        ),
        'Users',
        'management:user_management',
        ('user_management',),
    ),
    (
        ('role_management', 'add_role', 'edit_role', 'delete_role'),
        'Roles',
        'management:role_management',
        ('role_management',),
    ),
    ('organization', 'Organization', 'management:organization', ('organization',)),
    ('service_account', 'Service accounts', 'management:service_account_list', ('service_account_list',)),
    ('audit_log', 'Audit log', 'management:audit-log', ('audit-log',)),
    (
        'traceability',
        'Traceability credentials',
        'management:traceability_credentials',
        ('traceability_credentials',),
    ),
    ('help', 'Help', 'management:help', ('help',)),
)

_TOP_LEVEL: dict[str, tuple[str, str, str]] = {
    'signer': ('Signer', 'signer:signer_list', 'signer_list'),
    'discovery': ('Discovery', 'discovery:device_list', 'device_list'),
    'agents': ('Agent profiles', 'agents:profiles-list', 'profiles-list'),
    'users': ('Profile', 'users:profile', 'profile'),
}


def _match_section(
    route: str,
    sections: tuple[SectionSpec, ...],
) -> tuple[str, str, bool] | None:
    for prefix, label, target, list_routes in sections:
        if route.startswith(prefix):
            return label, target, route in list_routes
    return None


def _fallback_label(route: str) -> str:
    words = route.replace('_', '-').split('-')
    return ' '.join(words[:4]).strip().capitalize() or str(_('Details'))


def _finish(
    route: str,
    label: str | None,
    base: list[Crumb],
    section: tuple[str, str] | None,
    *,
    is_list: bool,
) -> list[Crumb]:
    section_label = _(section[0]) if section else ''
    current = label or (section_label if is_list else None) or _fallback_label(route)
    crumbs = list(base)
    if not is_list and section:
        url = _url(section[1])
        if url:
            crumbs.append(Crumb(section_label, url))
    crumbs.append(Crumb(current, None))
    return crumbs


def _pki_crumbs(route: str, label: str | None, _key: str) -> list[Crumb]:
    matched = _match_section(route, _PKI_SECTIONS)
    if not matched:
        return _finish(route, label, [], None, is_list=False)
    section, target, is_list = matched
    if route == 'issuing_cas':
        return [Crumb(_('Issuing CAs'), None)]
    if route == 'cas':
        crumbs: list[Crumb] = []
        url = _url('pki:issuing_cas')
        if url:
            crumbs.append(Crumb(_('Issuing CAs'), url))
        crumbs.append(Crumb(label or _('CA hierarchy'), None))
        return crumbs
    return _finish(route, label, [], (section, target), is_list=is_list)


def _devices_crumbs(route: str, label: str | None, _key: str) -> list[Crumb]:
    if route == 'devices':
        return [Crumb(_('Devices'), None)]
    if not route.startswith(('zero_touch', 'agents')):
        return _finish(route, label, [], ('Devices', 'devices:devices'), is_list=False)
    devices_url = _url('devices:devices')
    base = [Crumb(_('Devices'), devices_url)] if devices_url else []
    if route.startswith('zero_touch'):
        return _finish(
            route,
            label,
            base,
            ('Zero-Touch Onboarding', 'devices:zero_touch_credentials'),
            is_list=route == 'zero_touch_credentials',
        )
    return _finish(route, label, base, ('Agents', 'devices:agents'), is_list=route == 'agents')


def _management_crumbs(route: str, label: str | None, _key: str) -> list[Crumb]:
    management_url = _url('home:management')
    if route == 'index':
        return [Crumb(_('Management'), None)]
    base = [Crumb(_('Management'), management_url)] if management_url else []
    matched = _match_section(route, _MANAGEMENT_SECTIONS)
    if not matched:
        return _finish(route, label, base[:-1], ('Management', 'home:management'), is_list=True)
    section, target, is_list = matched
    if route.startswith('settings-'):
        return _finish(route, label or _('Settings'), base, ('Settings', 'management:settings'), is_list=True)
    return _finish(route, label, base, (section, target), is_list=is_list)


def _workflows_crumbs(route: str, label: str | None, _key: str) -> list[Crumb]:
    workflows_url = _url('home:workflows')
    base = [Crumb(_('Workflows'), workflows_url)] if workflows_url else []
    if route.startswith(('waiting', 'approvals')):
        is_list = route in {'waiting-list', 'approvals-list'}
        return _finish(route, label, base, ('Waiting', 'workflows2:waiting-list'), is_list=is_list)
    if route.startswith(('runs', 'instances')):
        is_list = route == 'runs-list'
        return _finish(route, label, base, ('Runs', 'workflows2:runs-list'), is_list=is_list)
    is_list = route == 'definitions_list'
    return _finish(route, label, base, ('Definitions', 'workflows2:definitions_list'), is_list=is_list)


def _home_crumbs(route: str, label: str | None, _key: str) -> list[Crumb]:
    if route == 'overview':
        return []
    return _finish(route, label, [], ('Dashboard', 'home:dashboard'), is_list=route == 'dashboard')


def _top_level_crumbs(route: str, label: str | None, key: str) -> list[Crumb]:
    namespace = key.split(':', 1)[0]
    entry = _TOP_LEVEL.get(namespace)
    if entry is None:
        return [Crumb(label or _fallback_label(route), None)]
    section, target, list_route = entry
    return _finish(route, label, [], (section, target), is_list=route == list_route)


_BUILDERS: dict[str, Callable[[str, str | None, str], list[Crumb]]] = {
    'pki': _pki_crumbs,
    'devices': _devices_crumbs,
    'management': _management_crumbs,
    'workflows2': _workflows_crumbs,
    'home': _home_crumbs,
}


@register.inclusion_tag('includes/breadcrumbs.html', takes_context=True)
def breadcrumb_trail(context: dict[str, Any]) -> dict[str, list[Crumb]]:
    """Render breadcrumb ancestors and the current page after the Overview root."""
    request = context.get('request')
    match = getattr(request, 'resolver_match', None)
    if match is None:
        return {'crumbs': []}
    namespace = match.namespace or ''
    route = match.url_name or ''
    if not route or (namespace == 'home' and route == 'index'):
        return {'crumbs': []}
    key = f'{namespace}:{route}' if namespace else route
    raw_label = _PAGE_LABELS.get(key)
    label = _(raw_label) if raw_label else None
    builder = _BUILDERS.get(namespace, _top_level_crumbs)
    return {'crumbs': builder(route, label, key)}
