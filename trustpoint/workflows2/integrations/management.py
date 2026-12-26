# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Workflow 2 integration hooks for management, access and system events."""

from __future__ import annotations

import hashlib
import logging
import os
from contextlib import suppress
from typing import TYPE_CHECKING, Any

from django.apps import apps
from django.conf import settings
from django.contrib.auth.signals import user_logged_in, user_login_failed
from django.db.models.signals import post_save, pre_delete, pre_save
from django.dispatch import receiver
from django.utils import timezone

from management.models.organization import OrganizationModel
from pki.models import CaModel, CredentialModel, CrlModel, DomainModel
from pki.models.truststore import ActiveTrustpointTlsServerCredentialModel
from users.models import TrustpointUser
from workflows2.events.payloads import serialize_source
from workflows2.events.triggers import Triggers
from workflows2.services.dispatch import EventSource, WorkflowDispatchService

if TYPE_CHECKING:
    from django.contrib.auth.models import Group

logger = logging.getLogger(__name__)

_SYSTEM_STARTED_EMITTED = False


def _iso(value: Any) -> str | None:
    if value is None:
        return None
    if hasattr(value, 'isoformat'):
        result = value.isoformat()
        return result if isinstance(result, str) else str(result)
    return str(value)


def _actor(user: Any | None) -> dict[str, Any] | None:
    if user is None or not getattr(user, 'is_authenticated', False):
        return None
    return {
        'id': getattr(user, 'pk', None),
        'username': getattr(user, 'username', '') or str(user),
        'is_admin': bool(getattr(user, 'is_superuser', False) or getattr(user, 'is_staff', False)),
    }


def serialize_user(user: Any | None) -> dict[str, Any]:
    """Return a safe user payload without credentials."""
    if user is None:
        return {
            'id': None,
            'username': '',
            'email': '',
            'first_name': '',
            'last_name': '',
            'is_active': False,
            'is_admin': False,
            'role_id': None,
            'role_name': '',
            'organization_id': None,
            'organization_name': '',
        }
    role = getattr(user, 'role', None)
    organization = getattr(user, 'organization', None)
    return {
        'id': getattr(user, 'pk', None),
        'username': getattr(user, 'username', '') or '',
        'email': getattr(user, 'email', '') or '',
        'first_name': getattr(user, 'first_name', '') or '',
        'last_name': getattr(user, 'last_name', '') or '',
        'is_active': bool(getattr(user, 'is_active', False)),
        'is_admin': bool(getattr(user, 'is_superuser', False) or getattr(user, 'is_staff', False)),
        'role_id': getattr(role, 'pk', None) if role is not None else None,
        'role_name': getattr(role, 'name', '') if role is not None else '',
        'organization_id': getattr(organization, 'pk', None) if organization is not None else None,
        'organization_name': str(organization) if organization is not None else '',
    }


def serialize_role(group: Group | None) -> dict[str, Any]:
    """Return a role payload without private data."""
    if group is None:
        return {'id': None, 'name': '', 'grants_staff': False, 'grants_superuser': False, 'permissions': []}
    profile = getattr(group, 'profile', None)
    permissions = sorted(
        f'{app_label}.{codename}'
        for app_label, codename in group.permissions.values_list('content_type__app_label', 'codename')
    )
    return {
        'id': group.pk,
        'name': group.name,
        'grants_staff': bool(getattr(profile, 'grants_staff', False)),
        'grants_superuser': bool(getattr(profile, 'grants_superuser', False)),
        'permissions': permissions,
    }


def serialize_organization(organization: OrganizationModel | None) -> dict[str, Any]:
    """Return an organization payload."""
    if organization is None:
        return {'id': None, 'name': '', 'organization': '', 'organization_unit': '', 'country': ''}
    return {
        'id': organization.pk,
        'name': organization.name or '',
        'organization': organization.organization or '',
        'organization_unit': organization.organization_unit or '',
        'country': organization.country or '',
    }


def serialize_ca(ca: CaModel | None) -> dict[str, Any]:
    """Return a CA payload with a stable role label."""
    if ca is None:
        return {'id': None, 'unique_name': '', 'common_name': '', 'ca_role': '', 'ca_type': '', 'is_active': False}
    if getattr(ca, 'is_management_ca', False):
        role = 'management'
    elif getattr(ca, 'is_issuing_ca', False):
        role = 'issuing'
    else:
        role = 'keyless'
    return {
        'id': ca.pk,
        'unique_name': ca.unique_name,
        'common_name': getattr(ca, 'common_name', '') or '',
        'ca_role': role,
        'ca_type': str(getattr(ca, 'ca_type', '') or ''),
        'is_active': bool(getattr(ca, 'is_active', True)),
    }


def serialize_domain(domain: DomainModel | None) -> dict[str, Any]:
    """Return a domain payload."""
    if domain is None:
        return {'id': None, 'unique_name': '', 'issuing_ca_id': None, 'issuing_ca_name': ''}
    issuing_ca = getattr(domain, 'issuing_ca', None)
    return {
        'id': domain.pk,
        'unique_name': domain.unique_name,
        'issuing_ca_id': getattr(issuing_ca, 'pk', None),
        'issuing_ca_name': getattr(issuing_ca, 'unique_name', '') if issuing_ca is not None else '',
    }


def serialize_tls_credential(credential: CredentialModel | None, *, action: str = 'changed') -> dict[str, Any]:
    """Return a TLS credential payload without key material."""
    if credential is None:
        return {
            'id': None,
            'common_name': '',
            'serial_number': '',
            'certificate_id': None,
            'not_valid_after': None,
            'action': action,
            'is_active': False,
        }
    certificate = getattr(credential, 'certificate', None)
    return {
        'id': credential.pk,
        'common_name': getattr(certificate, 'common_name', '') if certificate is not None else '',
        'serial_number': getattr(certificate, 'serial_number', '') if certificate is not None else '',
        'certificate_id': getattr(certificate, 'pk', None) if certificate is not None else None,
        'not_valid_after': _iso(getattr(certificate, 'not_valid_after', None)) if certificate is not None else None,
        'action': action,
        'is_active': ActiveTrustpointTlsServerCredentialModel.objects.filter(credential_id=credential.pk).exists(),
    }


def _emit(on: str, event: dict[str, Any], source: EventSource, *, idempotency_key: str | None = None) -> None:
    event.setdefault('source', serialize_source(source))
    try:
        WorkflowDispatchService().emit_event(
            on=on,
            event=event,
            source=source,
            idempotency_key=idempotency_key,
        )
    except Exception:
        logger.exception('Could not emit Workflow 2 event %s', on)


def emit_settings_toggle(section: str, *, enabled: bool, actor: Any | None = None) -> None:
    """Emit a settings activation/deactivation event for one subsystem."""
    on = {
        ('mcp', True): Triggers.SETTINGS_MCP_ACTIVATED,
        ('mcp', False): Triggers.SETTINGS_MCP_DEACTIVATED,
        ('metrics', True): Triggers.SETTINGS_METRICS_ACTIVATED,
        ('metrics', False): Triggers.SETTINGS_METRICS_DEACTIVATED,
        ('notifications', True): Triggers.SETTINGS_NOTIFICATIONS_ACTIVATED,
        ('notifications', False): Triggers.SETTINGS_NOTIFICATIONS_DEACTIVATED,
    }[(section, bool(enabled))]
    source = EventSource(trustpoint=True)
    _emit(on, {'settings': {'section': section, 'enabled': bool(enabled)}, 'actor': _actor(actor)}, source)


def emit_security_changed(
    *,
    previous_mode: Any,
    new_mode: Any,
    changed_fields: list[str],
    actor: Any | None = None,
) -> None:
    """Emit a security event for mode or individual security setting changes."""
    source = EventSource(trustpoint=True)
    _emit(
        Triggers.SETTINGS_SECURITY_CHANGED,
        {
            'security': {
                'previous_mode': str(previous_mode or ''),
                'new_mode': str(new_mode or ''),
                'changed_fields': sorted(changed_fields),
            },
            'actor': _actor(actor),
        },
        source,
    )


def emit_user_authentication_changed(section: str, changed_fields: list[str], actor: Any | None = None) -> None:
    """Emit a user-authentication settings change event."""
    source = EventSource(trustpoint=True)
    _emit(
        Triggers.USER_AUTHENTICATION_CHANGED,
        {
            'authentication': {'section': section, 'changed_fields': sorted(changed_fields)},
            'actor': _actor(actor),
        },
        source,
    )


def emit_role_event(
    action: str, role: Group, actor: Any | None = None, *, snapshot: dict[str, Any] | None = None
) -> None:
    """Emit a role lifecycle event for the given role."""
    on = {
        'created': Triggers.ROLE_CREATED,
        'updated': Triggers.ROLE_UPDATED,
        'deleted': Triggers.ROLE_DELETED,
    }[action]
    source = EventSource(trustpoint=False, role_id=role.pk)
    _emit(on, {'role': snapshot if snapshot is not None else serialize_role(role), 'actor': _actor(actor)}, source)


def emit_crl_expired(ca: CaModel, crl: CrlModel) -> None:
    """Emit ca.crl_expired once per expired active CRL."""
    source = EventSource(trustpoint=False, ca_id=ca.pk)
    _emit(
        Triggers.CA_CRL_EXPIRED,
        {
            'ca': serialize_ca(ca),
            'crl': {
                'id': crl.pk,
                'crl_number': crl.crl_number,
                'this_update': _iso(crl.this_update),
                'next_update': _iso(crl.next_update),
            },
        },
        source,
        idempotency_key=f'ca.crl_expired:{crl.pk}:{_iso(crl.next_update)}',
    )


def emit_tls_expired(credential: CredentialModel) -> None:
    """Emit tls.expired once per credential validity period."""
    certificate = getattr(credential, 'certificate', None)
    source = EventSource(trustpoint=False, tls_id=credential.pk)
    _emit(
        Triggers.TLS_EXPIRED,
        {'tls': serialize_tls_credential(credential, action='expired')},
        source,
        idempotency_key=f'tls.expired:{credential.pk}:{_iso(getattr(certificate, "not_valid_after", None))}',
    )


def _emit_user_event(on: str, user: Any, actor: Any | None = None) -> None:
    source = EventSource(trustpoint=False, user_id=getattr(user, 'pk', None))
    _emit(on, {'user': serialize_user(user), 'actor': _actor(actor)}, source)


def _request_auth_method(request: Any | None) -> str:
    path = getattr(request, 'path', '') if request is not None else ''
    if path.startswith('/api/token'):
        return 'api_token'
    if path.startswith('/users/oidc'):
        return 'oidc'
    if path.startswith('/mcp'):
        return 'mcp_oauth'
    return 'web'


def emit_login_succeeded(user: Any, *, request: Any | None = None, method: str | None = None) -> None:
    """Emit auth.login_succeeded for any human login or token issuance path."""
    source = EventSource(trustpoint=False, user_id=getattr(user, 'pk', None))
    data = {
        'user': serialize_user(user),
        'auth': {
            'username': getattr(user, 'username', '') or '',
            'success': True,
            'method': method or _request_auth_method(request),
            'ip_address': request.META.get('REMOTE_ADDR', '') if request is not None else '',
        },
        'actor': _actor(user),
    }
    _emit(Triggers.AUTH_LOGIN_SUCCEEDED, data, source)


def emit_login_failed(
    *,
    username: str = '',
    user: Any | None = None,
    request: Any | None = None,
    method: str | None = None,
) -> None:
    """Emit auth.login_failed without leaking credentials."""
    user_data = serialize_user(user)
    user_data['username'] = username or user_data['username']
    source = EventSource(trustpoint=user is None, user_id=getattr(user, 'pk', None))
    data = {
        'user': user_data,
        'auth': {
            'username': username,
            'success': False,
            'method': method or _request_auth_method(request),
            'ip_address': request.META.get('REMOTE_ADDR', '') if request is not None else '',
        },
        'actor': _actor(user),
    }
    _emit(Triggers.AUTH_LOGIN_FAILED, data, source)


# ---------------------------------------------------------------------------
# Model lifecycle signals
# ---------------------------------------------------------------------------

_USER_TRACKED_FIELDS = (
    'username',
    'email',
    'first_name',
    'last_name',
    'is_active',
    'role_id',
    'organization_id',
    'password',
    'oidc_subject',
    'oidc_issuer',
    'must_change_password',
    'language',
    'timezone',
)


_USER_TRACKED_UPDATE_FIELDS = frozenset(_USER_TRACKED_FIELDS) | frozenset({'role', 'organization'})


def _user_snapshot(user: TrustpointUser) -> dict[str, Any]:
    snapshot = {field: getattr(user, field) for field in _USER_TRACKED_FIELDS}
    if snapshot.get('password'):
        snapshot['password'] = hashlib.sha256(str(snapshot['password']).encode()).hexdigest()
    return snapshot


@receiver(pre_save, sender=TrustpointUser)
def _cache_user_snapshot(
    sender: Any,  # noqa: ARG001
    instance: TrustpointUser,
    update_fields: Any = None,
    **_kwargs: Any,
) -> None:
    if update_fields is not None and not (set(update_fields) & _USER_TRACKED_UPDATE_FIELDS):
        instance.workflow2_before_user = None  # type: ignore[attr-defined]
        instance.workflow2_skip_update = True  # type: ignore[attr-defined]
        return
    instance.workflow2_skip_update = False  # type: ignore[attr-defined]
    if not instance.pk:
        instance.workflow2_before_user = None  # type: ignore[attr-defined]
        return
    with suppress(TrustpointUser.DoesNotExist):
        instance.workflow2_before_user = _user_snapshot(TrustpointUser.objects.get(pk=instance.pk))  # type: ignore[attr-defined]


@receiver(post_save, sender=TrustpointUser)
def _on_user_saved(sender: Any, instance: TrustpointUser, *, created: bool, **_kwargs: Any) -> None:  # noqa: ARG001
    if created:
        _emit_user_event(Triggers.USER_CREATED, instance)
        return
    if getattr(instance, 'workflow2_skip_update', False):
        return
    before = getattr(instance, 'workflow2_before_user', None)
    after = _user_snapshot(instance)
    changed = [field for field in _USER_TRACKED_FIELDS if before is None or before.get(field) != after.get(field)]
    if not changed:
        return
    payload = {'user': serialize_user(instance), 'changed_fields': changed, 'actor': None}
    source = EventSource(trustpoint=False, user_id=instance.pk)
    _emit(Triggers.USER_UPDATED, payload, source)


@receiver(pre_delete, sender=TrustpointUser)
def _on_user_deleted(sender: Any, instance: TrustpointUser, **_kwargs: Any) -> None:  # noqa: ARG001
    _emit_user_event(Triggers.USER_DELETED, instance)


@receiver(post_save, sender=DomainModel)
def _on_domain_created(sender: Any, instance: DomainModel, *, created: bool, **_kwargs: Any) -> None:  # noqa: ARG001
    if not created:
        return
    source = EventSource(trustpoint=False, domain_id=instance.pk)
    _emit(Triggers.DOMAIN_CREATED, {'domain': serialize_domain(instance), 'actor': None}, source)


@receiver(post_save, sender=CaModel)
def _on_ca_created(sender: Any, instance: CaModel, *, created: bool, **_kwargs: Any) -> None:  # noqa: ARG001
    if not created:
        return
    source = EventSource(trustpoint=False, ca_id=instance.pk)
    _emit(Triggers.CA_CREATED, {'ca': serialize_ca(instance), 'actor': None}, source)


_ORG_TRACKED_FIELDS = ('name', 'organization', 'organization_unit', 'country', 'state', 'locality')


def _org_snapshot(organization: OrganizationModel) -> dict[str, Any]:
    return {field: getattr(organization, field) for field in _ORG_TRACKED_FIELDS}


@receiver(pre_save, sender=OrganizationModel)
def _cache_org_snapshot(sender: Any, instance: OrganizationModel, **_kwargs: Any) -> None:  # noqa: ARG001
    if not instance.pk:
        instance.workflow2_before_org = None  # type: ignore[attr-defined]
        return
    with suppress(OrganizationModel.DoesNotExist):
        instance.workflow2_before_org = _org_snapshot(OrganizationModel.objects.get(pk=instance.pk))  # type: ignore[attr-defined]


@receiver(post_save, sender=OrganizationModel)
def _on_org_saved(sender: Any, instance: OrganizationModel, *, created: bool, **_kwargs: Any) -> None:  # noqa: ARG001
    source = EventSource(trustpoint=False, organization_id=instance.pk)
    if created:
        _emit(Triggers.ORGANIZATION_CREATED, {'organization': serialize_organization(instance), 'actor': None}, source)
        return
    before = getattr(instance, 'workflow2_before_org', None)
    after = _org_snapshot(instance)
    if before is None or before == after:
        return
    _emit(
        Triggers.ORGANIZATION_UPDATED,
        {
            'organization': serialize_organization(instance),
            'changed_fields': [field for field in _ORG_TRACKED_FIELDS if before.get(field) != after.get(field)],
            'actor': None,
        },
        source,
    )


@receiver(pre_delete, sender=OrganizationModel)
def _on_org_deleted(sender: Any, instance: OrganizationModel, **_kwargs: Any) -> None:  # noqa: ARG001
    source = EventSource(trustpoint=False, organization_id=instance.pk)
    _emit(Triggers.ORGANIZATION_DELETED, {'organization': serialize_organization(instance), 'actor': None}, source)


@receiver(pre_save, sender=CredentialModel)
def _track_tls_certificate(
    sender: type[CredentialModel], instance: Any, update_fields: frozenset[str] | None, **_kwargs: Any
) -> None:
    """Track certificate changes separately from unrelated updates and pending keys."""
    if instance.credential_type != CredentialModel.CredentialTypeChoice.TRUSTPOINT_TLS_SERVER:
        return
    instance.workflow2_tls_changed = (
        instance.pk is not None
        and (update_fields is None or bool({'certificate', 'certificate_id'} & update_fields))
        and sender.objects.filter(pk=instance.pk).exclude(certificate_id=instance.certificate_id).exists()
    )


@receiver(post_save, sender=CredentialModel)
def _on_tls_credential_saved(sender: Any, instance: CredentialModel, *, created: bool, **_kwargs: Any) -> None:  # noqa: ARG001
    if instance.credential_type != CredentialModel.CredentialTypeChoice.TRUSTPOINT_TLS_SERVER:
        return
    if instance.certificate_id is None:
        return
    if not created and not getattr(instance, 'workflow2_tls_changed', False):
        return
    source = EventSource(trustpoint=False, tls_id=instance.pk)
    action = 'created' if created else 'changed'
    _emit(Triggers.TLS_CHANGED, {'tls': serialize_tls_credential(instance, action=action)}, source)


@receiver(pre_delete, sender=CredentialModel)
def _on_tls_credential_deleted(sender: Any, instance: CredentialModel, **_kwargs: Any) -> None:  # noqa: ARG001
    if instance.credential_type != CredentialModel.CredentialTypeChoice.TRUSTPOINT_TLS_SERVER:
        return
    if instance.certificate_id is None:
        return
    source = EventSource(trustpoint=False, tls_id=instance.pk)
    _emit(Triggers.TLS_CHANGED, {'tls': serialize_tls_credential(instance, action='deleted')}, source)


@receiver(post_save, sender=ActiveTrustpointTlsServerCredentialModel)
def _on_active_tls_saved(
    sender: Any,  # noqa: ARG001
    instance: ActiveTrustpointTlsServerCredentialModel,
    *,
    created: bool,
    **_kwargs: Any,
) -> None:
    credential = instance.credential
    if credential is None:
        return
    source = EventSource(trustpoint=False, tls_id=credential.pk)
    action = 'activated' if not created else 'active_set'
    _emit(Triggers.TLS_CHANGED, {'tls': serialize_tls_credential(credential, action=action)}, source)


# ---------------------------------------------------------------------------
# Login events and process startup
# ---------------------------------------------------------------------------


@receiver(user_logged_in)
def _on_user_logged_in(sender: Any, request: Any, user: Any, **_kwargs: Any) -> None:  # noqa: ARG001
    emit_login_succeeded(user, request=request)


@receiver(user_login_failed)
def _on_user_login_failed(sender: Any, credentials: dict[str, Any], request: Any = None, **_kwargs: Any) -> None:  # noqa: ARG001
    username = str(credentials.get('username') or '').strip()
    user = TrustpointUser.objects.filter(username=username).first() if username else None
    emit_login_failed(username=username, user=user, request=request)


def emit_system_started_once(*, process: str = 'web') -> None:
    """Emit system.started once at process startup."""
    global _SYSTEM_STARTED_EMITTED  # noqa: PLW0603
    if _SYSTEM_STARTED_EMITTED:
        return
    _SYSTEM_STARTED_EMITTED = True
    if not apps.ready:
        return
    source = EventSource(trustpoint=True)
    now = timezone.now()
    _emit(
        Triggers.SYSTEM_STARTED,
        {
            'system': {
                'version': str(getattr(settings, 'APP_VERSION', '')),
                'started_at': now.isoformat(),
                'pid': os.getpid(),
                'process': process,
            }
        },
        source,
        idempotency_key=f'system.started:{process}:{os.getpid()}:{_iso(now)}',
    )
