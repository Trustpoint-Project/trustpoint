# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Audit entries for federated administrator authentication."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from management.models import AuditLog

from . import oidc

if TYPE_CHECKING:
    from django.contrib.auth.models import AnonymousUser, Group

    from management.models import OidcAuthenticationConfig
    from users.models import TrustpointUser

MAX_DETAIL_LENGTH = 255


def _user_label(user: TrustpointUser) -> str:
    """Return a stable human-readable audit target for a user."""
    return f'User: {user.get_username()}'


def _config_label(config: OidcAuthenticationConfig) -> str:
    """Return a stable human-readable audit target for the provider configuration."""
    return _bounded(f'Single sign-on: {config.issuer}')


def _bounded(value: object) -> str:
    """Keep free-text audit details bounded."""
    return str(value)[:MAX_DETAIL_LENGTH]


def record_sign_in_succeeded(
    *,
    user: TrustpointUser,
    config: OidcAuthenticationConfig,
    claims: dict[str, Any],
    role: Group | None,
) -> None:
    """Record a successful federated sign-in and the role it granted for the session."""
    effective_role = role.name if role is not None else user.role.name
    details: dict[str, object] = {
        'event': 'oidc.sign_in',
        'outcome': 'success',
        'issuer': config.issuer,
        'subject': oidc.claim_digest(claims.get('sub')),
        'effective_role': effective_role,
        'stored_role': user.role.name,
        'role_source': 'identity_provider' if role is not None else 'trustpoint',
    }
    AuditLog.create_entry(
        operation_type=AuditLog.OperationType.OIDC_SIGN_IN_SUCCEEDED,
        target=user,
        target_display=_user_label(user),
        actor=user,
        details=details,
    )


def record_sign_in_failed(
    *,
    config: OidcAuthenticationConfig,
    reason: object,
    claims: dict[str, Any] | None = None,
) -> None:
    """Record a failed federated sign-in without storing credentials or raw subjects."""
    details: dict[str, object] = {
        'event': 'oidc.sign_in',
        'outcome': 'failure',
        'issuer': config.issuer,
        'reason': _bounded(reason),
    }
    if claims is not None and claims.get('sub'):
        details['subject'] = oidc.claim_digest(claims['sub'])
    AuditLog.create_entry(
        operation_type=AuditLog.OperationType.OIDC_SIGN_IN_FAILED,
        target=config,
        target_display=_config_label(config),
        actor=None,
        details=details,
    )


def record_local_sign_in_blocked(*, user: TrustpointUser) -> None:
    """Record that the administrator SSO requirement refused a local sign-in."""
    AuditLog.create_entry(
        operation_type=AuditLog.OperationType.LOCAL_SIGN_IN_BLOCKED,
        target=user,
        target_display=_user_label(user),
        actor=None,
        details={
            'event': 'local.sign_in',
            'outcome': 'failure',
            'reason': 'sso_required',
        },
    )


def record_identity_link_changed(  # noqa: PLR0913 - one explicit value per link side
    *,
    actor: TrustpointUser,
    user: TrustpointUser,
    issuer_before: str,
    subject_before: str,
    issuer_after: str,
    subject_after: str,
) -> None:
    """Record a linked, changed, or removed external identity."""
    if not subject_after:
        action = 'unlinked'
    elif subject_before:
        action = 'changed'
    else:
        action = 'linked'
    AuditLog.create_entry(
        operation_type=AuditLog.OperationType.OIDC_IDENTITY_LINK_CHANGED,
        target=user,
        target_display=_user_label(user),
        actor=actor,
        details={
            'event': 'oidc.identity_link',
            'action': action,
            'issuer_before': issuer_before,
            'subject_before': oidc.claim_digest(subject_before),
            'issuer_after': issuer_after,
            'subject_after': oidc.claim_digest(subject_after),
        },
    )


def record_session_revoked(
    *,
    user: TrustpointUser,
    reason: str,
    sessions: int,
    actor: TrustpointUser | None = None,
    issuer: str = '',
) -> None:
    """Record that local authorization for a user's federated browser sessions ended."""
    details: dict[str, object] = {
        'event': 'oidc.session_revoked',
        'reason': _bounded(reason),
        'revoked_sessions': sessions,
    }
    if issuer:
        details['issuer'] = issuer
    AuditLog.create_entry(
        operation_type=AuditLog.OperationType.OIDC_SESSION_REVOKED,
        target=user,
        target_display=_user_label(user),
        actor=actor,
        details=details,
    )


def record_user_created(*, user: TrustpointUser, actor: TrustpointUser | None = None) -> None:
    """Record creation of a human user account."""
    AuditLog.create_entry(
        operation_type=AuditLog.OperationType.USER_CREATED,
        target=user,
        target_display=_user_label(user),
        actor=actor,
        details={'event': 'user.created', 'role': _bounded(user.role.name if user.role_id else '')},
    )


def record_account_security_action(
    *,
    user: TrustpointUser,
    actor: TrustpointUser | AnonymousUser,
    action: str,
    details: dict[str, object] | None = None,
) -> None:
    """Record an account security change using only caller-supplied safe metadata."""
    AuditLog.create_entry(
        operation_type=AuditLog.OperationType.MODEL_UPDATED,
        target=user,
        target_display=_user_label(user),
        actor=actor if actor.is_authenticated else None,
        details={'event': f'user.{action}', **(details or {})},
    )


def record_user_deleted(*, user: TrustpointUser, actor: TrustpointUser | None = None) -> None:
    """Record deletion of a human user account."""
    AuditLog.create_entry(
        operation_type=AuditLog.OperationType.USER_DELETED,
        target=user,
        target_display=_user_label(user),
        actor=actor,
        details={'event': 'user.deleted', 'role': _bounded(user.role.name if user.role_id else '')},
    )


def record_role_definition_changed(
    *,
    role: Group,
    action: str,
    actor: TrustpointUser | None = None,
    before: dict[str, object] | None = None,
    after: dict[str, object] | None = None,
) -> None:
    """Record creation, update, or deletion of a role definition."""
    operation_types = {
        'created': AuditLog.OperationType.ROLE_CREATED,
        'updated': AuditLog.OperationType.ROLE_UPDATED,
        'deleted': AuditLog.OperationType.ROLE_DELETED,
    }
    if action not in operation_types:
        msg = f'Unsupported role audit action {action!r}.'
        raise ValueError(msg)
    AuditLog.create_entry(
        operation_type=operation_types[action],
        target=role,
        target_display=_bounded(f'Role: {role.name}'),
        actor=actor,
        details={
            'event': 'role.definition_changed',
            'action': action,
            'role_name': _bounded(role.name),
            'before': before,
            'after': after,
        },
    )


def record_account_state_changed(  # noqa: PLR0913 - one explicit value per audit field
    *,
    user: TrustpointUser,
    enabled: bool,
    reason: str,
    actor: TrustpointUser | None = None,
    issuer: str = '',
    sessions: int = 0,
) -> None:
    """Record an account enablement or disablement and any sessions it ended."""
    details: dict[str, object] = {
        'event': 'user.account_state',
        'enabled': enabled,
        'reason': _bounded(reason),
    }
    if issuer:
        details['issuer'] = issuer
    if sessions:
        details['revoked_sessions'] = sessions
    AuditLog.create_entry(
        operation_type=AuditLog.OperationType.USER_ENABLED if enabled else AuditLog.OperationType.USER_DISABLED,
        target=user,
        target_display=_user_label(user),
        actor=actor,
        details=details,
    )


def record_role_changed(  # noqa: PLR0913 - one explicit value per audit field
    *,
    user: TrustpointUser,
    role_before: str,
    role_after: str,
    reason: str,
    actor: TrustpointUser | None = None,
    issuer: str = '',
    sessions: int = 0,
    blocked: bool = False,
) -> None:
    """Record a stored role change or a refused change that would break recovery."""
    details: dict[str, object] = {
        'event': 'user.role_changed',
        'reason': _bounded(reason),
        'role_before': _bounded(role_before),
        'role_after': _bounded(role_after),
    }
    if issuer:
        details['issuer'] = issuer
    if sessions:
        details['revoked_sessions'] = sessions
    if blocked:
        details['blocked'] = True
    AuditLog.create_entry(
        operation_type=AuditLog.OperationType.USER_ROLE_CHANGED,
        target=user,
        target_display=_user_label(user),
        actor=actor,
        details=details,
    )
