# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Database-backed authorization and revocation for OIDC browser sessions."""

from __future__ import annotations

import json
from collections import Counter
from datetime import timedelta
from typing import TYPE_CHECKING, Any

from django.contrib.auth import authenticate
from django.db import transaction
from django.db.models import F, Q
from django.utils import timezone
from django.utils.translation import gettext as _

from management.models import OidcAuthenticationConfig
from users import audit, oidc
from users.models import OidcBrowserSession, OidcLogoutEvent, TrustpointUser, is_last_admin_user, lock_admin_role

if TYPE_CHECKING:
    from datetime import datetime

    from django.contrib.auth.models import Group
    from django.http import HttpRequest

RECHECK_INTERVAL = timedelta(minutes=15)
LOGIN_TIMEOUT_SECONDS = 600
# A logout event must outlive every sign-in it may invalidate.
LOGOUT_EVENT_LIFETIME = max(RECHECK_INTERVAL, timedelta(seconds=LOGIN_TIMEOUT_SECONDS))


def _provider_key(config: OidcAuthenticationConfig) -> str:
    """Identify the client whose login and logout records must match."""
    return oidc.claim_digest(json.dumps([config.issuer, config.client_id]))


def revoke_user_sessions(
    user: TrustpointUser,
    *,
    actor: TrustpointUser | None = None,
    reason: str = 'administrator',
) -> None:
    """Clear the user's browser grants while the caller holds the user row lock."""
    TrustpointUser.objects.filter(pk=user.pk).update(oidc_sessions_revoked_at=timezone.now())
    revoked, _details = OidcBrowserSession.objects.filter(user=user).delete()
    audit.record_session_revoked(user=user, actor=actor, reason=reason, sessions=revoked)


def _lock_provider(config: OidcAuthenticationConfig) -> OidcAuthenticationConfig | None:
    """Serialize logout notifications with callbacks for the current client."""
    return (
        OidcAuthenticationConfig.enabled_configs()
        .select_for_update()
        .filter(issuer=config.issuer, client_id=config.client_id)
        .defer('client_secret')
        .first()
    )


def authorize_browser_session(  # noqa: PLR0913 - mirrors the persisted login inputs
    config: OidcAuthenticationConfig,
    claims: dict[str, Any],
    started_at: datetime,
    request: HttpRequest | None = None,
    *,
    expected_identity: list[int | str] | None = None,
    role: Group | None = None,
) -> tuple[TrustpointUser, OidcBrowserSession]:
    """Register a verified login and audit its outcome outside the rolled-back transaction."""
    try:
        return _authorize_browser_session(
            config,
            claims,
            started_at,
            request,
            expected_identity=expected_identity,
            role=role,
        )
    except oidc.OidcError as exc:
        audit.record_sign_in_failed(config=config, claims=claims, reason=str(exc))
        raise


@transaction.atomic
def _authorize_browser_session(  # noqa: PLR0913 - mirrors the public function
    config: OidcAuthenticationConfig,
    claims: dict[str, Any],
    started_at: datetime,
    request: HttpRequest | None = None,
    *,
    expected_identity: list[int | str] | None = None,
    role: Group | None = None,
) -> tuple[TrustpointUser, OidcBrowserSession]:
    """Register a verified login while accounting for any concurrent revocation."""
    current = _lock_provider(config)
    if current is None or oidc.session_configuration(current) != oidc.session_configuration(config):
        raise oidc.OidcError(_('The single sign-on configuration changed. Try again.'))
    user = authenticate(request, oidc_issuer=config.issuer, oidc_subject=claims['sub'])
    if user is None:
        raise oidc.OidcError(_('No active Trustpoint account is linked to this identity.'))
    if expected_identity is not None and expected_identity != [user.pk, config.issuer, claims['sub']]:
        raise oidc.OidcError(_('The identity provider returned a different account. Sign in again to switch accounts.'))
    account = (
        TrustpointUser.objects.select_for_update()
        .filter(
            pk=user.pk,
            is_active=True,
            account_type=TrustpointUser.AccountType.HUMAN,
            oidc_issuer=config.issuer,
            oidc_subject=claims['sub'],
        )
        .only('oidc_sessions_revoked_at')
        .first()
    )
    if account is None or (account.oidc_sessions_revoked_at and started_at <= account.oidc_sessions_revoked_at):
        raise oidc.OidcError(_('The sign-in is no longer authorized. Try again.'))

    provider = _provider_key(config)
    subject = oidc.claim_digest(claims['sub'])
    raw_sid = claims.get('sid')
    sid = oidc.claim_digest(raw_sid) if isinstance(raw_sid, str) and raw_sid else ''
    now = timezone.now()
    revoked = Q(sid='', subject=subject, received_at__gte=started_at)
    if sid:
        revoked |= Q(sid=sid, subject__in=('', subject))
    if OidcLogoutEvent.objects.filter(revoked, provider=provider, expires_at__gt=now).exists():
        raise oidc.OidcError(_('The identity provider has ended this sign-in session.'))

    OidcBrowserSession.objects.filter(expires_at__lte=now - RECHECK_INTERVAL).delete()
    session = OidcBrowserSession.objects.create(
        user=user, provider=provider, subject=subject, sid=sid, mapped_role=role, expires_at=now + RECHECK_INTERVAL
    )
    # A 15-minute recheck is not a new sign-in; auditing it would add noise and permanent rows.
    if expected_identity is None:
        audit.record_sign_in_succeeded(user=user, config=config, claims=claims, role=role)
    return user, session


def _reconcile_stored_role(
    current: OidcAuthenticationConfig,
    user: TrustpointUser,
    mapped_role: Group | None,
    *,
    eligible: bool,
) -> tuple[bool, bool, str, bool]:
    """Return deactivation, role change, previous role, and whether the change was blocked."""
    role_before = user.role.name
    if not eligible or mapped_role is None:
        if is_last_admin_user(user):
            # Same lockout guard as a role change: keep the last admin usable.
            # shortcut: repeated blocked observations are audited again; deduplicate if needed.
            audit.record_role_changed(
                user=user,
                role_before=role_before,
                role_after='',
                reason='provider_lifecycle_reconciliation_blocked',
                issuer=current.issuer,
                blocked=True,
            )
            return False, False, role_before, True
        return user.is_active and not oidc.is_local_emergency_account(user), False, role_before, False
    if mapped_role.pk == user.role_id:
        return False, False, role_before, False
    if oidc.is_local_emergency_account(user) or is_last_admin_user(user):
        # shortcut: each repeated blocked observation is audited; deduplicate if a
        # high-frequency connector creates excessive review noise.
        audit.record_role_changed(
            user=user,
            role_before=role_before,
            role_after=mapped_role.name,
            reason='provider_lifecycle_reconciliation_blocked',
            issuer=current.issuer,
            blocked=True,
        )
        return False, False, role_before, True
    user.role = mapped_role
    user.save(update_fields=['role'])
    return False, True, role_before, False


@transaction.atomic
def record_lifecycle_observation(
    config: OidcAuthenticationConfig,
    candidate: TrustpointUser,
    observed_at: datetime,
) -> None:
    """Record a status-only observation without changing access."""
    if _lock_provider(config) is None:
        return
    user = (
        TrustpointUser.objects.select_for_update()
        .filter(
            pk=candidate.pk,
            oidc_issuer=config.issuer,
            oidc_subject=candidate.oidc_subject,
        )
        .only('oidc_lifecycle_observed_at', 'oidc_sessions_revoked_at')
        .first()
    )
    if user is None or (
        (user.oidc_lifecycle_observed_at and user.oidc_lifecycle_observed_at >= observed_at)
        or (user.oidc_sessions_revoked_at and user.oidc_sessions_revoked_at >= observed_at)
    ):
        return
    TrustpointUser.objects.filter(pk=user.pk).update(oidc_lifecycle_observed_at=observed_at)


@transaction.atomic
def reconcile_browser_sessions(  # noqa: C901, PLR0913 - explicit lifecycle branches
    config: OidcAuthenticationConfig,
    candidate: TrustpointUser,
    observed_at: datetime,
    *,
    active: bool,
    eligible: bool,
    mapped_role: Group | None,
) -> int:
    """Deactivate a disabled account, sync its mapped role, and revoke stale grants."""
    # Match the configuration and role views: lock the Admin role before the config and user rows.
    lock_admin_role()
    current = _lock_provider(config)
    if current is None or oidc.session_configuration(current) != oidc.session_configuration(config):
        return 0
    subject = candidate.oidc_subject
    user = (
        TrustpointUser.objects.select_for_update()
        .filter(
            pk=candidate.pk,
            oidc_issuer=config.issuer,
            oidc_subject=subject,
        )
        .first()
    )
    if user is None or (
        (user.oidc_lifecycle_observed_at and user.oidc_lifecycle_observed_at >= observed_at)
        or (user.oidc_sessions_revoked_at and user.oidc_sessions_revoked_at >= observed_at)
    ):
        return 0

    deactivated = False
    role_changed = False
    blocked = False
    role_before = user.role.name
    if not active:
        deactivated = user.is_active and not oidc.is_local_emergency_account(user)
    elif current.sync_mapped_role and current.role_mapping:
        deactivated, role_changed, role_before, blocked = _reconcile_stored_role(
            current,
            user,
            mapped_role,
            eligible=eligible,
        )

    sessions = OidcBrowserSession.objects.filter(
        user=user,
        provider=_provider_key(config),
        subject=oidc.claim_digest(subject),
        expires_at__gt=observed_at,
        expires_at__lte=observed_at + RECHECK_INTERVAL,
    )
    if eligible:
        sessions = sessions.exclude(mapped_role_id=mapped_role.pk if mapped_role else None)
    revoked, _details = sessions.delete()
    updates: dict[str, object] = {'oidc_lifecycle_observed_at': observed_at}
    if revoked or deactivated or role_changed or blocked or not eligible:
        updates['oidc_sessions_revoked_at'] = observed_at
    if deactivated:
        updates['is_active'] = False
        updates['api_token_version'] = F('api_token_version') + 1
    # A response to an earlier request must not invalidate sessions started after that request.
    TrustpointUser.objects.filter(pk=user.pk).update(**updates)
    if deactivated:
        audit.record_account_state_changed(
            user=user,
            enabled=False,
            reason='provider_lifecycle_reconciliation',
            issuer=config.issuer,
            sessions=revoked,
        )
    elif role_changed:
        audit.record_role_changed(
            user=user,
            role_before=role_before,
            role_after=user.role.name,
            reason='provider_lifecycle_reconciliation',
            issuer=config.issuer,
            sessions=revoked,
        )
    elif revoked:
        audit.record_session_revoked(
            user=user,
            reason='provider_lifecycle_reconciliation',
            sessions=revoked,
            issuer=config.issuer,
        )
    return revoked


@transaction.atomic
def revoke_provider_sessions(config: OidcAuthenticationConfig, claims: dict[str, Any]) -> None:
    """Apply a verified provider logout once and prevent late callbacks from restoring access."""
    if _lock_provider(config) is None:
        return
    now = timezone.now()
    provider = _provider_key(config)
    subject = oidc.claim_digest(claims['sub']) if 'sub' in claims else ''
    sid = oidc.claim_digest(claims['sid']) if 'sid' in claims else ''
    OidcLogoutEvent.objects.filter(expires_at__lte=now).delete()
    _event, created = OidcLogoutEvent.objects.get_or_create(
        provider=provider,
        token_id=oidc.claim_digest(claims['jti']),
        defaults={'subject': subject, 'sid': sid, 'received_at': now, 'expires_at': now + LOGOUT_EVENT_LIFETIME},
    )
    if not created:
        return
    sessions = OidcBrowserSession.objects.filter(provider=provider)
    # The provider lock makes all existing sessions older than this notification's receipt.
    if sid:
        sessions = sessions.filter(sid=sid)
    if subject:
        sessions = sessions.filter(subject=subject)
    # An administrator can revoke the same grants without the provider lock.
    affected = Counter(sessions.select_for_update().order_by('pk').values_list('user_id', flat=True))
    sessions.delete()
    for user in TrustpointUser.objects.filter(pk__in=affected):
        audit.record_session_revoked(
            user=user,
            reason='provider_backchannel_logout',
            sessions=affected[user.pk],
            issuer=config.issuer,
        )
