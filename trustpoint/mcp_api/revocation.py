# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Self-service revocation of a human user's MCP access."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from django.db import transaction
from django.utils import timezone

from mcp_api.audit import record_mcp_event_safely
from mcp_api.models import McpAuthorizationCode, McpUserRevocation

if TYPE_CHECKING:
    from users.models import TrustpointUser


def current_epoch(user: Any) -> int:
    """Return the user's current MCP authorization epoch."""
    state = McpUserRevocation.objects.filter(user=user).first()
    return state.epoch if state is not None else 0


def is_token_revoked(user: Any, token: Any) -> bool:
    """Return whether a token was issued before the user last revoked access."""
    state = McpUserRevocation.objects.filter(user=user).first()
    if state is None:
        return False
    try:
        epoch = int(token.get('tp_mcp_epoch', 0))
    except (TypeError, ValueError):
        return True
    return epoch != state.epoch


def revoke_user_access(
    user: TrustpointUser,
    *,
    self_service: bool = True,
    actor: TrustpointUser | None = None,
) -> None:
    """Invalidate every token and pending code issued to the user so far."""
    now = timezone.now()
    with transaction.atomic():
        # Mark codes first so a concurrent exchange is either rejected here or
        # commits before the epoch bump, which then invalidates its tokens.
        McpAuthorizationCode.objects.filter(user=user, used_at__isnull=True).update(used_at=now)
        state, _created = McpUserRevocation.objects.select_for_update().get_or_create(user=user)
        state.epoch += 1
        state.save(update_fields=['epoch'])
    record_mcp_event_safely(
        event='mcp.oauth.revoked',
        outcome='success',
        actor=actor or user,
        details={'self_service': self_service, 'user': user.get_username()},
    )
