# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""A password reset must not revert a concurrent lifecycle decision."""

from __future__ import annotations

from django.db.models import F
from django.utils import timezone

from users.form import TrustpointPasswordSetForm
from users.models import TrustpointUser

PASSWORD = 'AuditPassword123!'


def _deactivate(user: TrustpointUser) -> None:
    """Apply a lifecycle deactivation the way the connector does."""
    TrustpointUser.objects.filter(pk=user.pk).update(
        is_active=False,
        api_token_version=F('api_token_version') + 1,
        oidc_lifecycle_observed_at=timezone.now(),
        oidc_sessions_revoked_at=timezone.now(),
    )


def test_full_save_preserves_the_lifecycle_state() -> None:
    """A stale full save keeps the token version and lifecycle timestamps."""
    user = TrustpointUser.objects.create_user('alice', password=PASSWORD)
    stale = TrustpointUser.objects.get(pk=user.pk)
    _deactivate(user)

    stale.save()

    stored = TrustpointUser.objects.get(pk=user.pk)
    assert stored.api_token_version == 1
    assert stored.oidc_lifecycle_observed_at is not None
    assert stored.oidc_sessions_revoked_at is not None


def test_password_set_does_not_reactivate_a_disabled_account() -> None:
    """The manager password form writes only password fields."""
    user = TrustpointUser.objects.create_user('bob', password=PASSWORD)
    stale = TrustpointUser.objects.get(pk=user.pk)
    _deactivate(user)

    form = TrustpointPasswordSetForm(
        stale, data={'new_password1': 'NewPassword456!', 'new_password2': 'NewPassword456!'}
    )
    assert form.is_valid(), form.errors
    form.save()

    stored = TrustpointUser.objects.get(pk=user.pk)
    assert stored.is_active is False
    assert stored.api_token_version == 1
    assert stored.check_password('NewPassword456!')
