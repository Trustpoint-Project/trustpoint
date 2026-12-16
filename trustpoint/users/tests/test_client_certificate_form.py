# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Creating a client-certificate login factor requires re-authentication."""

from __future__ import annotations

import pytest

from users.form import UserClientCertificateForm
from users.models import TrustpointUser, UserClientCertificate

PASSWORD = 'AuditPassword123!'


def _form(user: TrustpointUser, **data: str) -> UserClientCertificateForm:
    payload = {'identifier': 'laptop', 'p12_password': 'download-pass42', **data}
    return UserClientCertificateForm(payload, instance=UserClientCertificate(user=user))


@pytest.mark.django_db
def test_current_password_is_required() -> None:
    user = TrustpointUser.objects.create_user('pw-user', password=PASSWORD)

    form = _form(user)

    assert not form.is_valid()
    assert 'current_password' in form.errors


@pytest.mark.django_db
def test_wrong_current_password_is_rejected() -> None:
    user = TrustpointUser.objects.create_user('pw-user', password=PASSWORD)

    form = _form(user, current_password='wrong-password')

    assert not form.is_valid()
    assert 'current_password' in form.errors


@pytest.mark.django_db
def test_correct_current_password_creates_the_factor() -> None:
    user = TrustpointUser.objects.create_user('pw-user', password=PASSWORD)

    form = _form(user, current_password=PASSWORD)

    assert form.is_valid(), form.errors


@pytest.mark.django_db
def test_passwordless_account_requires_an_authenticator_code() -> None:
    user = TrustpointUser.objects.create_user('sso-user')
    user.set_unusable_password()
    user.save(update_fields=['password'])

    form = _form(user)

    assert not form.is_valid()
    assert 'otp_token' in form.errors
