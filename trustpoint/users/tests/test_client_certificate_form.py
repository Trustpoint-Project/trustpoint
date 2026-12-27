# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Creating a client-certificate login factor requires re-authentication."""

from __future__ import annotations

import pytest

from users.form import UserClientCertificateForm
from users.models import TrustpointUser, UserClientCertificate, UserOTPDevice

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


@pytest.mark.django_db
def test_passwordless_account_accepts_recent_oidc_reauthentication() -> None:
    user = TrustpointUser.objects.create_user('sso-user')
    user.set_unusable_password()
    user.save(update_fields=['password'])

    form = UserClientCertificateForm(
        {'identifier': 'laptop', 'p12_password': 'download-pass42'},
        instance=UserClientCertificate(user=user),
        oidc_reauth_verified=True,
    )

    assert form.is_valid(), form.errors


@pytest.mark.django_db
def test_other_field_error_does_not_consume_an_authenticator_code(settings) -> None:
    settings.TRUSTPOINT_IS_OPERATIONAL = True
    settings.TRUSTPOINT_IS_BOOTSTRAP = False
    user = TrustpointUser.objects.create_user('otp-user')
    user.set_unusable_password()
    user.save(update_fields=['password'])
    device = UserOTPDevice.objects.create(
        user=user,
        key=b'12345678901234567890'.hex(),
        confirmed=True,
        last_t=0,
    )
    code = device.generate_recovery_codes()[0]

    form = _form(user, p12_password='short', otp_token=code)

    assert not form.is_valid()
    assert 'p12_password' in form.errors
    assert not device.recovery_codes.exclude(used_at__isnull=True).exists()
